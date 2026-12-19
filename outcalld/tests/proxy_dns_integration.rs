//! DNS filter integration — S012-FR-008.a (FR-003, FR-033, FR-034).
//!
//! Exercises the full DNS resolution pipeline: query → rule eval → forward/cached/NXDOMAIN.
//!
//! Test cases:
//!   1. Blocked query  — rule matches → NXDOMAIN.
//!   2. Allowed query  — rule matches → forwarded to upstream → A/AAAA answer.
//!   3. mDNS block     — .local query → NXDOMAIN without rule eval (FR-033).
//!   4. Cache hit      — second query for same name → served from cache.
//!   5. Upstream NXDOMAIN / NODATA — relayed as NXDOMAIN / empty NOERROR.
//!   6. Upstream SERVFAIL — stays SERVFAIL (FR-015).
//!   7. Restricted answer — private address removed → SERVFAIL (FR-034).
//!
//! Linux-only (dns module is Linux-gated).

#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

use outcalld::dns::DnsServer;
use outcalld::rules::RuleEngine;

// ─── Raw DNS packet builder ────────────────────────────────────────────────

/// Build a DNS query packet (RFC 1035).
/// Returns (packet_bytes, expected_transaction_id).
fn build_dns_query(qname: &str, qtype: u16, transaction_id: u16) -> Vec<u8> {
    let mut packet = Vec::new();

    // Header (12 bytes)
    packet.extend_from_slice(&transaction_id.to_be_bytes()); // ID
    packet.extend_from_slice(&DNS_FLAGS_RD.to_be_bytes()); // Flags: standard query, RD
    packet.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT = 0

    // Question section
    for label in qname.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // null terminator
    packet.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
    packet.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS = IN

    packet
}

/// Parse a DNS response packet and extract key fields.
/// Returns (id, flags, rcode, answer_count) on success.
fn parse_dns_header(packet: &[u8]) -> Option<(u16, u16, u8, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = (flags & 0x000F) as u8; // lowest 4 bits
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    Some((id, flags, rcode, answer_count))
}

const QR_MASK: u16 = 0x8000;
const DNS_FLAGS_RD: u16 = 0x0100; // Recursion Desired
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOERROR: u8 = 0;
const RCODE_REFUSED: u8 = 5;
const RCODE_SERVFAIL: u8 = 2;
const QTYPE_AAAA: u16 = 28;
const QTYPE_A: u16 = 1;

/// Assert that a DNS response has NOERROR rcode and return the answer count.
fn assert_resp_noerror(resp: &[u8], domain: &str) -> u16 {
    let (_, flags, rcode, ancount) = parse_dns_header(resp).expect("parse response");
    assert!(
        (flags & QR_MASK) != 0,
        "{domain}: expected QR bit set (is a response)"
    );
    assert_eq!(rcode, RCODE_NOERROR, "{domain}: expected NOERROR rcode");
    ancount
}

// ─── helpers ────────────────────────────────────────────────────────────────

/// Write a single rule YAML file into a fresh tempdir, return the loaded engine.
fn rule_engine_from_yaml(yaml: &str) -> (tempfile::TempDir, Arc<RuleEngine>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut f = std::fs::File::create(dir.path().join("test.yaml")).expect("create yaml");
    use std::io::Write as _;
    f.write_all(yaml.as_bytes()).expect("write yaml");
    drop(f);
    let engine = RuleEngine::load(dir.path().to_str().unwrap()).expect("load rules");
    (dir, Arc::new(engine))
}

fn build_dns_a_response(request: &[u8]) -> Vec<u8> {
    assert!(request.len() >= 17, "mock upstream received a short query");
    let mut question_end = 12;
    loop {
        let label_len = request[question_end] as usize;
        question_end += 1;
        if label_len == 0 {
            break;
        }
        question_end += label_len;
        assert!(
            question_end < request.len(),
            "mock upstream received a malformed query name"
        );
    }
    question_end += 4;
    assert!(
        question_end <= request.len(),
        "mock upstream received a truncated question"
    );

    let mut response = Vec::with_capacity(question_end + 16);
    response.extend_from_slice(&request[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&request[12..question_end]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&QTYPE_A.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&[93, 184, 216, 34]);
    response
}

/// Mock upstream reply shapes for negative and restricted answers.
#[derive(Clone, Copy)]
enum MockAnswer {
    /// NOERROR with one A record for the given address.
    Address([u8; 4]),
    /// The given response code with an empty answer section.
    Empty(u8),
}

/// Serves every query until idle for 3 s; returns how many it answered.
async fn spawn_scripted_dns_upstream(
    answer: MockAnswer,
) -> (SocketAddr, tokio::task::JoinHandle<usize>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind scripted DNS upstream");
    let address = socket.local_addr().expect("scripted DNS upstream address");
    let task = tokio::spawn(async move {
        let mut served = 0;
        let mut buffer = [0_u8; 2_048];
        while let Ok(Ok((length, peer))) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer)).await
        {
            served += 1;
            let mut response = build_dns_a_response(&buffer[..length]);
            let answer_bytes = response.len() - 4..;
            match answer {
                MockAnswer::Address(octets) => response[answer_bytes].copy_from_slice(&octets),
                MockAnswer::Empty(rcode) => {
                    // Drop the 16-byte answer record and zero ANCOUNT.
                    response.truncate(response.len() - 16);
                    response[6..8].copy_from_slice(&0_u16.to_be_bytes());
                    response[3] = (response[3] & 0xf0) | rcode;
                }
            }
            socket
                .send_to(&response, peer)
                .await
                .expect("send scripted DNS response");
        }
        served
    });
    (address, task)
}

const ALLOW_ALL_DNS: &str = r#"version: "1"
rules:
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
"#;

async fn spawn_mock_dns_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock DNS upstream");
    let address = socket.local_addr().expect("mock DNS upstream address");
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2_048];
        let (length, peer) = socket
            .recv_from(&mut buffer)
            .await
            .expect("receive mock DNS query");
        let response = build_dns_a_response(&buffer[..length]);
        socket
            .send_to(&response, peer)
            .await
            .expect("send mock DNS response");
    });
    (address, task)
}

/// Spawn a DnsServer on an ephemeral port; return the server and its address.
async fn spawn_dns_server(rules: Arc<RuleEngine>) -> (Arc<DnsServer>, SocketAddr) {
    spawn_dns_server_with_upstreams(rules, vec![]).await
}

async fn spawn_dns_server_with_upstreams(
    rules: Arc<RuleEngine>,
    upstreams: Vec<SocketAddr>,
) -> (Arc<DnsServer>, SocketAddr) {
    let docker_mgr = outcalld::docker::DockerManager::new_unavailable();
    let dynamic_mgr = outcalld::dynamic::DynamicRuleManager::new_without_policy_reset_for_tests(
        Arc::new(docker_mgr),
    );

    let server = DnsServer::new_for_tests("127.0.0.1:0".parse().unwrap(), upstreams);
    server.start(rules, dynamic_mgr).await.expect("dns start");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let addr = server.local_addr().await;
    (server, addr)
}

#[tokio::test]
async fn dns_rejects_unmanaged_peers_by_default() {
    let yaml = r#"version: "1"
rules:
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
"#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let docker_mgr = outcalld::docker::DockerManager::new_unavailable();
    let dynamic_mgr = outcalld::dynamic::DynamicRuleManager::new_without_policy_reset_for_tests(
        Arc::new(docker_mgr),
    );
    let server = DnsServer::new("127.0.0.1:0".parse().unwrap(), vec![]);
    server.start(rules, dynamic_mgr).await.expect("dns start");

    let response = dns_query(server.local_addr().await, "example.com", QTYPE_A).await;
    let (_, _, rcode, _) = parse_dns_header(&response).expect("parse response");
    assert_eq!(rcode, RCODE_REFUSED);
    assert_eq!(
        server
            .counters
            .queries_blocked
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// Send a DNS query and read the response.
async fn dns_query(addr: SocketAddr, qname: &str, qtype: u16) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let packet = build_dns_query(qname, qtype, 0x1234);
    socket.send_to(&packet, addr).await.expect("send");
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("DNS response timed out")
        .expect("recv");
    buf[..n].to_vec()
}

// ─── Test 1: Blocked query → NXDOMAIN ────────────────────────────────────

#[tokio::test]
async fn dns_blocked_query_returns_nxdomain() {
    let yaml = r#"version: "1"
rules:
  - id: block-evil
    condition: 'dns.query == "evil.example.com"'
    action: block
"#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (_server, addr) = spawn_dns_server(rules).await;

    let resp = dns_query(addr, "evil.example.com", QTYPE_A).await;

    let (_, _, rcode, _) = parse_dns_header(&resp).expect("parse response");
    assert_eq!(
        rcode, RCODE_NXDOMAIN,
        "expected NXDOMAIN for blocked query, got rcode={rcode}"
    );

    // Also verify it's not a cache hit (should be evaluated fresh)
    let resp2 = dns_query(addr, "evil.example.com", QTYPE_A).await;
    let (_, _, rcode2, _) = parse_dns_header(&resp2).expect("parse response 2");
    assert_eq!(rcode2, RCODE_NXDOMAIN, "blocked query should persist");
}

// ─── Test 2: Allowed query → forwarded ─────────────────────────────────

#[tokio::test]
async fn dns_allowed_query_returns_answer() {
    let yaml = r#"version: "1"
rules:
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
    "#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (upstream, upstream_task) = spawn_mock_dns_upstream().await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "allowed.example", QTYPE_A).await;
    let (_, _, rcode, _) = parse_dns_header(&resp).expect("parse response");
    assert_eq!(rcode, RCODE_NOERROR, "expected NOERROR, got rcode={rcode}");
    assert_eq!(assert_resp_noerror(&resp, "allowed.example"), 1);
    upstream_task.await.expect("mock DNS upstream task");
    server.shutdown().await;
}

// ─── Test 3: mDNS .local → NXDOMAIN without rule eval (FR-033) ─────────

#[tokio::test]
async fn dns_mdns_local_query_returns_nxdomain_without_rule_eval() {
    // Note: we have NO rules that match .local, but .local should be blocked
    // at the mDNS check layer before rule evaluation.
    let yaml = r#"version: "1"
rules:
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
"#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (_server, addr) = spawn_dns_server(rules).await;

    let resp = dns_query(addr, "somehost.local", QTYPE_A).await;

    let (_, _, rcode, _) = parse_dns_header(&resp).expect("parse response");
    assert_eq!(
        rcode, RCODE_NXDOMAIN,
        "expected NXDOMAIN for .local mDNS query, got rcode={rcode}"
    );
}

// ─── Test 4: Cache hit — second query served from cache ─────────────────

#[tokio::test]
async fn dns_second_query_uses_cache() {
    let yaml = r#"version: "1"
rules:
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
    "#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (upstream, upstream_task) = spawn_mock_dns_upstream().await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let domain = "cache.example";

    // First query — cache miss
    let resp1 = dns_query(addr, domain, QTYPE_A).await;
    assert_resp_noerror(&resp1, domain);

    let stats = server.cache_stats().await;
    assert_eq!(stats.misses, 1, "first query should be a cache miss");

    // Second query — should hit cache
    let resp2 = dns_query(addr, domain, QTYPE_A).await;
    assert_resp_noerror(&resp2, domain);

    let stats2 = server.cache_stats().await;
    assert_eq!(stats2.hits, 1, "second query should be a cache hit");
    assert_eq!(stats2.misses, 1, "misses should remain at 1");

    upstream_task.await.expect("mock DNS upstream task");
    server.shutdown().await;
}

// ─── Test 5: NXDOMAIN from blocked rule persists ───────────────────────

#[tokio::test]
async fn dns_blocked_query_different_names_independent() {
    let yaml = r#"version: "1"
rules:
  - id: block-a
    condition: 'dns.query == "a.example.com"'
    action: block
  - id: allow-b
    condition: 'dns.query == "b.example.com"'
    action: allow
    "#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (upstream, upstream_task) = spawn_mock_dns_upstream().await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp_a = dns_query(addr, "a.example.com", QTYPE_A).await;
    let (_, _, rcode_a, _) = parse_dns_header(&resp_a).expect("parse resp a");
    assert_eq!(rcode_a, RCODE_NXDOMAIN, "a.example.com should be blocked");

    let resp_b = dns_query(addr, "b.example.com", QTYPE_A).await;
    let (_, _, rcode_b, _) = parse_dns_header(&resp_b).expect("parse resp b");
    assert_eq!(rcode_b, RCODE_NOERROR, "b.example.com should be allowed");
    upstream_task.await.expect("mock DNS upstream task");
    server.shutdown().await;
}

// ─── Test 6: DNS server status and counters ─────────────────────────────

#[tokio::test]
async fn dns_status_reflects_query_counters() {
    let yaml = r#"version: "1"
rules:
  - id: block-bad
    condition: 'dns.query == "bad.example.com"'
    action: block
  - id: allow-all
    condition: 'dns.query != ""'
    action: allow
    "#;
    let (_keep_dir, rules) = rule_engine_from_yaml(yaml);
    let (upstream, upstream_task) = spawn_mock_dns_upstream().await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    // Send one blocked query
    let _ = dns_query(addr, "bad.example.com", QTYPE_A).await;

    // Send one allowed query
    let _ = dns_query(addr, "good.example.com", QTYPE_A).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let status = server.status().await;
    assert_eq!(status.queries_total, 2, "should have 2 total queries");
    assert_eq!(status.queries_blocked, 1, "should have 1 blocked query");
    assert_eq!(status.queries_allowed, 1, "should have 1 allowed query");

    upstream_task.await.expect("mock DNS upstream task");
    server.shutdown().await;
}

#[tokio::test]
async fn dns_upstream_nxdomain_is_relayed() {
    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, _task) = spawn_scripted_dns_upstream(MockAnswer::Empty(RCODE_NXDOMAIN)).await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "missing.example", QTYPE_A).await;
    let (_, _, rcode, ancount) = parse_dns_header(&resp).expect("DNS header");

    assert_eq!(rcode, RCODE_NXDOMAIN);
    assert_eq!(ancount, 0);
    server.shutdown().await;
}

#[tokio::test]
async fn dns_upstream_nodata_is_relayed_as_empty_noerror() {
    // An IPv4-only name has no AAAA records. musl's getaddrinfo fails the
    // whole lookup if either the A or AAAA reply is SERVFAIL.
    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, _task) = spawn_scripted_dns_upstream(MockAnswer::Empty(RCODE_NOERROR)).await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "v4only.example", QTYPE_AAAA).await;
    let (_, _, rcode, ancount) = parse_dns_header(&resp).expect("DNS header");

    assert_eq!(rcode, RCODE_NOERROR);
    assert_eq!(ancount, 0);
    server.shutdown().await;
}

#[tokio::test]
async fn dns_upstream_servfail_stays_servfail() {
    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, _task) = spawn_scripted_dns_upstream(MockAnswer::Empty(RCODE_SERVFAIL)).await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "broken.example", QTYPE_A).await;
    let (_, _, rcode, _) = parse_dns_header(&resp).expect("DNS header");

    assert_eq!(rcode, RCODE_SERVFAIL);
    server.shutdown().await;
}

#[tokio::test]
async fn dns_private_answer_without_opt_in_returns_servfail() {
    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, _task) = spawn_scripted_dns_upstream(MockAnswer::Address([10, 0, 0, 7])).await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "rebind.example", QTYPE_A).await;
    let (_, _, rcode, ancount) = parse_dns_header(&resp).expect("DNS header");

    assert_eq!(rcode, RCODE_SERVFAIL);
    assert_eq!(ancount, 0);
    server.shutdown().await;
}

// ─── Truncated UDP answer → retried over TCP (S007-FR-020) ──────────────

/// Answers every UDP query with TC set and no records, and the same query
/// over TCP (same port) with a full answer. Returns how many TCP queries it
/// answered.
async fn spawn_truncating_dns_upstream() -> (SocketAddr, tokio::task::JoinHandle<usize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind truncating DNS upstream");
    let address = socket
        .local_addr()
        .expect("truncating DNS upstream address");
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("bind TCP on the truncating upstream's port");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 2_048];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let mut response = build_dns_a_response(&buffer[..length]);
            response.truncate(response.len() - 16);
            response[2] |= 0x02; // TC
            response[6..8].copy_from_slice(&0_u16.to_be_bytes());
            let _ = socket.send_to(&response, peer).await;
        }
    });
    let task = tokio::spawn(async move {
        let mut served = 0;
        while let Ok(Ok((mut stream, _))) =
            tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
        {
            let mut length = [0_u8; 2];
            if stream.read_exact(&mut length).await.is_err() {
                continue;
            }
            let mut query = vec![0_u8; u16::from_be_bytes(length) as usize];
            if stream.read_exact(&mut query).await.is_err() {
                continue;
            }
            let response = build_dns_a_response(&query);
            let mut framed = (response.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&response);
            stream
                .write_all(&framed)
                .await
                .expect("send TCP DNS response");
            served += 1;
        }
        served
    });
    (address, task)
}

#[tokio::test]
async fn dns_truncated_upstream_answer_is_retried_over_tcp() {
    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, tcp_task) = spawn_truncating_dns_upstream().await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;

    let resp = dns_query(addr, "large.example", QTYPE_A).await;
    let (_, _, rcode, _) = parse_dns_header(&resp).expect("parse response");
    assert_eq!(
        rcode, RCODE_NOERROR,
        "a truncated UDP answer must be retried over TCP, got rcode={rcode}"
    );
    assert_eq!(assert_resp_noerror(&resp, "large.example"), 1);
    server.shutdown().await;
    assert_eq!(tcp_task.await.expect("TCP upstream task"), 1);
}

// ─── Every query decision is logged with its fields (S007-FR-022) ───────

#[derive(Clone, Default)]
struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
    type Writer = CapturedLog;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

// Current-thread runtime: the server's tasks run on this thread, so the
// thread-local subscriber sees their events.
#[tokio::test(flavor = "current_thread")]
async fn dns_upstream_negative_answers_are_logged_with_query_fields() {
    let log = CapturedLog::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (_keep_dir, rules) = rule_engine_from_yaml(ALLOW_ALL_DNS);
    let (upstream, _task) = spawn_scripted_dns_upstream(MockAnswer::Empty(RCODE_NXDOMAIN)).await;
    let (server, addr) = spawn_dns_server_with_upstreams(rules, vec![upstream]).await;
    let resp = dns_query(addr, "missing.example", QTYPE_A).await;
    assert_eq!(
        parse_dns_header(&resp).expect("DNS header").2,
        RCODE_NXDOMAIN
    );
    server.shutdown().await;

    let output = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let line = output
        .lines()
        .find(|line| line.contains("missing.example") && line.contains("no records"))
        .unwrap_or_else(|| panic!("no log line for the upstream NXDOMAIN:\n{output}"));
    for field in [
        "src=127.0.0.1:",
        "record_type=A",
        "decision=\"allow\"",
        "rule=\"allow-all\"",
        "upstream_ms=",
    ] {
        assert!(line.contains(field), "missing {field} in: {line}");
    }
}
