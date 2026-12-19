//! DNS query audit logging — S007-FR-022.
//!
//! Kept in its own test binary with a single test: `tracing` caches whether a
//! log statement is enabled per process, so a subscriber installed by one
//! test can miss events that other tests in the same process hit first.
//! Here the subscriber is the global default and nothing else runs.
//!
//! Linux-only (dns module is Linux-gated).

#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;

use outcalld::dns::DnsServer;
use outcalld::rules::RuleEngine;

const QTYPE_A: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;

#[derive(Clone, Default)]
struct CapturedLog(Arc<Mutex<Vec<u8>>>);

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

fn query(qname: &str, qtype: u16) -> Vec<u8> {
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in qname.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet
}

/// Answers every query with NXDOMAIN and no records.
async fn spawn_nxdomain_upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
    let address = socket.local_addr().expect("upstream address");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 2_048];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let mut response = buffer[..length].to_vec();
            response[2..4].copy_from_slice(&(0x8180 | RCODE_NXDOMAIN).to_be_bytes());
            response[6..12].fill(0); // no answer, authority or additional records
            response.truncate(12 + question_length(&response[12..]));
            let _ = socket.send_to(&response, peer).await;
        }
    });
    address
}

fn question_length(question: &[u8]) -> usize {
    let mut index = 0;
    while question[index] != 0 {
        index += 1 + question[index] as usize;
    }
    index + 1 + 4
}

#[tokio::test]
async fn dns_upstream_negative_answers_are_logged_with_query_fields() {
    let log = CapturedLog::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish(),
    )
    .expect("install the test subscriber");

    let rules_dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        rules_dir.path().join("test.yaml"),
        "version: \"1\"\nrules:\n  - id: allow-all\n    condition: 'dns.query != \"\"'\n    action: allow\n",
    )
    .expect("write rules");
    let rules = Arc::new(RuleEngine::load(rules_dir.path().to_str().unwrap()).expect("load rules"));
    let docker = Arc::new(outcalld::docker::DockerManager::new_unavailable());
    let dynamic = outcalld::dynamic::DynamicRuleManager::new_without_policy_reset_for_tests(docker);
    let upstream = spawn_nxdomain_upstream().await;
    let server = DnsServer::new_for_tests("127.0.0.1:0".parse().unwrap(), vec![upstream]);
    server.start(rules, dynamic).await.expect("dns start");
    let address = server.local_addr().await;

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    client
        .send_to(&query("missing.example", QTYPE_A), address)
        .await
        .expect("send query");
    let mut response = [0_u8; 512];
    let length = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut response))
        .await
        .expect("DNS response in time")
        .expect("receive response");
    assert!(length >= 12);
    assert_eq!(
        u16::from_be_bytes([response[2], response[3]]) & 0x000f,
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
