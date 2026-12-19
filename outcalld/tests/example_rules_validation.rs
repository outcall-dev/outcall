//! Validate the shipped example rule sets actually load.
//!
//! Catches the class of bug demonstrated by the original
//! `rules.d/10-allow-dns-ports-ubuntu-com.yaml` (referenced `ip.dst`, an
//! undefined CEL field, and silently never matched). Examples that ship
//! in the repo are the operator's first contact with the rule language —
//! if they don't load, the deny-by-default is hiding a docs failure.

use outcalld::rules::RuleEngine;
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is <workspace>/outcalld
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn sentry_github_agent_example_rules_load() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sentry-github-agent");
    assert!(dir.is_dir(), "expected example dir at {}", dir.display());

    let mut count = 0;
    let mut errors = Vec::new();

    for entry in fs::read_dir(&dir).expect("read example dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("yaml") {
            continue;
        }
        count += 1;
        let content = fs::read_to_string(&path).expect("read yaml");
        if let Err(err) = RuleEngine::validate_rule_file(&content) {
            errors.push(format!("{}: {}", path.display(), err));
        }
    }

    assert!(
        count >= 7,
        "expected 7+ example rule files, found {count} in {}",
        dir.display()
    );
    assert!(
        errors.is_empty(),
        "{} of {} example rule files failed validation:\n  {}",
        errors.len(),
        count,
        errors.join("\n  ")
    );
}

#[test]
fn root_rules_d_examples_load() {
    // Every .yaml at the top of rules.d/ (i.e. shipped defaults that
    // operators inherit) must parse and compile, or we ship a broken
    // example.
    let dir = repo_root().join("rules.d");
    if !dir.is_dir() {
        // No top-level rules.d in this checkout — skip rather than fail.
        return;
    }

    let mut errors = Vec::new();
    for entry in fs::read_dir(&dir).expect("read rules.d") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        if path.extension().and_then(|x| x.to_str()) != Some("yaml") {
            continue;
        }
        let content = fs::read_to_string(&path).expect("read yaml");
        if let Err(err) = RuleEngine::validate_rule_file(&content) {
            errors.push(format!("{}: {}", path.display(), err));
        }
    }

    assert!(
        errors.is_empty(),
        "shipped rules.d/ examples failed validation:\n  {}",
        errors.join("\n  ")
    );
}

mod sentry_github_agent_semantics {
    use outcall_api::{AgentContext, Decision, DnsContext, EvalContext, NetworkContext};
    use outcalld::rules::RuleEngine;
    use std::path::PathBuf;

    fn engine() -> RuleEngine {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sentry-github-agent");
        RuleEngine::load(dir.to_str().unwrap()).expect("load example rule set")
    }

    fn agent(name: &str) -> Option<AgentContext> {
        Some(AgentContext {
            name: name.to_string(),
        })
    }

    #[tokio::test]
    async fn only_the_scoped_agent_gets_the_direct_apt_mirror_grant() {
        let engine = engine();
        let lookup = |name: &str| EvalContext {
            dns: Some(DnsContext {
                query: "archive.ubuntu.com".to_string(),
                record_type: "A".to_string(),
            }),
            agent: agent(name),
            ..Default::default()
        };

        let scoped = engine.evaluate(&lookup("agent-sentry-bot")).await;
        assert_eq!(scoped.decision, Decision::Allow);
        assert_eq!(scoped.matched_rule.as_deref(), Some("allow-dns-apt-mirror"));

        let other = engine.evaluate(&lookup("another-agent")).await;
        assert_eq!(other.decision, Decision::Block, "{other:?}");
    }

    #[tokio::test]
    async fn private_network_rule_matches_private_literals_only() {
        let engine = engine();
        let connect = |ip: &str| EvalContext {
            network: Some(NetworkContext {
                hostname: None,
                ip: ip.to_string(),
                port: 443,
                protocol: "tcp".to_string(),
            }),
            agent: agent("agent-sentry-bot"),
            ..Default::default()
        };

        for private in [
            "10.1.2.3",
            "172.20.0.5",
            "172.29.255.1",
            "192.168.1.1",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            let result = engine.evaluate(&connect(private)).await;
            assert_eq!(
                result.matched_rule.as_deref(),
                Some("deny-private-network-egress"),
                "{private}"
            );
        }
        for public in ["172.217.1.1", "172.2.0.1", "172.200.1.1"] {
            let result = engine.evaluate(&connect(public)).await;
            assert_ne!(
                result.matched_rule.as_deref(),
                Some("deny-private-network-egress"),
                "{public}"
            );
        }
    }
}
