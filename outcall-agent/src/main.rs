//! `outcall-agent` is the opt-in policy shim mounted in managed containers.
//!
//! `bash`, `exec`, and direct command forms execute only after an allow verdict.
//! `fetch` and `file` forms are permission probes; network isolation itself is
//! enforced by the managed bridge, DNS service, proxy, and firewall policy.

#![forbid(unsafe_code)]

mod api_client;
mod heartbeat;
mod invocation;
mod process;

use std::process::ExitCode;

use anyhow::{Context, Result};
use serde::Serialize;
use tracing::{debug, info};

use outcall_api::{
    AGENT_SOCKET_CONTAINER_PATH, CheckinData, PermissionRequest, UNREACHABLE_EXIT_CODE, Verdict,
};

/// Where the shim reaches outcalld: the path outcalld bind-mounts the agent
/// socket to inside managed containers (S005-FR-001). The host-side default,
/// `DEFAULT_AGENT_SOCKET`, does not exist inside the container.
const AGENT_SOCKET: &str = AGENT_SOCKET_CONTAINER_PATH;

use api_client::{post_json, request_timeout_from_env, verify_socket_reachable};
use heartbeat::{Heartbeat, HeartbeatExit, receive_exit};
use invocation::parse_invocation;
use process::{CommandError, execute_command};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match run().await {
        Ok(exit_code) => exit_code,
        Err(error) => {
            eprintln!("outcall-agent: {error:#}");
            ExitCode::from(UNREACHABLE_EXIT_CODE as u8)
        }
    }
}

async fn run() -> Result<ExitCode> {
    let args = std::env::args().collect::<Vec<_>>();
    if print_static_output(&args) {
        return Ok(ExitCode::SUCCESS);
    }
    if args.len() < 2 {
        eprintln!("Usage: outcall <tool> [args...]");
        return Ok(ExitCode::from(1));
    }

    let request_timeout = request_timeout_from_env()?;
    tokio::time::timeout(request_timeout, verify_socket_reachable(AGENT_SOCKET))
        .await
        .context("socket reachability check timed out")?
        .context(format!("agent socket not reachable at {AGENT_SOCKET}"))?;

    let checkin: CheckinData = tokio::time::timeout(
        request_timeout,
        post_json(AGENT_SOCKET, "/v1/checkin", &Empty {}, None),
    )
    .await
    .context("check-in timed out — outcalld unreachable")?
    .context("check-in rejected")?;
    info!(component = "shim", container_id = %checkin.container_id, "registered with outcalld");

    let invocation = parse_invocation(&args[1..])?;
    let mut heartbeat = Heartbeat::start(AGENT_SOCKET.to_string(), request_timeout);
    heartbeat.install_sigterm_handler()?;

    let permission = PermissionRequest {
        action_type: invocation.action_type,
        target: invocation.target.clone(),
        metadata: (!invocation.metadata.is_empty()).then_some(invocation.metadata),
    };
    let verdict_future = tokio::time::timeout(
        request_timeout,
        post_json::<_, Verdict>(
            AGENT_SOCKET,
            "/v1/permissions/check",
            &permission,
            Some(&checkin.session_token),
        ),
    );
    tokio::pin!(verdict_future);
    let verdict_result = tokio::select! {
        result = &mut verdict_future => result,
        completion = heartbeat.completion() => {
            match receive_exit(completion)? {
                HeartbeatExit::Stopped => {
                    return Ok(ExitCode::SUCCESS);
                }
                HeartbeatExit::Unreachable(error) => return Err(error),
            }
        }
    };
    let verdict = parse_verdict_result(verdict_result)?;

    debug!(
        component = "shim",
        allowed = verdict.allowed,
        matched_rule = ?verdict.matched_rule,
        reason = ?verdict.reason,
        "verdict received"
    );
    if !verdict.allowed {
        let reason = verdict.reason.as_deref().unwrap_or("blocked by policy");
        eprintln!("outcall-agent: action blocked — {reason}");
        heartbeat.stop().await?;
        return Ok(ExitCode::from(1));
    }

    info!(
        component = "shim",
        target = %invocation.target,
        matched_rule = ?verdict.matched_rule,
        "action allowed"
    );
    let Some(command) = invocation.command else {
        heartbeat.stop().await?;
        return Ok(ExitCode::SUCCESS);
    };

    let (exit_code, heartbeat_consumed) =
        match execute_command(command, heartbeat.completion()).await {
            Ok(result) => result,
            Err(CommandError::Unreachable(error)) => return Err(error),
            Err(CommandError::Action(error)) => {
                eprintln!("outcall-agent: {error:#}");
                heartbeat.stop().await?;
                return Ok(ExitCode::from(1));
            }
        };
    if !heartbeat_consumed {
        heartbeat.stop().await?;
    }
    Ok(exit_code)
}

fn parse_verdict_result(
    result: std::result::Result<Result<Verdict>, tokio::time::error::Elapsed>,
) -> Result<Verdict> {
    match result {
        Err(_) => anyhow::bail!("permission check timed out — outcalld unreachable"),
        Ok(Err(error)) => Err(error.context("permission check failed — outcalld unreachable")),
        Ok(Ok(verdict)) => Ok(verdict),
    }
}

fn print_static_output(args: &[String]) -> bool {
    match static_output(args) {
        Some(output) => {
            println!("{output}");
            true
        }
        None => false,
    }
}

/// The shim's own `--help`/`--version` output, only when the flag is the first
/// argument. A flag later in the argument vector belongs to the requested
/// program (`outcall df -h`) and must go through policy like any other call.
fn static_output(args: &[String]) -> Option<String> {
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => Some(format!("outcall-agent {}", env!("CARGO_PKG_VERSION"))),
        Some("--help" | "-h") => Some(format!(
            "outcall-agent {}\n\nUsage:\n  outcall bash <program> [args...]\n  outcall exec <program> [args...]\n  outcall <program> [args...]\n  outcall fetch <url> [method]\n  outcall file <path>",
            env!("CARGO_PKG_VERSION")
        )),
        _ => None,
    }
}

#[derive(Serialize)]
struct Empty {}

#[cfg(test)]
mod socket_path_tests {
    use super::AGENT_SOCKET;

    #[test]
    fn shim_dials_the_path_outcalld_mounts_into_containers() {
        assert_eq!(AGENT_SOCKET, outcall_api::AGENT_SOCKET_CONTAINER_PATH);
        assert_ne!(AGENT_SOCKET, outcall_api::DEFAULT_HOST_SOCKET);
    }
}

#[cfg(test)]
mod static_output_tests {
    use super::static_output;

    fn argv(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn shim_flags_print_static_output() {
        assert!(static_output(&argv(&["outcall", "--help"])).is_some());
        assert!(static_output(&argv(&["outcall", "-h"])).is_some());
        assert!(static_output(&argv(&["outcall", "--version"])).is_some());
        assert!(static_output(&argv(&["outcall", "-V"])).is_some());
    }

    #[test]
    fn program_flags_are_not_taken_as_shim_flags() {
        for call in [
            &["outcall", "df", "-h"][..],
            &["outcall", "git", "--version"],
            &["outcall", "sort", "-V", "versions.txt"],
            &["outcall", "bash", "ls", "--help"],
        ] {
            assert_eq!(static_output(&argv(call)), None, "{call:?}");
        }
    }
}
