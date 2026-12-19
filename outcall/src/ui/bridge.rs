use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::http::{RequestDecision, read_and_validate, read_before, write_plain_response};
use crate::daemon_client::daemon_raw_http_request_via_exec;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) enum BridgeBackend {
    Unix(PathBuf),
    DockerExec { socket: String },
}

/// How long a client has to send its complete request (headers and body).
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

pub(super) fn bridge_connection(
    tcp: TcpStream,
    backend: &BridgeBackend,
    port: u16,
    token: &str,
) -> Result<()> {
    bridge_connection_with_deadline(tcp, backend, port, token, REQUEST_DEADLINE)
}

pub(super) fn bridge_connection_with_deadline(
    mut tcp: TcpStream,
    backend: &BridgeBackend,
    port: u16,
    token: &str,
    request_deadline: Duration,
) -> Result<()> {
    tcp.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    let deadline = Instant::now() + request_deadline;

    let request = match read_and_validate(&mut tcp, port, token, deadline)? {
        RequestDecision::Forward(request) => request,
        RequestDecision::Reject {
            status,
            reason,
            body,
        } => return write_plain_response(&mut tcp, status, reason, body),
    };

    let remaining = request
        .content_length
        .saturating_sub(request.buffered_body.len());
    let mut body = request.buffered_body;
    body.reserve(remaining);
    let mut copied = 0;
    let mut chunk = [0u8; 8192];
    while copied < remaining {
        let wanted = (remaining - copied).min(chunk.len());
        let count = read_before(&mut tcp, &mut chunk[..wanted], deadline)?;
        if count == 0 {
            anyhow::bail!(
                "client closed after {copied} request-body bytes; expected {remaining} more"
            );
        }
        body.extend_from_slice(&chunk[..count]);
        copied += count;
    }

    match backend {
        BridgeBackend::Unix(socket_path) => {
            let mut unix = std::os::unix::net::UnixStream::connect(socket_path)
                .context("failed to connect to host socket")?;
            unix.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
            unix.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
            unix.write_all(&request.headers)?;
            unix.write_all(&body)?;
            unix.shutdown(Shutdown::Write)?;
            io::copy(&mut unix, &mut tcp)?;
        }
        BridgeBackend::DockerExec { socket } => {
            let body = (request.content_length > 0).then_some(body);
            let response = match daemon_raw_http_request_via_exec(
                socket,
                &request.method,
                &request.path,
                &request.forwarded_headers,
                body,
            ) {
                Ok(response) => response,
                Err(error) => {
                    write_plain_response(
                        &mut tcp,
                        502,
                        "Bad Gateway",
                        "The dashboard could not reach the daemon API.",
                    )?;
                    return Err(error.context("Docker dashboard transport failed"));
                }
            };
            tcp.write_all(&response)?;
        }
    }
    tcp.shutdown(Shutdown::Write)?;
    Ok(())
}
