//! A minimal local HTTP server exposing gateway statistics.
//!
//! * `GET /`        - Web dashboard (`dashboard/index.html`)
//! * `GET /metrics` - Prometheus text exposition format
//! * `GET /stats`   - JSON [`StatsSnapshot`](super::StatsSnapshot)
//!
//! Responses carry permissive CORS headers so a single dashboard page can
//! poll several gateways. All endpoints are read-only.
//!
//! The server is intentionally tiny (no HTTP library dependency) since it
//! only serves two read-only documents to local scrapers and the CLI.
use super::{prometheus, stats, StatsSnapshot};
use crate::{settings::MetricsSettings, Result};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};
use tracing::{debug, info, warn};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REQUEST_SIZE: usize = 8 * 1024;
const DASHBOARD: &str = include_str!("../../dashboard/index.html");

/// Runs the stats HTTP server and the optional periodic summary logger until
/// shutdown. Failure to bind the listen address is logged but is not fatal so
/// that a port conflict never stops packet forwarding.
#[tracing::instrument(name = "stats", skip_all)]
pub async fn run(shutdown: &triggered::Listener, settings: &MetricsSettings) -> Result {
    if settings.disable {
        info!("disabled");
        return Ok(());
    }
    tokio::join!(
        serve(shutdown, settings),
        log_summaries(shutdown, settings.log_interval),
    );
    Ok(())
}

async fn serve(shutdown: &triggered::Listener, settings: &MetricsSettings) {
    let listen_addr = match SocketAddr::try_from(&settings.listen) {
        Ok(addr) => addr,
        Err(err) => {
            warn!(%err, "invalid metrics listen address, stats server not started");
            return;
        }
    };
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            warn!(%err, listen = %listen_addr, "failed to bind, stats server not started");
            return;
        }
    };
    info!(listen = %listen_addr, "starting");
    loop {
        tokio::select! {
            _ = shutdown.clone() => {
                info!("shutting down");
                return;
            },
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tokio::spawn(async move {
                        match timeout(REQUEST_TIMEOUT, handle_connection(stream)).await {
                            Ok(Ok(())) => (),
                            Ok(Err(err)) => debug!(%peer, %err, "stats request failed"),
                            Err(_) => debug!(%peer, "stats request timed out"),
                        }
                    });
                }
                Err(err) => warn!(%err, "failed to accept stats connection"),
            }
        }
    }
}

async fn handle_connection(mut stream: TcpStream) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    // Read until end of request headers; no request bodies are supported
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_SIZE {
            return respond(&mut stream, "413 Payload Too Large", "text/plain", "").await;
        }
    }
    let request = String::from_utf8_lossy(&buf);
    let mut parts = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let (method, target) = (parts.next(), parts.next().unwrap_or("/"));
    let path = target.split('?').next().unwrap_or(target);

    if method == Some("OPTIONS") {
        // CORS preflight
        return respond(&mut stream, "204 No Content", "text/plain", "").await;
    }
    if !matches!(method, Some("GET") | Some("HEAD")) {
        return respond(&mut stream, "405 Method Not Allowed", "text/plain", "").await;
    }
    let head_only = method == Some("HEAD");
    let (content_type, body) = match path {
        "/metrics" => (
            "text/plain; version=0.0.4; charset=utf-8",
            prometheus::render(&stats().snapshot()),
        ),
        "/stats" | "/stats.json" => (
            "application/json",
            serde_json::to_string(&stats().snapshot()).unwrap_or_default(),
        ),
        "/" | "/index.html" | "/dashboard" => ("text/html; charset=utf-8", DASHBOARD.to_string()),
        _ => return respond(&mut stream, "404 Not Found", "text/plain", "not found\n").await,
    };
    let body = if head_only { "" } else { body.as_str() };
    respond(&mut stream, "200 OK", content_type, body).await
}

async fn respond(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, HEAD, OPTIONS\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

/// Periodically logs a one line summary of activity over the last interval.
async fn log_summaries(shutdown: &triggered::Listener, interval_secs: u64) {
    if interval_secs == 0 {
        return;
    }
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
    // The first tick completes immediately
    interval.tick().await;
    let mut previous = stats().snapshot();
    loop {
        tokio::select! {
            _ = shutdown.clone() => return,
            _ = interval.tick() => {
                let current = stats().snapshot();
                log_summary(&previous, &current);
                previous = current;
            }
        }
    }
}

fn log_summary(prev: &StatsSnapshot, cur: &StatsSnapshot) {
    let delta = |cur: u64, prev: u64| cur.saturating_sub(prev);
    let dl_sent = |s: &StatsSnapshot| s.downlink.rx1_sent + s.downlink.rx2_sent;
    let rx_bad = |s: &StatsSnapshot| s.uplink.crc_fail + s.uplink.invalid_datarate;
    // Mean signal over the interval from the change in running sums
    let interval_mean = |cur: &super::Summary, prev: &super::Summary| {
        let n = cur.count.saturating_sub(prev.count);
        (n > 0).then(|| format!("{:.1}", (cur.sum() - prev.sum()) / n as f64))
    };
    info!(
        rx_ok = delta(cur.uplink.received, prev.uplink.received),
        rx_bad = delta(rx_bad(cur), rx_bad(prev)),
        forwarded = delta(cur.uplink.forwarded, prev.uplink.forwarded),
        downlinks = delta(dl_sent(cur), dl_sent(prev)),
        downlink_failures = delta(cur.downlink.failed, prev.downlink.failed),
        witnesses = delta(cur.poc.witnesses_submitted, prev.poc.witnesses_submitted),
        rssi_mean = interval_mean(&cur.rf.rssi, &prev.rf.rssi).unwrap_or_default(),
        snr_mean = interval_mean(&cur.rf.snr, &prev.rf.snr).unwrap_or_default(),
        router_connected = cur.router.connected,
        router_queue = cur.router.queue_len,
        "stats summary"
    );
}
