use crate::{cmd::*, error::Error, settings::Settings, stats::StatsSnapshot, Result};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Stats command. Retrieve LoRaWAN, RF and service statistics from the
/// running gateway's stats endpoint.
#[derive(Debug, clap::Args)]
pub struct Cmd {
    /// Print raw Prometheus metrics instead of JSON
    #[arg(long)]
    pub prometheus: bool,
}

impl Cmd {
    pub async fn run(&self, settings: Settings) -> Result {
        let addr = SocketAddr::try_from(&settings.metrics.listen)?;
        let path = if self.prometheus {
            "/metrics"
        } else {
            "/stats"
        };
        let body = http_get(addr, path).await?;
        if self.prometheus {
            print!("{body}");
            Ok(())
        } else {
            let snapshot: StatsSnapshot = serde_json::from_str(&body)?;
            print_json(&snapshot)
        }
    }
}

async fn http_get(addr: SocketAddr, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect(addr).await.map_err(|err| {
        Error::custom(format!(
            "failed to connect to stats endpoint at {addr}: {err}"
        ))
    })?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;

    let (head, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::custom("invalid stats response"))?;
    let status = head.lines().next().unwrap_or_default();
    if !status.contains(" 200 ") {
        return Err(Error::custom(format!("stats request failed: {status}")));
    }
    Ok(body.to_string())
}
