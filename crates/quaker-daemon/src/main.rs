//! Daemon da quaker-VPN: liga uma interface TUN a um socket UDP.

mod config;
#[cfg(target_os = "linux")]
mod tunnel;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = config::Args::parse();
    run(args).await
}

#[cfg(target_os = "linux")]
async fn run(args: config::Args) -> anyhow::Result<()> {
    tunnel::run(args).await
}

#[cfg(not(target_os = "linux"))]
async fn run(_args: config::Args) -> anyhow::Result<()> {
    anyhow::bail!("o quaker-daemon só roda em Linux (depende de /dev/net/tun)")
}
