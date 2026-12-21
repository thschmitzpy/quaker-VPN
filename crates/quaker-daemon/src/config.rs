//! Argumentos de linha de comando do daemon.

use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "quaker-daemon",
    version,
    about = "Daemon da quaker-VPN (fase 1: túnel sem criptografia)"
)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Args {
    /// Endereço da interface TUN com prefixo, ex.: 10.8.0.1/24
    #[arg(long)]
    pub tun_addr: TunAddr,

    /// Nome da interface TUN
    #[arg(long, default_value = "quaker0")]
    pub tun_name: String,

    /// MTU da TUN. Abaixo de 1500 para caber o cabeçalho IP+UDP+quaker no link físico.
    #[arg(long, default_value_t = 1420)]
    pub mtu: u16,

    /// Endereço UDP local onde o daemon escuta
    #[arg(long, default_value = "0.0.0.0:51820")]
    pub listen: SocketAddr,

    /// Endereço UDP do outro peer. Obrigatório no cliente; no servidor pode
    /// ser omitido e é aprendido a partir do primeiro pacote recebido.
    #[arg(long)]
    pub peer: Option<SocketAddr>,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct TunAddr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl FromStr for TunAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s.split_once('/').ok_or_else(|| {
            format!("esperado formato IP/prefixo, ex.: 10.8.0.1/24 (recebido \"{s}\")")
        })?;
        let addr = addr
            .parse()
            .map_err(|e| format!("IP inválido \"{addr}\": {e}"))?;
        let prefix = prefix
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("prefixo inválido \"{prefix}\" (use 0 a 32)"))?;
        Ok(Self { addr, prefix })
    }
}
