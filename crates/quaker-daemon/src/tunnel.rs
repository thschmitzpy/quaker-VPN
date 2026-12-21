//! Fase 1: encaminhamento TUN ⇄ UDP sem criptografia.
//!
//! ```text
//!  app ──► kernel ──► TUN ──► [tun_to_udp] ──► UDP ──► rede física
//!  app ◄── kernel ◄── TUN ◄── [udp_to_tun] ◄── UDP ◄── rede física
//! ```
//!
//! Cada sentido roda numa task própria. O pacote IP vai inteiro dentro do
//! datagrama UDP, precedido do cabeçalho de `quaker_core::packet`.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use anyhow::Context;
use quaker_core::ip::{parse_ipv4, protocol_name};
use quaker_core::packet::{DataHeader, HEADER_LEN, decode_data, encode_data};
use tokio::net::UdpSocket;
use tracing::{debug, info, trace, warn};
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::config::Args;

/// Maior pacote IP possível; o buffer cobre qualquer MTU.
const MAX_PACKET: usize = 65535;

pub async fn run(args: Args) -> anyhow::Result<()> {
    let tun = DeviceBuilder::new()
        .name(args.tun_name.clone())
        .ipv4(args.tun_addr.addr, args.tun_addr.prefix, None)
        .mtu(args.mtu)
        .build_async()
        .context("falha ao criar a interface TUN (o binário tem CAP_NET_ADMIN?)")?;
    let udp = UdpSocket::bind(args.listen)
        .await
        .with_context(|| format!("falha ao abrir UDP em {}", args.listen))?;

    info!(
        tun = %args.tun_name,
        addr = %format!("{}/{}", args.tun_addr.addr, args.tun_addr.prefix),
        mtu = args.mtu,
        listen = %args.listen,
        peer = ?args.peer,
        "túnel no ar (fase 1: SEM criptografia)"
    );

    let tun = Arc::new(tun);
    let udp = Arc::new(udp);
    let peer = Arc::new(PeerEndpoint::new(args.peer));

    let mut outbound = tokio::spawn(tun_to_udp(tun.clone(), udp.clone(), peer.clone()));
    let mut inbound = tokio::spawn(udp_to_tun(tun, udp, peer));

    tokio::select! {
        res = &mut outbound => res.context("task TUN→UDP abortou")??,
        res = &mut inbound => res.context("task UDP→TUN abortou")??,
        _ = tokio::signal::ctrl_c() => info!("Ctrl+C recebido, encerrando"),
    }
    Ok(())
}

/// Endereço UDP atual do outro lado do túnel.
///
/// No servidor ele começa vazio e é atualizado a cada datagrama válido
/// (roaming, como no WireGuard). ATENÇÃO: sem autenticação, qualquer um que
/// mande um datagrama bem formado sequestra o túnel. Na fase 3 a atualização
/// só acontece depois de o pacote passar pela verificação do Poly1305.
struct PeerEndpoint(RwLock<Option<SocketAddr>>);

impl PeerEndpoint {
    fn new(initial: Option<SocketAddr>) -> Self {
        Self(RwLock::new(initial))
    }

    fn get(&self) -> Option<SocketAddr> {
        *self.0.read().unwrap()
    }

    fn update(&self, from: SocketAddr) {
        if self.get() == Some(from) {
            return;
        }
        let old = self.0.write().unwrap().replace(from);
        info!(?old, new = %from, "endpoint do peer atualizado");
    }
}

async fn tun_to_udp(
    tun: Arc<AsyncDevice>,
    udp: Arc<UdpSocket>,
    peer: Arc<PeerEndpoint>,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut datagram = Vec::with_capacity(HEADER_LEN + MAX_PACKET);
    let mut counter: u64 = 0;

    loop {
        let n = tun.recv(&mut buf).await.context("erro lendo da TUN")?;
        let packet = &buf[..n];

        let Some(dst) = peer.get() else {
            debug!(bytes = n, "nenhum peer conhecido ainda; pacote descartado");
            continue;
        };

        log_packet("tun→udp", packet);
        let header = DataHeader {
            receiver_index: 0,
            counter,
        };
        encode_data(header, packet, &mut datagram);
        counter += 1;

        if let Err(e) = udp.send_to(&datagram, dst).await {
            warn!(%dst, "falha ao enviar datagrama: {e}");
        }
    }
}

async fn udp_to_tun(
    tun: Arc<AsyncDevice>,
    udp: Arc<UdpSocket>,
    peer: Arc<PeerEndpoint>,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; HEADER_LEN + MAX_PACKET];

    loop {
        let (n, from) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!("erro recebendo UDP: {e}");
                continue;
            }
        };

        let (header, packet) = match decode_data(&buf[..n]) {
            Ok(v) => v,
            Err(e) => {
                warn!(%from, "datagrama inválido descartado: {e}");
                continue;
            }
        };
        peer.update(from);

        if packet.is_empty() {
            continue;
        }
        trace!(counter = header.counter, "datagrama recebido");
        log_packet("udp→tun", packet);
        tun.send(packet).await.context("erro escrevendo na TUN")?;
    }
}

fn log_packet(direction: &str, packet: &[u8]) {
    match parse_ipv4(packet) {
        Some(ip) => debug!(
            direction,
            src = %ip.src,
            dst = %ip.dst,
            proto = protocol_name(ip.protocol),
            len = ip.total_len,
        ),
        None => debug!(direction, bytes = packet.len(), "pacote não IPv4"),
    }
}
