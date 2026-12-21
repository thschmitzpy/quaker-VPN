//! Fase 2: encaminhamento TUN ⇄ UDP cifrado com ChaCha20-Poly1305.
//!
//! ```text
//!  app ──► kernel ──► TUN ──► [tun_to_udp: Sealer] ──► UDP ──► rede física
//!  app ◄── kernel ◄── TUN ◄── [udp_to_tun: Opener] ◄── UDP ◄── rede física
//! ```
//!
//! Cada sentido roda numa task própria e é dono exclusivo do seu estado
//! criptográfico: o `Sealer` (chave de envio + contador) vive só na task de
//! saída e o `Opener` (chave de recepção + janela anti-replay) só na de
//! entrada. Nada de cripto é compartilhado entre as tasks.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use quaker_core::crypto::{Key, derive_directional_keys};
use quaker_core::ip::{parse_ipv4, protocol_name};
use quaker_core::transport::{OVERHEAD, Opener, Sealer, TransportError};
use tokio::net::UdpSocket;
use tracing::{debug, info, trace, warn};
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::config::Args;

/// Maior pacote IP possível; o buffer cobre qualquer MTU.
const MAX_PACKET: usize = 65535;

pub async fn run(args: Args) -> anyhow::Result<()> {
    let psk = load_key(&args)?;
    let keys = derive_directional_keys(&psk, args.role.into());
    drop(psk);

    let sealer = Sealer::new(&keys.send, 0, initial_counter()?);
    let opener = Opener::new(&keys.recv);
    drop(keys);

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
        role = ?args.role,
        tun = %args.tun_name,
        addr = %format!("{}/{}", args.tun_addr.addr, args.tun_addr.prefix),
        mtu = args.mtu,
        listen = %args.listen,
        peer = ?args.peer,
        "túnel no ar (fase 2: ChaCha20-Poly1305 com PSK)"
    );

    let tun = Arc::new(tun);
    let udp = Arc::new(udp);
    let peer = Arc::new(PeerEndpoint::new(args.peer));

    let mut outbound = tokio::spawn(tun_to_udp(tun.clone(), udp.clone(), peer.clone(), sealer));
    let mut inbound = tokio::spawn(udp_to_tun(tun, udp, peer, opener));

    tokio::select! {
        res = &mut outbound => res.context("task TUN→UDP abortou")??,
        res = &mut inbound => res.context("task UDP→TUN abortou")??,
        _ = tokio::signal::ctrl_c() => info!("Ctrl+C recebido, encerrando"),
    }
    Ok(())
}

fn load_key(args: &Args) -> anyhow::Result<Key> {
    let path = &args.key_file;
    let encoded = std::fs::read_to_string(path)
        .with_context(|| format!("falha ao ler a chave em {}", path.display()))?;
    Key::from_base64(&encoded).with_context(|| format!("chave inválida em {}", path.display()))
}

/// O contador de envio começa no horário atual em nanossegundos.
///
/// Com PSK fixa, a chave de envio é sempre a mesma entre execuções. Se o
/// contador recomeçasse do zero a cada restart, os primeiros nonces seriam
/// reutilizados com a mesma chave. Partindo do relógio, um restart sempre
/// continua acima do último valor usado (desde que o relógio não volte para
/// trás). A fase 3 resolve isso de vez: cada sessão terá chaves novas.
fn initial_counter() -> anyhow::Result<u64> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("relógio do sistema está antes de 1970")?
        .as_nanos();
    u64::try_from(nanos).context("relógio do sistema fora do intervalo de u64")
}

/// Endereço UDP atual do outro lado do túnel.
///
/// No servidor ele começa vazio e é atualizado a cada datagrama válido
/// (roaming, como no WireGuard). Desde a fase 2 a atualização só acontece
/// depois de o pacote passar pela tag Poly1305 e pela janela anti-replay, então
/// quem não tem a PSK não consegue redirecionar o túnel.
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
    mut sealer: Sealer,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut datagram = Vec::with_capacity(OVERHEAD + MAX_PACKET);

    loop {
        let n = tun.recv(&mut buf).await.context("erro lendo da TUN")?;
        let packet = &buf[..n];

        let Some(dst) = peer.get() else {
            debug!(bytes = n, "nenhum peer conhecido ainda; pacote descartado");
            continue;
        };

        log_packet("tun→udp", packet);
        let counter = sealer
            .seal(packet, &mut datagram)
            .context("não foi possível cifrar")?;
        trace!(counter, bytes = datagram.len(), "datagrama cifrado");

        if let Err(e) = udp.send_to(&datagram, dst).await {
            warn!(%dst, "falha ao enviar datagrama: {e}");
        }
    }
}

async fn udp_to_tun(
    tun: Arc<AsyncDevice>,
    udp: Arc<UdpSocket>,
    peer: Arc<PeerEndpoint>,
    mut opener: Opener,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; OVERHEAD + MAX_PACKET];

    loop {
        let (n, from) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!("erro recebendo UDP: {e}");
                continue;
            }
        };

        let (header, packet) = match opener.open(&mut buf[..n]) {
            Ok(v) => v,
            Err(e @ TransportError::Replay(_)) => {
                debug!(%from, "datagrama descartado: {e}");
                continue;
            }
            Err(e) => {
                warn!(%from, "datagrama descartado: {e}");
                continue;
            }
        };
        peer.update(from);

        if packet.is_empty() {
            continue;
        }
        trace!(counter = header.counter, "datagrama autenticado");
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
