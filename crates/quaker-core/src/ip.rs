//! Leitura mínima de cabeçalhos IPv4, só para logs e diagnóstico.
//!
//! O túnel não depende disto: os pacotes atravessam inteiros, sem
//! interpretação. Serve para enxergar o que está passando pela TUN.

use std::net::Ipv4Addr;

const IPV4_MIN_HEADER: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Summary {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub total_len: u16,
}

/// Extrai origem, destino e protocolo de um pacote IPv4. Devolve `None` para
/// IPv6 ou dados truncados.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4Summary> {
    if packet.len() < IPV4_MIN_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Summary {
        total_len: u16::from_be_bytes([packet[2], packet[3]]),
        protocol: packet[9],
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    })
}

pub fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        _ => "outro",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Echo request ICMP de 10.8.0.2 para 10.8.0.1 (cabeçalho IPv4 de 20 bytes).
    const ICMP_PING: [u8; 20] = [
        0x45, 0x00, 0x00, 0x54, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 8, 0, 2, 10, 8,
        0, 1,
    ];

    #[test]
    fn le_cabecalho_ipv4() {
        let summary = parse_ipv4(&ICMP_PING).unwrap();

        assert_eq!(summary.src, Ipv4Addr::new(10, 8, 0, 2));
        assert_eq!(summary.dst, Ipv4Addr::new(10, 8, 0, 1));
        assert_eq!(protocol_name(summary.protocol), "ICMP");
        assert_eq!(summary.total_len, 84);
    }

    #[test]
    fn ignora_ipv6() {
        let mut packet = ICMP_PING;
        packet[0] = 0x60;
        assert_eq!(parse_ipv4(&packet), None);
    }

    #[test]
    fn ignora_pacote_truncado() {
        assert_eq!(parse_ipv4(&ICMP_PING[..10]), None);
    }
}
