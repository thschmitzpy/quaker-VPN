//! Núcleo do protocolo quaker-VPN.
//!
//! Este crate não faz I/O: só formata, valida e cifra mensagens. Assim todo o
//! protocolo é testável sem rede nem privilégios.

pub mod crypto;
pub mod ip;
pub mod packet;
pub mod replay;
pub mod transport;
