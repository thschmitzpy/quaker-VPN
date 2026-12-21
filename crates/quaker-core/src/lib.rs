//! Núcleo do protocolo quaker-VPN.
//!
//! Este crate não faz I/O: só formata, valida e (nas próximas fases) cifra
//! mensagens. Assim todo o protocolo é testável sem rede nem privilégios.

pub mod ip;
pub mod packet;
