use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use thiserror::Error;

use crate::crypto::Key;
use crate::packet::{DataHeader, HEADER_LEN, PacketError};
use crate::replay::ReplayWindow;

pub const TAG_LEN: usize = 16;

/// Bytes que o túnel acrescenta a cada pacote IP.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// A partir deste contador a chave precisa ser trocada (rekey, fase 4).
/// A folga abaixo de `u64::MAX` é a mesma do WireGuard.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransportError {
    #[error(transparent)]
    Packet(#[from] PacketError),
    #[error("falha de autenticação: chave errada ou pacote adulterado")]
    Auth,
    #[error("pacote repetido ou antigo demais (contador {0})")]
    Replay(u64),
    #[error("contador esgotado: é preciso trocar a chave")]
    CounterExhausted,
}

fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::from(bytes)
}

/// Lado que cifra: dono da chave de envio e do contador.
pub struct Sealer {
    cipher: ChaCha20Poly1305,
    receiver_index: u32,
    counter: u64,
}

impl Sealer {
    pub fn new(key: &Key, receiver_index: u32, initial_counter: u64) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.as_bytes().into()),
            receiver_index,
            counter: initial_counter,
        }
    }

    /// Cifra `plaintext` e escreve o datagrama completo em `out`, reaproveitando
    /// a alocação. Devolve o contador usado.
    pub fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<u64, TransportError> {
        if self.counter >= REJECT_AFTER_MESSAGES {
            return Err(TransportError::CounterExhausted);
        }
        let counter = self.counter;
        let header = DataHeader {
            receiver_index: self.receiver_index,
            counter,
        };

        out.clear();
        out.reserve(OVERHEAD + plaintext.len());
        header.write(out);
        out.extend_from_slice(plaintext);

        let (aad, body) = out.split_at_mut(HEADER_LEN);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce(counter), aad, body.into())
            .expect("pacote IP está muito abaixo do limite de tamanho do ChaCha20");
        out.extend_from_slice(&tag);

        self.counter += 1;
        Ok(counter)
    }
}

/// Lado que decifra: dono da chave de recepção e da janela anti-replay.
pub struct Opener {
    cipher: ChaCha20Poly1305,
    replay: ReplayWindow,
}

impl Opener {
    pub fn new(key: &Key) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.as_bytes().into()),
            replay: ReplayWindow::new(),
        }
    }

    /// Autentica e decifra o datagrama **no próprio buffer**, devolvendo o
    /// cabeçalho e o pacote IP em claro.
    ///
    /// Ordem importa: primeiro a tag, depois a janela anti-replay (ver
    /// `ReplayWindow::check_and_update`).
    pub fn open<'a>(
        &mut self,
        datagram: &'a mut [u8],
    ) -> Result<(DataHeader, &'a [u8]), TransportError> {
        let header = DataHeader::parse(datagram)?;
        if datagram.len() < OVERHEAD {
            return Err(PacketError::TooShort(datagram.len()).into());
        }
        if header.counter >= REJECT_AFTER_MESSAGES {
            return Err(TransportError::Replay(header.counter));
        }

        let (aad, rest) = datagram.split_at_mut(HEADER_LEN);
        let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = Tag::try_from(&*tag).expect("fatia tem exatamente TAG_LEN bytes");
        self.cipher
            .decrypt_inout_detached(&nonce(header.counter), aad, body.into(), &tag)
            .map_err(|_| TransportError::Auth)?;

        if !self.replay.check_and_update(header.counter) {
            return Err(TransportError::Replay(header.counter));
        }
        Ok((header, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Role, derive_directional_keys};

    const PSK: [u8; 32] = [42; 32];
    const IP_PACKET: &[u8] = b"\x45\x00 pacote ip de mentira";

    fn pair() -> (Sealer, Opener) {
        let client = derive_directional_keys(&Key::from_bytes(PSK), Role::Client);
        let server = derive_directional_keys(&Key::from_bytes(PSK), Role::Server);
        (
            Sealer::new(&client.send, 0, 1000),
            Opener::new(&server.recv),
        )
    }

    #[test]
    fn roundtrip_cifra_e_decifra() {
        let (mut sealer, mut opener) = pair();
        let mut datagram = Vec::new();

        let counter = sealer.seal(IP_PACKET, &mut datagram).unwrap();
        assert_eq!(counter, 1000);
        assert_eq!(datagram.len(), OVERHEAD + IP_PACKET.len());

        let (header, plain) = opener.open(&mut datagram).unwrap();
        assert_eq!(header.counter, 1000);
        assert_eq!(plain, IP_PACKET);
    }

    #[test]
    fn texto_claro_nao_aparece_no_datagrama() {
        let (mut sealer, _) = pair();
        let mut datagram = Vec::new();
        sealer.seal(IP_PACKET, &mut datagram).unwrap();

        let body = &datagram[HEADER_LEN..datagram.len() - TAG_LEN];
        assert_ne!(body, IP_PACKET);
    }

    #[test]
    fn contador_incrementa_e_nonces_nao_repetem() {
        let (mut sealer, _) = pair();
        let (mut a, mut b) = (Vec::new(), Vec::new());

        sealer.seal(IP_PACKET, &mut a).unwrap();
        sealer.seal(IP_PACKET, &mut b).unwrap();

        assert_ne!(a[HEADER_LEN..], b[HEADER_LEN..]);
    }

    #[test]
    fn rejeita_ciphertext_adulterado() {
        let (mut sealer, mut opener) = pair();
        let mut datagram = Vec::new();
        sealer.seal(IP_PACKET, &mut datagram).unwrap();

        datagram[HEADER_LEN] ^= 0x01;
        assert_eq!(opener.open(&mut datagram), Err(TransportError::Auth));
    }

    #[test]
    fn rejeita_cabecalho_adulterado() {
        let (mut sealer, mut opener) = pair();
        let mut datagram = Vec::new();
        sealer.seal(IP_PACKET, &mut datagram).unwrap();

        // Trocar o contador muda o nonce e o associated data.
        datagram[5] ^= 0x01;
        assert_eq!(opener.open(&mut datagram), Err(TransportError::Auth));
    }

    #[test]
    fn rejeita_chave_da_direcao_errada() {
        let client = derive_directional_keys(&Key::from_bytes(PSK), Role::Client);
        let mut sealer = Sealer::new(&client.send, 0, 0);
        let mut opener = Opener::new(&client.send);
        let mut wrong = Opener::new(&client.recv);
        let mut datagram = Vec::new();
        sealer.seal(IP_PACKET, &mut datagram).unwrap();

        let mut copy = datagram.clone();
        assert_eq!(wrong.open(&mut copy), Err(TransportError::Auth));
        assert!(opener.open(&mut datagram).is_ok());
    }

    #[test]
    fn rejeita_replay() {
        let (mut sealer, mut opener) = pair();
        let mut datagram = Vec::new();
        sealer.seal(IP_PACKET, &mut datagram).unwrap();
        let captured = datagram.clone();

        assert!(opener.open(&mut datagram).is_ok());
        let mut replayed = captured;
        assert_eq!(
            opener.open(&mut replayed),
            Err(TransportError::Replay(1000))
        );
    }

    #[test]
    fn rejeita_datagrama_sem_espaco_para_tag() {
        let (_, mut opener) = pair();
        let mut datagram = Vec::new();
        DataHeader {
            receiver_index: 0,
            counter: 0,
        }
        .write(&mut datagram);
        datagram.extend_from_slice(&[0; TAG_LEN - 1]);

        assert_eq!(
            opener.open(&mut datagram),
            Err(TransportError::Packet(PacketError::TooShort(OVERHEAD - 1)))
        );
    }

    #[test]
    fn recusa_cifrar_depois_do_limite() {
        let client = derive_directional_keys(&Key::from_bytes(PSK), Role::Client);
        let mut sealer = Sealer::new(&client.send, 0, REJECT_AFTER_MESSAGES);

        assert_eq!(
            sealer.seal(IP_PACKET, &mut Vec::new()),
            Err(TransportError::CounterExhausted)
        );
    }
}
