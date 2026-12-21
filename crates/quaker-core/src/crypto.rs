use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEY_LEN: usize = 32;

const LABEL_CLIENT_TO_SERVER: &[u8] = b"quaker-v1 psk client->server";
const LABEL_SERVER_TO_CLIENT: &[u8] = b"quaker-v1 psk server->client";

/// Chave simétrica de 256 bits. É zerada da memória ao sair de escopo e não
/// aparece em logs (`Debug` mascarado).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("chave não está em base64 válido")]
    Base64,
    #[error("chave deve ter {KEY_LEN} bytes, mas tem {0}")]
    Length(usize),
}

impl Key {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(encoded: &str) -> Result<Self, KeyError> {
        let mut decoded = BASE64
            .decode(encoded.trim())
            .map_err(|_| KeyError::Base64)?;
        let result = <[u8; KEY_LEN]>::try_from(decoded.as_slice())
            .map(Self)
            .map_err(|_| KeyError::Length(decoded.len()));
        decoded.zeroize();
        result
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<oculta>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug)]
pub struct DirectionalKeys {
    pub send: Key,
    pub recv: Key,
}

pub fn derive_directional_keys(psk: &Key, role: Role) -> DirectionalKeys {
    let hkdf = Hkdf::<Sha256>::new(None, psk.as_bytes());
    let client_to_server = expand(&hkdf, LABEL_CLIENT_TO_SERVER);
    let server_to_client = expand(&hkdf, LABEL_SERVER_TO_CLIENT);

    match role {
        Role::Client => DirectionalKeys {
            send: client_to_server,
            recv: server_to_client,
        },
        Role::Server => DirectionalKeys {
            send: server_to_client,
            recv: client_to_server,
        },
    }
}

fn expand(hkdf: &Hkdf<Sha256>, label: &[u8]) -> Key {
    let mut okm = [0u8; KEY_LEN];
    hkdf.expand(label, &mut okm)
        .expect("32 bytes estão bem abaixo do limite do HKDF-SHA256");
    let key = Key(okm);
    okm.zeroize();
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn psk() -> Key {
        Key::from_bytes([7; KEY_LEN])
    }

    #[test]
    fn envio_de_um_lado_e_recepcao_do_outro() {
        let client = derive_directional_keys(&psk(), Role::Client);
        let server = derive_directional_keys(&psk(), Role::Server);

        assert_eq!(client.send.as_bytes(), server.recv.as_bytes());
        assert_eq!(server.send.as_bytes(), client.recv.as_bytes());
    }

    #[test]
    fn direcoes_tem_chaves_diferentes_da_psk_e_entre_si() {
        let keys = derive_directional_keys(&psk(), Role::Client);

        assert_ne!(keys.send.as_bytes(), keys.recv.as_bytes());
        assert_ne!(keys.send.as_bytes(), psk().as_bytes());
        assert_ne!(keys.recv.as_bytes(), psk().as_bytes());
    }

    #[test]
    fn le_chave_em_base64() {
        let encoded = BASE64.encode([1u8; KEY_LEN]);
        let key = Key::from_base64(&format!("  {encoded}\n")).unwrap();
        assert_eq!(key.as_bytes(), &[1u8; KEY_LEN]);
    }

    #[test]
    fn rejeita_base64_invalido_e_tamanho_errado() {
        assert_eq!(
            Key::from_base64("isto não é base64!").unwrap_err(),
            KeyError::Base64
        );
        let curta = BASE64.encode([1u8; 16]);
        assert_eq!(Key::from_base64(&curta).unwrap_err(), KeyError::Length(16));
    }

    #[test]
    fn debug_nao_vaza_a_chave() {
        assert_eq!(format!("{:?}", psk()), "Key(<oculta>)");
    }
}
