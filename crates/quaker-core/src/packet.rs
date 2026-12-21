use thiserror::Error;

/// Tamanho do cabeçalho de uma mensagem `Data`.
pub const HEADER_LEN: usize = 1 + 4 + 8;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Data = 4,
}

impl TryFrom<u8> for MessageType {
    type Error = PacketError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            4 => Ok(Self::Data),
            other => Err(PacketError::UnknownType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataHeader {
    pub receiver_index: u32,
    pub counter: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("datagrama curto demais: {0} bytes (mínimo {HEADER_LEN})")]
    TooShort(usize),
    #[error("tipo de mensagem desconhecido: {0}")]
    UnknownType(u8),
}

/// Monta uma mensagem `Data` em `out`, reaproveitando a alocação do buffer.
pub fn encode_data(header: DataHeader, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(HEADER_LEN + payload.len());
    out.push(MessageType::Data as u8);
    out.extend_from_slice(&header.receiver_index.to_le_bytes());
    out.extend_from_slice(&header.counter.to_le_bytes());
    out.extend_from_slice(payload);
}

/// Lê uma mensagem `Data`, devolvendo o cabeçalho e uma fatia do payload
/// (sem cópia).
pub fn decode_data(datagram: &[u8]) -> Result<(DataHeader, &[u8]), PacketError> {
    if datagram.len() < HEADER_LEN {
        return Err(PacketError::TooShort(datagram.len()));
    }
    match MessageType::try_from(datagram[0])? {
        MessageType::Data => {}
    }

    let receiver_index = u32::from_le_bytes(datagram[1..5].try_into().unwrap());
    let counter = u64::from_le_bytes(datagram[5..HEADER_LEN].try_into().unwrap());
    let header = DataHeader {
        receiver_index,
        counter,
    };
    Ok((header, &datagram[HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserva_cabecalho_e_payload() {
        let header = DataHeader {
            receiver_index: 0xDEAD_BEEF,
            counter: u64::MAX - 1,
        };
        let payload = b"pacote ip qualquer";
        let mut buf = Vec::new();

        encode_data(header, payload, &mut buf);
        let (decoded, body) = decode_data(&buf).unwrap();

        assert_eq!(buf.len(), HEADER_LEN + payload.len());
        assert_eq!(decoded, header);
        assert_eq!(body, payload);
    }

    #[test]
    fn campos_sao_little_endian() {
        let mut buf = Vec::new();
        let header = DataHeader {
            receiver_index: 1,
            counter: 2,
        };
        encode_data(header, &[], &mut buf);

        assert_eq!(buf, [4, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn payload_vazio_e_valido() {
        let mut buf = Vec::new();
        let header = DataHeader {
            receiver_index: 0,
            counter: 0,
        };
        encode_data(header, &[], &mut buf);

        let (_, body) = decode_data(&buf).unwrap();
        assert!(body.is_empty());
    }

    #[test]
    fn rejeita_datagrama_curto() {
        assert_eq!(decode_data(&[4, 0, 0]), Err(PacketError::TooShort(3)));
    }

    #[test]
    fn rejeita_tipo_desconhecido() {
        let mut datagram = [0u8; HEADER_LEN];
        datagram[0] = 99;
        assert_eq!(decode_data(&datagram), Err(PacketError::UnknownType(99)));
    }
}
