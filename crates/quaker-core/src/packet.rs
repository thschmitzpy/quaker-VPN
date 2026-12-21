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

/// Cabeçalho de uma mensagem `Data`. Viaja em claro, mas entra como
/// *associated data* na cifra: alterar qualquer byte dele invalida a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataHeader {
    pub receiver_index: u32,
    pub counter: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("datagrama curto demais: {0} bytes")]
    TooShort(usize),
    #[error("tipo de mensagem desconhecido: {0}")]
    UnknownType(u8),
}

impl DataHeader {
    /// Acrescenta o cabeçalho serializado ao fim de `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(MessageType::Data as u8);
        out.extend_from_slice(&self.receiver_index.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
    }

    /// Lê o cabeçalho do início de um datagrama.
    pub fn parse(datagram: &[u8]) -> Result<Self, PacketError> {
        if datagram.len() < HEADER_LEN {
            return Err(PacketError::TooShort(datagram.len()));
        }
        match MessageType::try_from(datagram[0])? {
            MessageType::Data => {}
        }

        Ok(Self {
            receiver_index: u32::from_le_bytes(datagram[1..5].try_into().unwrap()),
            counter: u64::from_le_bytes(datagram[5..HEADER_LEN].try_into().unwrap()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserva_campos() {
        let header = DataHeader {
            receiver_index: 0xDEAD_BEEF,
            counter: u64::MAX - 1,
        };
        let mut buf = Vec::new();

        header.write(&mut buf);

        assert_eq!(buf.len(), HEADER_LEN);
        assert_eq!(DataHeader::parse(&buf), Ok(header));
    }

    #[test]
    fn campos_sao_little_endian() {
        let mut buf = Vec::new();
        DataHeader {
            receiver_index: 1,
            counter: 2,
        }
        .write(&mut buf);

        assert_eq!(buf, [4, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn rejeita_datagrama_curto() {
        assert_eq!(DataHeader::parse(&[4, 0, 0]), Err(PacketError::TooShort(3)));
    }

    #[test]
    fn rejeita_tipo_desconhecido() {
        let mut datagram = [0u8; HEADER_LEN];
        datagram[0] = 99;
        assert_eq!(
            DataHeader::parse(&datagram),
            Err(PacketError::UnknownType(99))
        );
    }
}
