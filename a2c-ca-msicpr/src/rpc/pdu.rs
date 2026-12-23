//! The protocol data units of connection-oriented RPC (C706 Section 12.6,
//! MS-RPCE Section 2.2.2).

use super::Error;

pub const HEADER_LEN: usize = 16;
/// The header of a request or response, up to its stub data.
pub const REQUEST_HEADER_LEN: usize = 24;
/// The security trailer up to its token.
pub const TRAILER_HEADER_LEN: usize = 8;
/// Integers are little-endian, characters ASCII, floats IEEE.
const DATA_REPRESENTATION: [u8; 4] = [0x10, 0, 0, 0];
/// The largest fragment this client takes, and the most it sends. Every
/// implementation must take 1432 bytes; this is what Windows itself offers.
pub const MAX_FRAGMENT: u16 = 5840;
/// `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`: messages are signed and encrypted.
const LEVEL_PRIVACY: u8 = 6;

/// The NDR transfer syntax, version 2.0.
pub const NDR: Interface = Interface {
    uuid: uuid(0x8a88_5d04, 0x1ceb, 0x11c9, 0x9fe8_0800_2b10_4860),
    version: 2,
};

/// Flags of a PDU header.
pub mod flags {
    pub const FIRST: u8 = 0x01;
    pub const LAST: u8 = 0x02;
    /// On a bind and its answers: signatures cover the PDU header as well.
    pub const HEADER_SIGNING: u8 = 0x04;
}

/// An interface, or a transfer syntax, by its UUID in wire order and its
/// major version. The minor version is 0 for all this crate uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    pub uuid: [u8; 16],
    pub version: u16,
}

/// The UUID `a-b-c-d`, where `d` has the last two groups, in little-endian
/// wire order.
pub const fn uuid(a: u32, b: u16, c: u16, d: u64) -> [u8; 16] {
    let (a, b, c, d) = (
        a.to_le_bytes(),
        b.to_le_bytes(),
        c.to_le_bytes(),
        d.to_be_bytes(),
    );
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduType {
    Request = 0,
    Response = 2,
    Fault = 3,
    Bind = 11,
    BindAck = 12,
    BindNak = 13,
    AlterContext = 14,
    AlterContextResponse = 15,
    Auth3 = 16,
}

impl PduType {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Request,
            2 => Self::Response,
            3 => Self::Fault,
            11 => Self::Bind,
            12 => Self::BindAck,
            13 => Self::BindNak,
            14 => Self::AlterContext,
            15 => Self::AlterContextResponse,
            16 => Self::Auth3,
            _ => return None,
        })
    }
}

/// The security trailer of a PDU: how it is protected, and a token of the
/// security provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTrailer {
    /// The security provider (`RPC_C_AUTHN_*`).
    pub provider: u8,
    /// How many bytes before the trailer are padding.
    pub padding: u8,
    pub token: Vec<u8>,
}

/// A PDU as it goes over the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    bytes: Vec<u8>,
}

impl Pdu {
    /// Puts a PDU together. `body` is what comes after the common header,
    /// any padding before the trailer included.
    pub fn new(
        kind: PduType,
        flags: u8,
        call_id: u32,
        body: &[u8],
        trailer: Option<&AuthTrailer>,
    ) -> Result<Self, Error> {
        let token_len = trailer.map_or(0, |trailer| trailer.token.len());
        let len = HEADER_LEN
            + body.len()
            + trailer.map_or(0, |trailer| TRAILER_HEADER_LEN + trailer.token.len());
        let too_large = |_| Error::Malformed("the security token does not fit a message");
        let len = u16::try_from(len).map_err(too_large)?;
        let token_len = u16::try_from(token_len).map_err(too_large)?;

        let mut bytes = Vec::with_capacity(len.into());
        bytes.extend_from_slice(&[5, 0, kind as u8, flags]);
        bytes.extend_from_slice(&DATA_REPRESENTATION);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&token_len.to_le_bytes());
        bytes.extend_from_slice(&call_id.to_le_bytes());
        bytes.extend_from_slice(body);
        if let Some(trailer) = trailer {
            debug_assert!(bytes.len().is_multiple_of(4), "the trailer must be aligned");
            bytes.extend_from_slice(&[trailer.provider, LEVEL_PRIVACY, trailer.padding, 0]);
            bytes.extend_from_slice(&[0; 4]); // context ID
            bytes.extend_from_slice(&trailer.token);
        }
        Ok(Self { bytes })
    }

    /// The length of the PDU that starts with `header`, which is checked to
    /// be of the version and data representation this client speaks.
    pub fn length(header: &[u8; HEADER_LEN]) -> Result<usize, Error> {
        if header[0] != 5 {
            return Err(Error::Malformed("not an RPC version 5 message"));
        }
        if header[4] != DATA_REPRESENTATION[0] {
            return Err(Error::Malformed("not in little-endian byte order"));
        }
        let len = usize::from(u16::from_le_bytes([header[8], header[9]]));
        if len < HEADER_LEN {
            return Err(Error::Malformed("a message is shorter than its header"));
        }
        Ok(len)
    }

    /// Takes a whole PDU, whose [`length`](Self::length) is that of `bytes`.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        let pdu = Self { bytes };
        if pdu.token_len() > 0 && pdu.trailer_start().is_none() {
            return Err(Error::Malformed("the security trailer does not fit"));
        }
        Ok(pdu)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn kind(&self) -> Option<PduType> {
        PduType::from_byte(self.bytes[2])
    }

    pub fn flags(&self) -> u8 {
        self.bytes[3]
    }

    pub fn call_id(&self) -> u32 {
        u32::from_le_bytes(self.bytes[12..16].try_into().expect("4 bytes"))
    }

    fn token_len(&self) -> usize {
        usize::from(u16::from_le_bytes([self.bytes[10], self.bytes[11]]))
    }

    /// Where the security trailer starts; `None` if there is none.
    fn trailer_start(&self) -> Option<usize> {
        match self.token_len() {
            0 => None,
            token => self
                .bytes
                .len()
                .checked_sub(token + TRAILER_HEADER_LEN)
                .filter(|start| *start >= HEADER_LEN),
        }
    }

    /// What is between the common header and the security trailer.
    pub fn body(&self) -> &[u8] {
        &self.bytes[HEADER_LEN..self.trailer_start().unwrap_or(self.bytes.len())]
    }

    pub fn trailer(&self) -> Option<AuthTrailer> {
        let start = self.trailer_start()?;
        Some(AuthTrailer {
            provider: self.bytes[start],
            padding: self.bytes[start + 2],
            token: self.bytes[start + TRAILER_HEADER_LEN..].to_vec(),
        })
    }

    /// The parts of a protected request or response, for the security
    /// provider to work on in place. `None` if it has no trailer.
    pub fn parts_mut(&mut self) -> Option<Parts<'_>> {
        let start = self.trailer_start()?;
        if start < REQUEST_HEADER_LEN || self.bytes[start + 1] != LEVEL_PRIVACY {
            return None;
        }
        let (header, rest) = self.bytes.split_at_mut(REQUEST_HEADER_LEN);
        let (stub, rest) = rest.split_at_mut(start - REQUEST_HEADER_LEN);
        let (trailer, token) = rest.split_at_mut(TRAILER_HEADER_LEN);
        Some(Parts {
            header,
            stub,
            trailer,
            token,
        })
    }

    /// The stub data of an unprotected or decrypted request or response,
    /// without the padding before the trailer.
    pub fn stub(&self) -> Result<&[u8], Error> {
        let end = match self.trailer_start() {
            Some(start) => start.checked_sub(self.bytes[start + 2].into()),
            None => Some(self.bytes.len()),
        };
        end.and_then(|end| self.bytes.get(REQUEST_HEADER_LEN..end))
            .ok_or(Error::Malformed("a message has no room for its data"))
    }
}

/// The parts of a protected PDU. Only the stub is encrypted.
#[derive(Debug)]
pub struct Parts<'a> {
    pub header: &'a mut [u8],
    pub stub: &'a mut [u8],
    pub trailer: &'a mut [u8],
    pub token: &'a mut [u8],
}

/// The body of a bind or alter_context that offers `interface` over NDR as
/// presentation context 0.
pub fn bind_body(interface: Interface) -> Vec<u8> {
    let mut body = Vec::with_capacity(56);
    body.extend_from_slice(&MAX_FRAGMENT.to_le_bytes()); // sent
    body.extend_from_slice(&MAX_FRAGMENT.to_le_bytes()); // received
    body.extend_from_slice(&[0; 4]); // association group: a new one
    body.extend_from_slice(&[1, 0, 0, 0]); // one context
    body.extend_from_slice(&[0, 0, 1, 0]); // context 0, one transfer syntax
    for syntax in [interface, NDR] {
        body.extend_from_slice(&syntax.uuid);
        body.extend_from_slice(&u32::from(syntax.version).to_le_bytes());
    }
    body
}

/// Reads the body of a bind_ack: the largest fragment the server takes, if
/// it accepted the presentation context.
pub fn parse_bind_ack(body: &[u8]) -> Result<u16, Error> {
    let malformed = Error::Malformed("a bind_ack is cut short");
    let u16_at = |at: usize| Some(u16::from_le_bytes([*body.get(at)?, *body.get(at + 1)?]));
    let Some((max_receive, address_len)) = u16_at(2).zip(u16_at(8)) else {
        return Err(malformed);
    };
    // The address and its length, then the results, aligned to 4 bytes.
    let results = (10 + usize::from(address_len)).next_multiple_of(4);
    match body.get(results).zip(u16_at(results + 4)) {
        None => Err(malformed),
        Some((0, _)) => Err(Error::InterfaceRefused),
        Some((_, 0)) => Ok(max_receive),
        Some(_) => Err(Error::InterfaceRefused),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_are_in_wire_order() {
        // 8a885d04-1ceb-11c9-9fe8-08002b104860
        assert_eq!(
            NDR.uuid,
            [
                0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10,
                0x48, 0x60
            ]
        );
    }

    #[test]
    fn trailer_round_trips() {
        let trailer = AuthTrailer {
            provider: 10,
            padding: 4,
            token: vec![7; 16],
        };
        let mut body = vec![0; 8]; // the rest of the request header
        body.extend_from_slice(b"stubstub\0\0\0\0");
        let pdu = Pdu::new(PduType::Request, 3, 9, &body, Some(&trailer)).unwrap();
        let pdu = Pdu::from_bytes(pdu.as_bytes().to_vec()).unwrap();
        assert_eq!(pdu.kind(), Some(PduType::Request));
        assert_eq!((pdu.flags(), pdu.call_id()), (3, 9));
        assert_eq!(pdu.body(), body);
        assert_eq!(pdu.trailer(), Some(trailer));
        assert_eq!(pdu.stub().unwrap(), b"stubstub");
    }

    #[test]
    fn refuses_inconsistent_lengths() {
        let mut header = [0; HEADER_LEN];
        header[..5].copy_from_slice(&[5, 0, 2, 3, 0x10]);
        header[8] = 15;
        assert!(Pdu::length(&header).is_err());
        header[8] = 16;
        assert_eq!(Pdu::length(&header).unwrap(), 16);
        // A token longer than the message.
        header[10] = 200;
        assert!(Pdu::from_bytes(header.to_vec()).is_err());

        // Padding longer than the stub.
        let trailer = AuthTrailer {
            provider: 10,
            padding: 200,
            token: vec![0; 16],
        };
        let pdu = Pdu::new(PduType::Response, 3, 1, &[0; 16], Some(&trailer)).unwrap();
        assert!(pdu.stub().is_err());
    }

    #[test]
    fn bind_ack_results() {
        let mut ack = vec![0xd0, 0x16, 0xd0, 0x10, 0, 0, 0, 0];
        ack.extend_from_slice(&[4, 0, b'1', b'3', b'5', 0, 0, 0]);
        ack.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse_bind_ack(&ack).unwrap(), 0x10d0);
        ack[20] = 2;
        assert!(matches!(parse_bind_ack(&ack), Err(Error::InterfaceRefused)));
        assert!(matches!(
            parse_bind_ack(&ack[..20]),
            Err(Error::Malformed(_))
        ));
    }
}
