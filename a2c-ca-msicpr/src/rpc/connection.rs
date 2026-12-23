//! A connection to an RPC server, bound to one interface.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{
    Authenticator, Error,
    pdu::{
        self, AuthTrailer, HEADER_LEN, Interface, MAX_FRAGMENT, Pdu, PduType, REQUEST_HEADER_LEN,
        TRAILER_HEADER_LEN, flags,
    },
};

/// The most stub data accepted in a response.
const MAX_RESPONSE: usize = 4 * 1024 * 1024;
/// The smallest fragment every implementation must take
/// (`MustRecvFragSize`, C706 Section 12.6.3.1).
const MIN_FRAGMENT: u16 = 1432;
/// The stub data of a protected fragment is padded to a multiple of this
/// (MS-RPCE Section 2.2.2.11).
const PROTECTED_ALIGNMENT: usize = 16;
const WHOLE: u8 = flags::FIRST | flags::LAST;

/// A connection to an RPC server.
///
/// It does one call at a time. After an error it is of no use anymore.
pub struct Connection {
    stream: TcpStream,
    call_id: u32,
    /// The largest fragment the server takes, up to [`MAX_FRAGMENT`].
    max_fragment: u16,
    security: Option<Security>,
}

struct Security {
    authenticator: Authenticator,
    sign_header: bool,
}

impl Connection {
    pub async fn open(host: &str, port: u16) -> Result<Self, Error> {
        let stream = async {
            let stream = TcpStream::connect((host, port)).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        }
        .await
        .map_err(|source| Error::Connect {
            address: format!("{host}:{port}"),
            source,
        })?;
        Ok(Self {
            stream,
            call_id: 1,
            max_fragment: MIN_FRAGMENT,
            security: None,
        })
    }

    /// Binds the connection to `interface`. With an authenticator, the
    /// client authenticates and all calls are encrypted.
    pub async fn bind(
        &mut self,
        interface: Interface,
        authenticator: Option<Authenticator>,
    ) -> Result<(), Error> {
        let body = pdu::bind_body(interface);
        let Some(mut authenticator) = authenticator else {
            self.send(PduType::Bind, WHOLE, &body, None).await?;
            self.receive_ack(PduType::BindAck).await?;
            return Ok(());
        };

        let provider = authenticator.provider();
        let trailer = |token| AuthTrailer {
            provider,
            padding: 0,
            token,
        };
        let token = trailer(authenticator.step(Vec::new()).await?);
        self.send(
            PduType::Bind,
            WHOLE | flags::HEADER_SIGNING,
            &body,
            Some(&token),
        )
        .await?;
        let ack = self.receive_ack(PduType::BindAck).await?;
        let sign_header = ack.flags() & flags::HEADER_SIGNING != 0;
        let mut token = server_token(&ack);

        while !authenticator.is_finished() {
            let answer = authenticator.step(token).await?;
            if answer.is_empty() {
                if authenticator.is_finished() {
                    break;
                }
                return Err(Error::Malformed("the server ended authentication early"));
            }
            let answer = trailer(answer);
            if authenticator.is_finished() && authenticator.ends_with_client() {
                // The 4 bytes of padding are ignored.
                self.send(PduType::Auth3, WHOLE, &[0; 4], Some(&answer))
                    .await?;
                break;
            }
            let flags = if sign_header {
                WHOLE | flags::HEADER_SIGNING
            } else {
                WHOLE
            };
            self.send(PduType::AlterContext, flags, &body, Some(&answer))
                .await?;
            token = server_token(&self.receive_ack(PduType::AlterContextResponse).await?);
        }
        self.security = Some(Security {
            authenticator,
            sign_header,
        });
        Ok(())
    }

    /// Calls operation `opnum` with marshalled `arguments` and returns its
    /// marshalled results.
    pub async fn call(&mut self, opnum: u16, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        self.call_id += 1;
        self.send_request(opnum, arguments).await?;
        self.receive_response().await
    }

    async fn send_request(&mut self, opnum: u16, arguments: &[u8]) -> Result<(), Error> {
        let token_len = match &mut self.security {
            Some(security) => Some(security.authenticator.token_len()?),
            None => None,
        };
        let overhead = REQUEST_HEADER_LEN + token_len.map_or(0, |len| TRAILER_HEADER_LEN + len);
        let room = usize::from(self.max_fragment)
            .checked_sub(overhead)
            .map(|room| room - room % PROTECTED_ALIGNMENT)
            .filter(|room| *room > 0)
            .ok_or(Error::Malformed("the security token leaves no room"))?;

        let mut rest = arguments;
        let mut position = flags::FIRST;
        loop {
            let (chunk, after) = rest.split_at(rest.len().min(room));
            if after.is_empty() {
                position |= flags::LAST;
            }

            let mut body = Vec::with_capacity(8 + room);
            let hint = u32::try_from(rest.len()).unwrap_or(0); // 0: not given
            body.extend_from_slice(&hint.to_le_bytes());
            body.extend_from_slice(&[0, 0]); // presentation context
            body.extend_from_slice(&opnum.to_le_bytes());
            body.extend_from_slice(chunk);
            match (&mut self.security, token_len) {
                (Some(security), Some(token_len)) => {
                    let padding = chunk.len().next_multiple_of(PROTECTED_ALIGNMENT) - chunk.len();
                    body.resize(body.len() + padding, 0);
                    let trailer = AuthTrailer {
                        provider: security.authenticator.provider(),
                        padding: u8::try_from(padding).expect("less than the alignment"),
                        token: vec![0; token_len],
                    };
                    let mut pdu = Pdu::new(
                        PduType::Request,
                        position,
                        self.call_id,
                        &body,
                        Some(&trailer),
                    )?;
                    let parts = pdu.parts_mut().expect("the message has a trailer");
                    security
                        .authenticator
                        .protect(parts, security.sign_header)?;
                    self.stream.write_all(pdu.as_bytes()).await?;
                }
                _ => self.send(PduType::Request, position, &body, None).await?,
            }

            if after.is_empty() {
                return Ok(());
            }
            rest = after;
            position = 0;
        }
    }

    async fn receive_response(&mut self) -> Result<Vec<u8>, Error> {
        let mut results = Vec::new();
        loop {
            let mut pdu = self.receive().await?;
            if pdu.kind() != Some(PduType::Response) {
                return Err(Error::Malformed("not a response"));
            }
            if pdu.call_id() != self.call_id {
                return Err(Error::Malformed("the response is to another call"));
            }
            // The order is part of the protocol; without this check, a
            // response could be missing its start.
            if (pdu.flags() & flags::FIRST != 0) != results.is_empty() {
                return Err(Error::Malformed("the response is out of order"));
            }
            if let Some(security) = &mut self.security {
                let parts = pdu.parts_mut().ok_or(Error::Unprotected)?;
                security
                    .authenticator
                    .unprotect(parts, security.sign_header)?;
            }
            let stub = pdu.stub()?;
            if results.len() + stub.len() > MAX_RESPONSE {
                return Err(Error::TooLarge);
            }
            results.extend_from_slice(stub);
            if pdu.flags() & flags::LAST != 0 {
                return Ok(results);
            }
            if stub.is_empty() {
                return Err(Error::Malformed("an empty fragment"));
            }
        }
    }

    async fn send(
        &mut self,
        kind: PduType,
        flags: u8,
        body: &[u8],
        trailer: Option<&AuthTrailer>,
    ) -> Result<(), Error> {
        let pdu = Pdu::new(kind, flags, self.call_id, body, trailer)?;
        self.stream.write_all(pdu.as_bytes()).await?;
        Ok(())
    }

    /// Receives a PDU. One that reports a failure is returned as the error.
    async fn receive(&mut self) -> Result<Pdu, Error> {
        let mut header = [0; HEADER_LEN];
        self.stream.read_exact(&mut header).await?;
        let mut bytes = vec![0; Pdu::length(&header)?];
        bytes[..HEADER_LEN].copy_from_slice(&header);
        self.stream.read_exact(&mut bytes[HEADER_LEN..]).await?;
        let pdu = Pdu::from_bytes(bytes)?;
        match pdu.kind() {
            Some(PduType::Fault) => Err(pdu
                .as_bytes()
                .get(REQUEST_HEADER_LEN..REQUEST_HEADER_LEN + 4)
                .map_or(Error::Malformed("a fault without status"), |status| {
                    Error::Fault(u32::from_le_bytes(status.try_into().expect("4 bytes")))
                })),
            Some(PduType::BindNak) => Err(match pdu.body() {
                [low, high, ..] => Error::BindRefused(u16::from_le_bytes([*low, *high])),
                _ => Error::Malformed("a bind_nak without reason"),
            }),
            _ => Ok(pdu),
        }
    }

    /// Receives the answer to a bind or alter_context.
    async fn receive_ack(&mut self, kind: PduType) -> Result<Pdu, Error> {
        let pdu = self.receive().await?;
        if pdu.kind() != Some(kind) {
            return Err(Error::Malformed("not the answer to a bind"));
        }
        let max_fragment = pdu::parse_bind_ack(pdu.body())?;
        if kind == PduType::BindAck {
            self.max_fragment = max_fragment.clamp(MIN_FRAGMENT, MAX_FRAGMENT);
        }
        Ok(pdu)
    }
}

/// The security token of a server's answer, empty if there is none.
fn server_token(pdu: &Pdu) -> Vec<u8> {
    pdu.trailer()
        .map(|trailer| trailer.token)
        .unwrap_or_default()
}
