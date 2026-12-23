//! Authenticates a connection and protects its messages, through `sspi`.

use sspi::{
    AcquireCredentialsHandleResult, BufferType, ClientRequestFlags, CredentialUse, Credentials,
    CredentialsBuffers, DataRepresentation, EncryptionFlags, SecurityBuffer, SecurityBufferFlags,
    SecurityBufferRef, SecurityStatus, Sspi, SspiImpl,
    credssp::SspiContext,
    generator::{GeneratorState, NetworkRequest},
    network_client::NetworkProtocol,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{Error, pdu::Parts};

/// `RPC_C_AUTHN_GSS_NEGOTIATE`: SPNEGO.
const PROVIDER_NEGOTIATE: u8 = 9;
/// `RPC_C_AUTHN_WINNT`: NTLM.
const PROVIDER_NTLM: u8 = 10;
/// The port of a KDC whose URL names none.
const KDC_PORT: u16 = 88;
/// The longest answer accepted from a KDC. Tickets of users in very many
/// groups take tens of kilobytes.
const MAX_KDC_RESPONSE: usize = 1024 * 1024;

/// The client side of a security context.
pub struct Authenticator {
    context: SspiContext,
    credentials: Option<CredentialsBuffers>,
    /// The service principal name of the server.
    target: String,
    finished: bool,
}

impl Authenticator {
    pub fn new(
        mut context: SspiContext,
        credentials: &Credentials,
        target: String,
    ) -> Result<Self, Error> {
        let AcquireCredentialsHandleResult {
            credentials_handle, ..
        } = context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(credentials)
            .execute(&mut context)
            .map_err(Error::Authentication)?;
        Ok(Self {
            context,
            credentials: credentials_handle,
            target,
            finished: false,
        })
    }

    /// The security provider, as RPC numbers them.
    pub fn provider(&self) -> u8 {
        match self.context {
            SspiContext::Ntlm(_) => PROVIDER_NTLM,
            _ => PROVIDER_NEGOTIATE,
        }
    }

    /// Whether the last token goes into an rpc_auth_3, which is not
    /// answered: NTLM's three messages end with the client's.
    pub fn ends_with_client(&self) -> bool {
        matches!(self.context, SspiContext::Ntlm(_))
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Takes the server's token, empty at first, and returns the next one
    /// for the server, empty if there is none. Kerberos asks the KDC on the
    /// way.
    pub async fn step(&mut self, token: Vec<u8>) -> Result<Vec<u8>, Error> {
        let mut input = [SecurityBuffer::new(token, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = self
            .context
            .initialize_security_context()
            .with_credentials_handle(&mut self.credentials)
            .with_context_requirements(
                ClientRequestFlags::MUTUAL_AUTH
                    | ClientRequestFlags::INTEGRITY
                    | ClientRequestFlags::CONFIDENTIALITY
                    | ClientRequestFlags::REPLAY_DETECT
                    | ClientRequestFlags::SEQUENCE_DETECT
                    | ClientRequestFlags::USE_DCE_STYLE,
            )
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(&self.target)
            .with_input(&mut input)
            .with_output(&mut output);
        let result = {
            let mut generator = self
                .context
                .initialize_security_context_impl(&mut builder)
                .map_err(Error::Authentication)?;
            let mut state = generator.start();
            loop {
                match state {
                    GeneratorState::Suspended(request) => {
                        let response = ask_kdc(&request).await;
                        state = generator.resume(response);
                    }
                    GeneratorState::Completed(result) => break result,
                }
            }
        }
        .map_err(Error::Authentication)?;
        self.finished = match result.status {
            SecurityStatus::Ok => true,
            SecurityStatus::ContinueNeeded => false,
            status => {
                return Err(Error::Authentication(sspi::Error::new(
                    sspi::ErrorKind::InternalError,
                    format!("unexpected status {status:?}"),
                )));
            }
        };
        let [output] = output;
        Ok(output.buffer)
    }

    /// The length of the token that protects a message.
    pub fn token_len(&mut self) -> Result<usize, Error> {
        let sizes = self
            .context
            .query_context_sizes()
            .map_err(Error::Protection)?;
        usize::try_from(sizes.security_trailer)
            .map_err(|_| Error::Malformed("the security trailer is out of range"))
    }

    /// Encrypts and signs a message in place.
    pub fn protect(&mut self, parts: Parts<'_>, sign_header: bool) -> Result<(), Error> {
        encrypt(&mut self.context, parts, sign_header)
    }

    /// Checks and decrypts a message in place.
    pub fn unprotect(&mut self, parts: Parts<'_>, sign_header: bool) -> Result<(), Error> {
        decrypt(&mut self.context, parts, sign_header)
    }
}

/// Encrypts the stub and signs the message, its header and trailer included
/// if `sign_header`.
pub fn encrypt<C>(context: &mut C, parts: Parts<'_>, sign_header: bool) -> Result<(), Error>
where
    C: Sspi,
{
    context
        .encrypt_message(
            EncryptionFlags::empty(),
            &mut security_buffers(parts, sign_header),
        )
        .map_err(Error::Protection)?;
    Ok(())
}

/// Undoes [`encrypt`] for a message of the other side.
pub fn decrypt<C>(context: &mut C, parts: Parts<'_>, sign_header: bool) -> Result<(), Error>
where
    C: Sspi,
{
    context
        .decrypt_message(&mut security_buffers(parts, sign_header))
        .map_err(Error::Protection)?;
    Ok(())
}

fn security_buffers(parts: Parts<'_>, sign_header: bool) -> Vec<SecurityBufferRef<'_>> {
    let stub = SecurityBufferRef::data_buf(parts.stub);
    let token = SecurityBufferRef::token_buf(parts.token);
    if !sign_header {
        return vec![stub, token];
    }
    let signed = SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM;
    vec![
        SecurityBufferRef::data_buf(parts.header).with_flags(signed),
        stub,
        SecurityBufferRef::data_buf(parts.trailer).with_flags(signed),
        token,
    ]
}

/// Sends a Kerberos message to the KDC over TCP and returns its answer, both
/// with their length in front (RFC 4120 Section 7.2.2).
async fn ask_kdc(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
    let failed =
        |detail: String| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, detail);
    if request.protocol != NetworkProtocol::Tcp {
        return Err(failed(format!("unsupported KDC URL {}", request.url)));
    }
    let host = request.url.host_str().unwrap_or_default();
    // `Url` puts IPv6 addresses in brackets, which `connect` does not take.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = request.url.port().unwrap_or(KDC_PORT);
    let exchange = async {
        let mut stream = TcpStream::connect((host, port)).await?;
        stream.write_all(&request.data).await?;
        let len = stream.read_u32().await?;
        let len = usize::try_from(len)
            .ok()
            .filter(|len| *len <= MAX_KDC_RESPONSE)
            .ok_or_else(|| std::io::Error::other("the answer is too large"))?;
        let mut response = vec![0; 4 + len];
        response[..4].copy_from_slice(
            &u32::try_from(len)
                .expect("the length was read from a u32")
                .to_be_bytes(),
        );
        stream.read_exact(&mut response[4..]).await?;
        Ok::<_, std::io::Error>(response)
    };
    exchange
        .await
        .map_err(|error| failed(format!("failed to ask the KDC {host}:{port}: {error}")))
}
