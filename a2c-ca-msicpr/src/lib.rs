//! A [`CaHandler`] that has certificates issued by Active Directory
//! Certificate Services (AD CS), through the `ICertPassage` Remote Protocol
//! (MS-ICPR).
//!
//! It connects over TCP: to the endpoint mapper of the CA's host, port 135,
//! and from there to the dynamic port the CA listens on. RPC over the named
//! pipe `\pipe\cert` (SMB) is not supported. Each request authenticates
//! with Kerberos or NTLM, and all its messages are encrypted, which CAs
//! require by default.
//!
//! The certificate's contents are up to the CA and the certificate
//! template. The template must take the subject from the request ("Supply in
//! the request"), or certificates will not have the names of the order.
//! The CSR is passed on as it is, so one that asks for anything beyond the
//! needs of a TLS certificate is refused: see [`issue`](CaHandler::issue).
//!
//! A request that waits for the approval of a certificate manager stays
//! pending until they decide. MS-ICPR has no means to revoke certificates.

mod chain;
mod csr;
mod icpr;
mod keytab;
mod rpc;

use std::time::Duration;

use a2c_api::{BoxError, CaError, CaHandler, Issuance, IssuanceRequest};
use a2c_proto::{ErrorType, Problem, RevocationReason};
use sspi::{
    AuthIdentity, KerberosConfig, KeytabIdentity, Negotiate, NegotiateConfig, Ntlm, Username,
    credssp::SspiContext, ntlm::NtlmConfig,
};
use tracing::{info, warn};

pub use self::keytab::KeytabError;
use self::{
    icpr::Response,
    rpc::{Authenticator, Connection},
};

/// The default time limit of a request to the CA: 30 seconds.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// The port of the RPC endpoint mapper.
const ENDPOINT_MAPPER_PORT: u16 = 135;
/// The name this client gives for its computer. It only shows up in logs.
const COMPUTER_NAME: &str = "a2c";

/// `CR_DISP_DENIED`.
const DISPOSITION_DENIED: u32 = 2;
/// `CR_DISP_ISSUED`.
const DISPOSITION_ISSUED: u32 = 3;
/// `CR_DISP_UNDER_SUBMISSION`.
const DISPOSITION_PENDING: u32 = 5;
/// `CERTSRV_E_BAD_REQUESTSUBJECT`.
const E_BAD_REQUEST_SUBJECT: u32 = 0x8009_4001;
/// `CERTSRV_E_ADMIN_DENIED_REQUEST`.
const E_ADMIN_DENIED_REQUEST: u32 = 0x8009_4014;
/// `CERTSRV_E_KEY_LENGTH`.
const E_KEY_LENGTH: u32 = 0x8009_4811;

/// An AD CS certificate authority, asked over MS-ICPR.
#[derive(Debug)]
pub struct MsicprCa {
    host: String,
    ca_name: String,
    template: String,
    login: Login,
    chain: Vec<Vec<u8>>,
    timeout: Duration,
    endpoint_mapper_port: u16,
}

/// Configures an [`MsicprCa`].
#[derive(Debug)]
pub struct MsicprCaBuilder {
    host: String,
    ca_name: String,
    template: String,
    credentials: Credentials,
    chain: Vec<Vec<u8>>,
    timeout: Duration,
    endpoint_mapper_port: u16,
}

/// How to authenticate to the CA.
#[derive(Clone)]
pub enum Credentials {
    /// With Kerberos, never falling back to NTLM.
    Kerberos {
        username: String,
        /// The DNS name of the user's Active Directory domain.
        domain: String,
        secret: KerberosSecret,
        /// The key distribution center to ask for tickets, a domain
        /// controller: a host name or address, with a port if it is not 88.
        /// By default, whichever one the domain's name resolves to.
        kdc: Option<String>,
    },
    /// With NTLMv2. Microsoft has deprecated NTLM.
    Ntlm {
        username: String,
        /// The DNS or NetBIOS name of the user's domain.
        domain: String,
        password: String,
    },
}

/// What proves the user's identity to Kerberos.
#[derive(Clone)]
pub enum KerberosSecret {
    Password(String),
    /// The contents of a keytab file with an AES key of the user.
    Keytab(Vec<u8>),
}

/// The CA could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("the {0} is empty")]
    Empty(&'static str),
    #[error("the {0} contains a control character")]
    ControlCharacter(&'static str),
    #[error("the username or domain is malformed")]
    Username(#[source] BoxError),
    #[error("the KDC {0:?} is not a host name or address")]
    Kdc(String),
    #[error("the keytab is unusable")]
    Keytab(#[from] KeytabError),
}

impl MsicprCa {
    /// Configures a CA from the DNS name of its host, its name (the common
    /// name of its certificate), the certificate template to request, by
    /// its name rather than its display name, and the credentials of an
    /// account that may enroll for the template.
    pub fn builder(
        host: impl Into<String>,
        ca_name: impl Into<String>,
        template: impl Into<String>,
        credentials: Credentials,
    ) -> MsicprCaBuilder {
        MsicprCaBuilder {
            host: host.into(),
            ca_name: ca_name.into(),
            template: template.into(),
            credentials,
            chain: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
            endpoint_mapper_port: ENDPOINT_MAPPER_PORT,
        }
    }

    /// Calls `CertServerRequest` over a connection of its own.
    async fn call(&self, arguments: &[u8]) -> Result<Response, CaError> {
        let call = async {
            let port =
                rpc::map_tcp_port(&self.host, self.endpoint_mapper_port, icpr::INTERFACE).await?;
            let mut connection = Connection::open(&self.host, port).await?;
            connection
                .bind(icpr::INTERFACE, Some(self.login.authenticator(&self.host)?))
                .await?;
            Response::parse(&connection.call(icpr::OPNUM_REQUEST, arguments).await?)
        };
        match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) => Err(CaError::Failed(error.into())),
            Err(_) => Err(CaError::Failed(
                format!("the CA did not answer within {:?}", self.timeout).into(),
            )),
        }
    }

    /// What the CA's response means for the order.
    fn issuance(&self, response: Response) -> Result<Issuance, CaError> {
        let Response {
            request_id,
            disposition,
            message,
            status,
            ..
        } = &response;
        if *status != 0 {
            return Err(CaError::Failed(
                format!("the CA failed with {status:#010x}: {message}").into(),
            ));
        }
        let rejected = |kind, detail: &str| {
            // The message names templates and accounts, which are none of
            // the client's business, but the operator's.
            warn!(
                request_id,
                disposition = format_args!("{disposition:#010x}"),
                message,
                "the CA denied a certificate request"
            );
            Err(CaError::Rejected(Box::new(Problem::new(kind, detail))))
        };
        match *disposition {
            DISPOSITION_ISSUED => {
                info!(request_id, "the CA issued a certificate");
                self.issued(response)
            }
            DISPOSITION_PENDING => {
                info!(request_id, message, "the certificate request is pending");
                Ok(Issuance::Pending(request_id.to_string()))
            }
            DISPOSITION_DENIED | E_ADMIN_DENIED_REQUEST => {
                rejected(ErrorType::Unauthorized, "the CA denied the request")
            }
            E_KEY_LENGTH => rejected(
                ErrorType::BadPublicKey,
                "the public key is shorter than the CA requires",
            ),
            E_BAD_REQUEST_SUBJECT => rejected(
                ErrorType::BadCsr,
                "the CA refuses the subject as invalid or too long",
            ),
            // Mostly for the operator to fix, such as a template that does
            // not exist or that the account may not enroll for.
            _ => Err(CaError::Failed(
                format!(
                    "the CA answered request {request_id} with disposition {disposition:#010x}: \
                     {message}"
                )
                .into(),
            )),
        }
    }

    fn issued(&self, response: Response) -> Result<Issuance, CaError> {
        if response.certificate.is_empty() {
            return Err(CaError::Failed(
                format!(
                    "the CA issued request {} without returning the certificate",
                    response.request_id
                )
                .into(),
            ));
        }
        let candidates = chain::certificates(&response.chain).unwrap_or_default();
        let mut chain = chain::build(response.certificate, candidates);
        if let [leaf] = &mut chain[..] {
            chain = chain::build(std::mem::take(leaf), self.chain.clone());
            if chain.len() == 1 {
                warn!(
                    request_id = response.request_id,
                    "the CA returned no issuer of the certificate, and none is configured"
                );
            }
        }
        Ok(Issuance::Issued(chain))
    }
}

impl MsicprCaBuilder {
    /// DER-encoded certificates to complete the chain of an issued
    /// certificate from, should the CA not return its own along with it.
    #[must_use]
    pub fn chain(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.chain = chain;
        self
    }

    /// How long a request to the CA may take, authentication included. 30
    /// seconds by default.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The port of the RPC endpoint mapper, for test setups. 135 by default.
    #[must_use]
    pub fn endpoint_mapper_port(mut self, port: u16) -> Self {
        self.endpoint_mapper_port = port;
        self
    }

    /// Checks the settings, as far as that works without asking the CA.
    pub fn build(self) -> Result<MsicprCa, BuildError> {
        // A line break in the template would start another request attribute.
        for (name, value) in [
            ("host", &self.host),
            ("CA name", &self.ca_name),
            ("template", &self.template),
        ] {
            if value.is_empty() {
                return Err(BuildError::Empty(name));
            }
            if value.contains(char::is_control) {
                return Err(BuildError::ControlCharacter(name));
            }
        }
        Ok(MsicprCa {
            login: Login::new(self.credentials)?,
            host: self.host,
            ca_name: self.ca_name,
            template: self.template,
            chain: self.chain,
            timeout: self.timeout,
            endpoint_mapper_port: self.endpoint_mapper_port,
        })
    }
}

impl std::fmt::Debug for Credentials {
    /// Leaves out the password or key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kerberos {
                username,
                domain,
                secret: _,
                kdc,
            } => f
                .debug_struct("Kerberos")
                .field("username", username)
                .field("domain", domain)
                .field("kdc", kdc)
                .finish_non_exhaustive(),
            Self::Ntlm {
                username,
                domain,
                password: _,
            } => f
                .debug_struct("Ntlm")
                .field("username", username)
                .field("domain", domain)
                .finish_non_exhaustive(),
        }
    }
}

/// [`Credentials`], checked and as `sspi` takes them.
enum Login {
    Kerberos {
        credentials: sspi::Credentials,
        kdc: String,
    },
    Ntlm(sspi::Credentials),
}

impl Login {
    fn new(credentials: Credentials) -> Result<Self, BuildError> {
        let (username, domain) = match &credentials {
            Credentials::Kerberos {
                username, domain, ..
            }
            | Credentials::Ntlm {
                username, domain, ..
            } => (username, domain),
        };
        for (name, value) in [("username", username), ("domain", domain)] {
            if value.is_empty() {
                return Err(BuildError::Empty(name));
            }
        }
        let principal = Username::new(username, Some(domain))
            .map_err(|error| BuildError::Username(error.into()))?;
        let with_password = |password: String| -> Result<sspi::Credentials, BuildError> {
            if password.is_empty() {
                return Err(BuildError::Empty("password"));
            }
            Ok(AuthIdentity {
                username: principal.clone(),
                password: password.into(),
            }
            .into())
        };
        match credentials {
            Credentials::Ntlm { password, .. } => Ok(Self::Ntlm(with_password(password)?)),
            Credentials::Kerberos {
                username,
                domain,
                secret,
                kdc,
            } => {
                let credentials = match secret {
                    KerberosSecret::Password(password) => with_password(password)?,
                    KerberosSecret::Keytab(keytab) => {
                        let key = keytab::find_key(&keytab, &username, &domain)?;
                        KeytabIdentity {
                            principal,
                            key: key.value.into(),
                            key_enctype: key.encryption,
                        }
                        .into()
                    }
                };
                let kdc = kdc.unwrap_or(domain);
                let url = format!("tcp://{kdc}");
                if sspi::kerberos::config::parse_kdc_url(&url)
                    .is_none_or(|url| url.host_str().is_none_or(str::is_empty))
                {
                    return Err(BuildError::Kdc(kdc));
                }
                Ok(Self::Kerberos {
                    credentials,
                    kdc: url,
                })
            }
        }
    }

    /// Starts to authenticate to the CA at `host`.
    fn authenticator(&self, host: &str) -> Result<Authenticator, rpc::Error> {
        let (context, credentials) = match self {
            Self::Ntlm(credentials) => {
                let config = NtlmConfig::new(COMPUTER_NAME.to_owned());
                (SspiContext::Ntlm(Ntlm::with_config(config)), credentials)
            }
            Self::Kerberos { credentials, kdc } => {
                let config = KerberosConfig::new_with_kdc_url(kdc, COMPUTER_NAME.to_owned());
                let config = NegotiateConfig::new(
                    Box::new(config),
                    Some("kerberos,!ntlm".to_owned()),
                    COMPUTER_NAME.to_owned(),
                );
                let context = Negotiate::new_client(config).map_err(rpc::Error::Authentication)?;
                (SspiContext::Negotiate(context), credentials)
            }
        };
        Authenticator::new(context, credentials, format!("host/{host}"))
    }
}

impl std::fmt::Debug for Login {
    /// Leaves out the password or key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kerberos { .. } => "Kerberos",
            Self::Ntlm(_) => "Ntlm",
        })
    }
}

impl CaHandler for MsicprCa {
    /// Submits the CSR to the CA.
    ///
    /// The CSR may have a common name as its subject, the names of the
    /// order as subject alternative names, and the extensions key usage,
    /// extended key usage (`serverAuth` and `clientAuth`), basic
    /// constraints, subject key identifier and TLS feature, none of them
    /// for a CA. The CA alone decides on the validity, so an order that
    /// asks for one is refused.
    async fn issue(&self, request: &IssuanceRequest) -> Result<Issuance, CaError> {
        csr::check(&request.csr).map_err(CaError::Rejected)?;
        if request.not_before.is_some() || request.not_after.is_some() {
            return Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::Malformed,
                "this CA does not support notBefore and notAfter",
            ))));
        }
        let arguments = icpr::submit(&self.ca_name, &self.template, &request.csr);
        self.issuance(self.call(&arguments).await?)
    }

    /// Asks the CA what became of a pending request.
    async fn poll(&self, token: &str) -> Result<Issuance, CaError> {
        let request_id = token
            .parse()
            .map_err(|_| CaError::Failed(format!("{token:?} is not a request ID").into()))?;
        self.issuance(self.call(&icpr::inspect(&self.ca_name, request_id)).await?)
    }

    /// Fails: MS-ICPR cannot revoke certificates. To report success would
    /// be to claim that the CA's revocation list has the certificate.
    async fn revoke(
        &self,
        certificate: &[u8],
        reason: Option<RevocationReason>,
    ) -> Result<(), CaError> {
        let _ = (certificate, reason);
        Err(CaError::Rejected(Box::new(Problem::new(
            ErrorType::ServerInternal,
            "this CA does not support revocation over ACME; ask its administrator",
        ))))
    }
}

#[cfg(test)]
mod tests;
