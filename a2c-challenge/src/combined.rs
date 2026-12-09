use a2c_api::{ChallengeValidator, ValidationRequest};
use a2c_proto::{ChallengeType, ErrorType, Identifier, Problem};

#[cfg(feature = "dns-01")]
use crate::Dns01Validator;
#[cfg(feature = "http-01")]
use crate::Http01Validator;

/// Offers and validates every challenge type it has a validator for.
///
/// Types are offered in a fixed order, `http-01` before `dns-01`, and each
/// validator keeps its own rules about what it can prove: a wildcard is
/// offered `dns-01` only, and an IP address `http-01` only. A type without
/// a validator is never offered, and a request to validate one is refused
/// as an internal error.
///
/// ```
/// # fn main() -> Result<(), a2c_challenge::BuildError> {
/// use a2c_challenge::{CombinedValidator, Dns01Validator, Http01Validator};
///
/// let validator = CombinedValidator::new()
///     .http01(Http01Validator::new()?)
///     .dns01(Dns01Validator::new()?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default)]
pub struct CombinedValidator {
    #[cfg(feature = "http-01")]
    http01: Option<Http01Validator>,
    #[cfg(feature = "dns-01")]
    dns01: Option<Dns01Validator>,
}

impl CombinedValidator {
    /// A validator with no challenge types: it offers nothing until one is
    /// added.
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers and validates `http-01` with `validator`.
    #[cfg(feature = "http-01")]
    #[must_use]
    pub fn http01(mut self, validator: Http01Validator) -> Self {
        self.http01 = Some(validator);
        self
    }

    /// Offers and validates `dns-01` with `validator`.
    #[cfg(feature = "dns-01")]
    #[must_use]
    pub fn dns01(mut self, validator: Dns01Validator) -> Self {
        self.dns01 = Some(validator);
        self
    }
}

impl ChallengeValidator for CombinedValidator {
    fn challenge_types(&self, identifier: &Identifier, wildcard: bool) -> Vec<ChallengeType> {
        #[allow(unused_mut, reason = "unused when only one feature is enabled")]
        let mut types = Vec::new();
        #[cfg(feature = "http-01")]
        if let Some(validator) = &self.http01 {
            types.extend(validator.challenge_types(identifier, wildcard));
        }
        #[cfg(feature = "dns-01")]
        if let Some(validator) = &self.dns01 {
            types.extend(validator.challenge_types(identifier, wildcard));
        }
        types
    }

    async fn validate(&self, request: &ValidationRequest) -> Result<(), Problem> {
        match &request.kind {
            #[cfg(feature = "http-01")]
            ChallengeType::Http01 if let Some(validator) = &self.http01 => {
                validator.validate(request).await
            }
            #[cfg(feature = "dns-01")]
            ChallengeType::Dns01 if let Some(validator) = &self.dns01 => {
                validator.validate(request).await
            }
            kind => Err(Problem::new(
                ErrorType::ServerInternal,
                format!("cannot validate a {} challenge", kind.as_str()),
            )),
        }
    }
}

#[cfg(all(test, feature = "http-01", feature = "dns-01"))]
mod tests {
    use std::{
        net::{Ipv4Addr, TcpListener},
        time::Duration,
    };

    use tokio::net::UdpSocket;

    use super::*;

    fn http01(port: u16) -> Http01Validator {
        Http01Validator::builder()
            .port(port)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    /// A dns-01 validator that asks a resolver which never answers, so that
    /// building and using it needs no network.
    async fn dns01() -> (Dns01Validator, UdpSocket) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let validator = Dns01Validator::builder()
            .name_servers([socket.local_addr().unwrap()])
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        (validator, socket)
    }

    /// A port nothing listens on.
    fn closed_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn request(identifier: Identifier, kind: ChallengeType) -> ValidationRequest {
        ValidationRequest {
            identifier,
            wildcard: false,
            kind,
            token: "token".to_owned(),
            key_authorization: "token.thumbprint".to_owned(),
            key_authorization_digest: [0; 32],
        }
    }

    fn local() -> Identifier {
        Identifier::ip(Ipv4Addr::LOCALHOST.into())
    }

    #[tokio::test]
    async fn offers_http_before_dns() {
        let (dns01, _socket) = dns01().await;
        let validator = CombinedValidator::new().dns01(dns01).http01(http01(80));
        assert_eq!(
            validator.challenge_types(&Identifier::dns("example.org"), false),
            [ChallengeType::Http01, ChallengeType::Dns01]
        );
    }

    #[tokio::test]
    async fn wildcard_offers_dns_only() {
        let (dns01, _socket) = dns01().await;
        let both = CombinedValidator::new().http01(http01(80)).dns01(dns01);
        assert_eq!(
            both.challenge_types(&Identifier::dns("example.org"), true),
            [ChallengeType::Dns01]
        );

        let http_only = CombinedValidator::new().http01(http01(80));
        assert_eq!(
            http_only.challenge_types(&Identifier::dns("example.org"), true),
            []
        );
    }

    #[tokio::test]
    async fn ip_offers_http_only() {
        let (dns01, _socket) = dns01().await;
        let validator = CombinedValidator::new().http01(http01(80)).dns01(dns01);
        assert_eq!(
            validator.challenge_types(&local(), false),
            [ChallengeType::Http01]
        );
    }

    #[tokio::test]
    async fn disabled_kind_not_offered() {
        let (dns01, _socket) = dns01().await;
        let dns_only = CombinedValidator::new().dns01(dns01);
        assert_eq!(
            dns_only.challenge_types(&Identifier::dns("example.org"), false),
            [ChallengeType::Dns01]
        );
        assert_eq!(
            CombinedValidator::new().challenge_types(&Identifier::dns("example.org"), false),
            []
        );
    }

    #[tokio::test]
    async fn dispatches_http01() {
        let (dns01, _socket) = dns01().await;
        let validator = CombinedValidator::new()
            .http01(http01(closed_port()))
            .dns01(dns01);
        let problem = validator
            .validate(&request(local(), ChallengeType::Http01))
            .await
            .unwrap_err();
        assert_eq!(problem.kind, ErrorType::Connection, "{problem}");
    }

    #[tokio::test]
    async fn dispatches_dns01() {
        let (dns01, _socket) = dns01().await;
        let validator = CombinedValidator::new()
            .http01(http01(closed_port()))
            .dns01(dns01);
        let problem = validator
            .validate(&request(
                Identifier::dns("example.org"),
                ChallengeType::Dns01,
            ))
            .await
            .unwrap_err();
        assert_eq!(problem.kind, ErrorType::Dns, "{problem}");
        assert!(problem.detail.unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn refuses_disabled_and_unknown_kinds() {
        let validator = CombinedValidator::new().http01(http01(closed_port()));
        for kind in [
            ChallengeType::Dns01,
            ChallengeType::TlsAlpn01,
            ChallengeType::EmailReply00,
        ] {
            let problem = validator
                .validate(&request(Identifier::dns("example.org"), kind.clone()))
                .await
                .unwrap_err();
            assert_eq!(problem.kind, ErrorType::ServerInternal);
            assert_eq!(
                problem.detail.unwrap(),
                format!("cannot validate a {} challenge", kind.as_str())
            );
        }
    }
}
