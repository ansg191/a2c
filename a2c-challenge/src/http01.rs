use std::{borrow::Cow, error::Error as StdError, io, net::IpAddr, sync::Arc, time::Duration};

use a2c_api::{ChallengeValidator, ValidationRequest};
use a2c_proto::{ChallengeType, ErrorType, Identifier, IdentifierType, Problem};
use reqwest::{
    Client, StatusCode, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    redirect,
};

const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 10;
/// A key authorization is under 100 bytes; anything much longer is not one.
const MAX_BODY: usize = 1024;
/// How much of a wrong response is quoted back to the client.
const EXCERPT: usize = 64;

/// Validates `http-01` challenges (RFC 8555 Section 8.3).
///
/// Fetches `http://{identifier}/.well-known/acme-challenge/{token}` and
/// expects the key authorization as the body, give or take trailing
/// whitespace. It is offered for `dns` and `ip` identifiers (RFC 8738), and
/// never for wildcards.
///
/// Redirects are followed, up to ten of them, to `http` and `https` URLs on
/// ports 80 and 443. As the challenge is what proves control of the name,
/// the certificate of an `https` redirect target is not verified.
///
/// Every validation opens its own connection, straight to the target:
/// proxy settings in the environment are ignored.
///
/// `validate` must be called from within a Tokio runtime.
#[derive(Debug, Clone)]
pub struct Http01Validator {
    client: Client,
    port: u16,
}

/// Configures an [`Http01Validator`].
#[derive(Debug, Clone)]
pub struct Http01ValidatorBuilder {
    port: u16,
    timeout: Duration,
}

/// The HTTP client of an [`Http01Validator`] could not be set up.
#[derive(Debug, thiserror::Error)]
#[error("could not set up the HTTP client")]
pub struct BuildError(#[source] reqwest::Error);

impl Http01Validator {
    /// A validator with the default settings.
    pub fn new() -> Result<Self, BuildError> {
        Self::builder().build()
    }

    pub fn builder() -> Http01ValidatorBuilder {
        Http01ValidatorBuilder {
            port: HTTP_PORT,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

impl Http01ValidatorBuilder {
    /// The port to connect to instead of 80. Redirects may then go to this
    /// port as well.
    ///
    /// RFC 8555 requires port 80; anything else is for test setups where the
    /// server cannot reach it.
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The time one validation may take, redirects and all. Ten seconds by
    /// default.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> Result<Http01Validator, BuildError> {
        let port = self.port;
        let client = Client::builder()
            .user_agent(concat!("a2c-challenge/", env!("CARGO_PKG_VERSION")))
            .timeout(self.timeout)
            .redirect(redirect::Policy::custom(move |attempt| {
                // `previous` starts with the URL of the challenge itself.
                if attempt.previous().len() > MAX_REDIRECTS {
                    return attempt.error("too many redirects");
                }
                match check_redirect(attempt.url(), port) {
                    Ok(()) => attempt.follow(),
                    Err(reason) => attempt.error(reason),
                }
            }))
            .referer(false)
            .no_proxy()
            .pool_max_idle_per_host(0)
            .dns_resolver(Arc::new(Resolver))
            // SAFETY: TLS is only ever reached through a redirect, and the
            // first hop is plain HTTP, so whoever can tamper with the
            // connection can already send the validation anywhere. Verifying
            // the certificate of a redirect target would add no security,
            // and it would refuse the hosts that need this the most: those
            // that redirect to HTTPS while their certificate is expired,
            // self-signed, or not issued yet. The client is private to this
            // validator and sends nothing secret.
            .tls_danger_accept_invalid_certs(true)
            .build()
            .map_err(BuildError)?;
        Ok(Http01Validator { client, port })
    }
}

impl ChallengeValidator for Http01Validator {
    fn challenge_types(&self, identifier: &Identifier, wildcard: bool) -> Vec<ChallengeType> {
        match identifier.kind {
            IdentifierType::Dns | IdentifierType::Ip if !wildcard => vec![ChallengeType::Http01],
            _ => Vec::new(),
        }
    }

    async fn validate(&self, request: &ValidationRequest) -> Result<(), Problem> {
        if request.kind != ChallengeType::Http01 {
            return Err(Problem::new(
                ErrorType::ServerInternal,
                format!("cannot validate a {} challenge", request.kind.as_str()),
            ));
        }
        let url = challenge_url(&request.identifier, self.port, &request.token)?;

        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| fetch_problem(&error))?;
        if response.status() != StatusCode::OK {
            return Err(Problem::new(
                ErrorType::IncorrectResponse,
                format!(
                    "{} answered with status {}",
                    response.url(),
                    response.status().as_u16()
                ),
            ));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| fetch_problem(&error))?
        {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return Err(Problem::new(
                    ErrorType::IncorrectResponse,
                    format!(
                        "the response of {} is too long to be a key authorization",
                        response.url()
                    ),
                ));
            }
        }

        // RFC 8555 Section 8.3: whitespace at the end of the body is ignored.
        if body.trim_ascii_end() == request.key_authorization.as_bytes() {
            Ok(())
        } else {
            let excerpt = String::from_utf8_lossy(&body[..body.len().min(EXCERPT)]);
            Err(Problem::new(
                ErrorType::IncorrectResponse,
                format!(
                    "the response of {} is not the key authorization; it starts with {excerpt:?}",
                    response.url()
                ),
            ))
        }
    }
}

#[expect(
    clippy::result_large_err,
    reason = "the problem is the product here, not an exceptional path"
)]
fn challenge_url(identifier: &Identifier, port: u16, token: &str) -> Result<Url, Problem> {
    let unusable = || {
        Problem::new(
            ErrorType::ServerInternal,
            format!(
                "cannot validate the {} identifier {:?} over HTTP",
                identifier.kind.as_str(),
                identifier.value
            ),
        )
    };
    let host = match identifier.kind {
        IdentifierType::Dns => Cow::Borrowed(identifier.value.as_str()),
        IdentifierType::Ip => match identifier.value.parse().map_err(|_| unusable())? {
            IpAddr::V4(_) => Cow::Borrowed(identifier.value.as_str()),
            IpAddr::V6(addr) => Cow::Owned(format!("[{addr}]")),
        },
        _ => return Err(unusable()),
    };
    Url::parse(&format!(
        "http://{host}:{port}/.well-known/acme-challenge/{token}"
    ))
    .map_err(|_| unusable())
}

/// Whether a redirect may be followed, given the port challenges are fetched
/// from.
fn check_redirect(url: &Url, port: u16) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("redirect to the {} scheme", url.scheme()));
    }
    match url.port_or_known_default() {
        Some(target) if [HTTP_PORT, HTTPS_PORT, port].contains(&target) => Ok(()),
        Some(target) => Err(format!("redirect to port {target}")),
        None => Err("redirect without a port".to_owned()),
    }
}

/// The problem for a request that got no usable response.
fn fetch_problem(error: &reqwest::Error) -> Problem {
    let mut kind = ErrorType::Connection;
    let mut detail = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.is::<DnsError>() {
            kind = ErrorType::Dns;
        }
        detail.push_str(": ");
        detail.push_str(&cause.to_string());
        source = cause.source();
    }
    Problem::new(kind, detail)
}

/// The system resolver, with failures marked so that [`fetch_problem`] can
/// tell them from connection failures.
struct Resolver;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct DnsError(io::Error);

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map_err(DnsError)?
                .collect();
            if addrs.is_empty() {
                return Err(DnsError(io::Error::other("the name has no addresses")).into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, TcpListener as StdTcpListener},
        sync::Mutex,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    const KEY_AUTHORIZATION: &str =
        "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
    const CHALLENGE_PATH: &str =
        "/.well-known/acme-challenge/evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

    fn local() -> Identifier {
        Identifier::ip(Ipv4Addr::LOCALHOST.into())
    }

    fn request(identifier: Identifier) -> ValidationRequest {
        ValidationRequest {
            identifier,
            wildcard: false,
            kind: ChallengeType::Http01,
            token: TOKEN.to_owned(),
            key_authorization: KEY_AUTHORIZATION.to_owned(),
            key_authorization_digest: [0; 32],
        }
    }

    fn validator(port: u16) -> Http01Validator {
        Http01Validator::builder()
            .port(port)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    fn response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn ok(body: &str) -> String {
        response("200 OK", "", body)
    }

    fn redirect(location: &str) -> String {
        response("302 Found", &format!("location: {location}\r\n"), "")
    }

    /// Serves every request on a local port with what `respond` makes of the
    /// request target, and records the targets asked for.
    async fn serve(
        respond: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let targets = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let target = head.split(' ').nth(1).unwrap();
                targets.lock().unwrap().push(target.to_owned());
                stream.write_all(respond(target).as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        (port, seen)
    }

    #[expect(
        clippy::result_large_err,
        reason = "the problem is the product here, not an exceptional path"
    )]
    async fn validate(port: u16) -> Result<(), Problem> {
        validator(port).validate(&request(local())).await
    }

    fn kind(outcome: Result<(), Problem>) -> ErrorType {
        outcome.unwrap_err().kind
    }

    #[test]
    fn offers_http_01_for_names_and_addresses_but_not_wildcards() {
        let validator = Http01Validator::new().unwrap();
        let dns = Identifier::dns("example.org");
        assert_eq!(
            validator.challenge_types(&dns, false),
            [ChallengeType::Http01]
        );
        assert_eq!(
            validator.challenge_types(&local(), false),
            [ChallengeType::Http01]
        );
        assert_eq!(validator.challenge_types(&dns, true), []);
        let email = Identifier::email("someone@example.org");
        assert_eq!(validator.challenge_types(&email, false), []);
    }

    #[test]
    fn builds_the_challenge_url() {
        let url = |identifier, port| challenge_url(&identifier, port, "tok").unwrap().to_string();
        assert_eq!(
            url(Identifier::dns("example.org"), 80),
            "http://example.org/.well-known/acme-challenge/tok"
        );
        assert_eq!(
            url(Identifier::ip("2001:db8::1".parse().unwrap()), 5002),
            "http://[2001:db8::1]:5002/.well-known/acme-challenge/tok"
        );
        let email = Identifier::email("someone@example.org");
        assert_eq!(
            challenge_url(&email, 80, "tok").unwrap_err().kind,
            ErrorType::ServerInternal
        );
    }

    #[test]
    fn redirects_stay_on_the_web_ports() {
        let check = |url: &str| check_redirect(&Url::parse(url).unwrap(), 5002);
        assert!(check("http://example.org/a").is_ok());
        assert!(check("https://example.org/a").is_ok());
        assert!(check("https://example.org:80/a").is_ok());
        assert!(check("http://example.org:5002/a").is_ok());
        assert!(check("http://example.org:8080/a").is_err());
        assert!(check("ftp://example.org/a").is_err());
    }

    #[tokio::test]
    async fn accepts_the_key_authorization() {
        let (port, seen) = serve(|_| ok(KEY_AUTHORIZATION)).await;
        assert_eq!(validate(port).await, Ok(()));
        assert_eq!(*seen.lock().unwrap(), [CHALLENGE_PATH]);
    }

    #[tokio::test]
    async fn ignores_trailing_whitespace() {
        let (port, _) = serve(|_| ok(&format!("{KEY_AUTHORIZATION}\r\n"))).await;
        assert_eq!(validate(port).await, Ok(()));
    }

    #[tokio::test]
    async fn resolves_names() {
        let (port, _) = serve(|_| ok(KEY_AUTHORIZATION)).await;
        let outcome = validator(port)
            .validate(&request(Identifier::dns("localhost")))
            .await;
        assert_eq!(outcome, Ok(()));
    }

    #[tokio::test]
    async fn refuses_another_body() {
        let (port, _) = serve(|_| ok("something else")).await;
        let problem = validate(port).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::IncorrectResponse);
        assert!(problem.detail.unwrap().contains("\"something else\""));

        // Leading whitespace is not forgiven, nor is a longer body.
        let (port, _) = serve(|_| ok(&format!(" {KEY_AUTHORIZATION}"))).await;
        assert_eq!(kind(validate(port).await), ErrorType::IncorrectResponse);
        let (port, _) = serve(|_| ok(&format!("{KEY_AUTHORIZATION}x"))).await;
        assert_eq!(kind(validate(port).await), ErrorType::IncorrectResponse);
    }

    #[tokio::test]
    async fn refuses_an_oversized_body() {
        let (port, _) = serve(|_| ok(&"a".repeat(MAX_BODY + 1))).await;
        assert_eq!(kind(validate(port).await), ErrorType::IncorrectResponse);
    }

    #[tokio::test]
    async fn refuses_another_status() {
        let (port, _) = serve(|_| response("404 Not Found", "", KEY_AUTHORIZATION)).await;
        let problem = validate(port).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::IncorrectResponse);
        assert!(problem.detail.unwrap().contains("status 404"));
    }

    #[tokio::test]
    async fn follows_redirects() {
        let (port, seen) = serve(|target| match target {
            "/elsewhere" => ok(KEY_AUTHORIZATION),
            _ => redirect("/elsewhere"),
        })
        .await;
        assert_eq!(validate(port).await, Ok(()));
        assert_eq!(*seen.lock().unwrap(), [CHALLENGE_PATH, "/elsewhere"]);
    }

    #[tokio::test]
    async fn refuses_redirects_to_other_ports() {
        let (other, other_seen) = serve(|_| ok(KEY_AUTHORIZATION)).await;
        let (port, _) = serve(move |_| redirect(&format!("http://127.0.0.1:{other}/"))).await;
        let problem = validate(port).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::Connection);
        assert!(
            problem
                .detail
                .unwrap()
                .contains(&format!("redirect to port {other}"))
        );
        assert!(other_seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gives_up_on_a_redirect_loop() {
        let (port, seen) = serve(|_| redirect("/again")).await;
        let problem = validate(port).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::Connection);
        assert!(problem.detail.unwrap().contains("too many redirects"));
        assert_eq!(seen.lock().unwrap().len(), MAX_REDIRECTS + 1);
    }

    #[tokio::test]
    async fn reports_a_refused_connection() {
        let port = {
            let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        assert_eq!(kind(validate(port).await), ErrorType::Connection);
    }

    #[tokio::test]
    async fn reports_a_timeout() {
        // Connections are accepted by the kernel, and then nothing happens.
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let validator = Http01Validator::builder()
            .port(listener.local_addr().unwrap().port())
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let outcome = validator.validate(&request(local())).await;
        assert_eq!(kind(outcome), ErrorType::Connection);
    }

    #[tokio::test]
    async fn reports_a_name_that_does_not_resolve() {
        let outcome = validator(HTTP_PORT)
            .validate(&request(Identifier::dns("nonexistent.invalid")))
            .await;
        assert_eq!(kind(outcome), ErrorType::Dns);
    }

    #[tokio::test]
    async fn refuses_other_challenge_types() {
        let mut request = request(local());
        request.kind = ChallengeType::Dns01;
        let outcome = validator(HTTP_PORT).validate(&request).await;
        assert_eq!(kind(outcome), ErrorType::ServerInternal);
    }
}
