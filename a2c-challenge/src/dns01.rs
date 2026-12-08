use std::{net::SocketAddr, time::Duration};

use a2c_api::{ChallengeValidator, ValidationRequest};
use a2c_proto::{Base64Url, ChallengeType, ErrorType, Identifier, IdentifierType, Problem};
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{Name, RData},
};

use crate::BuildError;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Validates `dns-01` challenges (RFC 8555 Section 8.4).
///
/// Looks up the TXT records of `_acme-challenge.{identifier}` and expects
/// one of them to be the base64url-encoded digest of the key authorization.
/// It is offered for `dns` identifiers only, wildcards included: for
/// `*.example.org` the record is that of `example.org`.
///
/// The lookup goes through a recursive resolver, by default the one the
/// system is configured with. That resolver follows CNAMEs, so the record
/// may be delegated to another zone, and its cache decides how soon a new
/// record is seen; the validator itself caches nothing. DNSSEC is left to
/// the resolver too.
///
/// `validate` must be called from within a Tokio runtime.
#[derive(Debug, Clone)]
pub struct Dns01Validator {
    resolver: TokioResolver,
    timeout: Duration,
}

/// Configures a [`Dns01Validator`].
#[derive(Debug, Clone)]
pub struct Dns01ValidatorBuilder {
    name_servers: Option<Vec<SocketAddr>>,
    timeout: Duration,
}

impl Dns01Validator {
    /// A validator with the default settings.
    pub fn new() -> Result<Self, BuildError> {
        Self::builder().build()
    }

    pub fn builder() -> Dns01ValidatorBuilder {
        Dns01ValidatorBuilder {
            name_servers: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

impl Dns01ValidatorBuilder {
    /// The recursive resolvers to ask instead of the system's, over UDP and
    /// TCP.
    #[must_use]
    pub fn name_servers(mut self, name_servers: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.name_servers = Some(name_servers.into_iter().collect());
        self
    }

    /// The time one validation may take. Ten seconds by default.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> Result<Dns01Validator, BuildError> {
        let provider = TokioRuntimeProvider::default();
        let mut builder = match self.name_servers {
            Some(name_servers) => {
                let name_servers = name_servers
                    .into_iter()
                    .map(configure_name_server)
                    .collect();
                TokioResolver::builder_with_config(
                    ResolverConfig::from_name_servers(name_servers),
                    provider,
                )
            }
            None => TokioResolver::builder(provider).map_err(|error| BuildError(error.into()))?,
        };
        let options = builder.options_mut();
        // Every validation has to see the zone as it is now.
        options.cache_size = 0;
        options.use_hosts_file = ResolveHosts::Never;
        let resolver = builder.build().map_err(|error| BuildError(error.into()))?;
        Ok(Dns01Validator {
            resolver,
            timeout: self.timeout,
        })
    }
}

fn configure_name_server(addr: SocketAddr) -> NameServerConfig {
    let connections = [ConnectionConfig::udp(), ConnectionConfig::tcp()]
        .into_iter()
        .map(|mut connection| {
            connection.port = addr.port();
            connection
        })
        .collect();
    NameServerConfig::new(addr.ip(), true, connections)
}

impl ChallengeValidator for Dns01Validator {
    fn challenge_types(&self, identifier: &Identifier, _wildcard: bool) -> Vec<ChallengeType> {
        match identifier.kind {
            IdentifierType::Dns => vec![ChallengeType::Dns01],
            _ => Vec::new(),
        }
    }

    async fn validate(&self, request: &ValidationRequest) -> Result<(), Problem> {
        if request.kind != ChallengeType::Dns01 {
            return Err(Problem::new(
                ErrorType::ServerInternal,
                format!("cannot validate a {} challenge", request.kind.as_str()),
            ));
        }
        let name = build_record_name(&request.identifier)?;
        let expected = Base64Url(request.key_authorization_digest.to_vec()).encode();

        let lookup = match tokio::time::timeout(
            self.timeout,
            self.resolver.txt_lookup(name.clone()),
        )
        .await
        {
            Ok(Ok(lookup)) => lookup,
            // Both a name that does not exist and one without TXT records.
            Ok(Err(error)) if error.is_no_records_found() => {
                return Err(Problem::new(
                    ErrorType::IncorrectResponse,
                    format!("there is no TXT record at {name}"),
                ));
            }
            Ok(Err(error)) => {
                return Err(Problem::new(
                    ErrorType::Dns,
                    format!("looking up the TXT records of {name} failed: {error}"),
                ));
            }
            Err(_) => {
                return Err(Problem::new(
                    ErrorType::Dns,
                    format!("looking up the TXT records of {name} timed out"),
                ));
            }
        };

        // A record is a sequence of strings, which only together are its
        // value (RFC 1035 Section 3.3.14).
        let mut records = lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(txt.txt_data.concat()),
                _ => None,
            });
        let mut others = 0;
        if records.any(|value| {
            others += 1;
            value == expected.as_bytes()
        }) {
            Ok(())
        } else {
            Err(Problem::new(
                ErrorType::IncorrectResponse,
                format!(
                    "none of the {others} TXT records at {name} is the digest of the key \
                     authorization"
                ),
            ))
        }
    }
}

/// Where the record of an identifier is: `_acme-challenge.` + the name, as a
/// fully qualified name so that no search domain is tried.
#[expect(
    clippy::result_large_err,
    reason = "the problem is the product here, not an exceptional path"
)]
fn build_record_name(identifier: &Identifier) -> Result<Name, Problem> {
    let unusable = || {
        Problem::new(
            ErrorType::ServerInternal,
            format!(
                "cannot validate the {} identifier {:?} over DNS",
                identifier.kind.as_str(),
                identifier.value
            ),
        )
    };
    if identifier.kind != IdentifierType::Dns {
        return Err(unusable());
    }
    let host = identifier.value.trim_end_matches('.');
    Name::from_ascii(format!("_acme-challenge.{host}.")).map_err(|_| unusable())
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::{Arc, Mutex},
    };

    use hickory_resolver::proto::{
        op::{Message, OpCode, Query, ResponseCode},
        rr::{
            Record, RecordType,
            rdata::{CNAME, TXT},
        },
    };
    use tokio::net::UdpSocket;

    use super::*;

    const RECORD: &str = "_acme-challenge.example.org.";
    /// base64url of [`DIGEST`].
    const VALUE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const DIGEST: [u8; 32] = [1; 32];

    fn request(identifier: Identifier) -> ValidationRequest {
        ValidationRequest {
            identifier,
            wildcard: false,
            kind: ChallengeType::Dns01,
            token: "token".to_owned(),
            key_authorization: "token.thumbprint".to_owned(),
            key_authorization_digest: DIGEST,
        }
    }

    fn validator(name_server: SocketAddr) -> Dns01Validator {
        Dns01Validator::builder()
            .name_servers([name_server])
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    fn txt(name: &str, strings: &[&str]) -> Record {
        let strings = strings.iter().map(|string| string.as_bytes());
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::TXT(TXT::try_new(strings).unwrap()),
        )
    }

    type Answer = (ResponseCode, Vec<Record>);

    fn records(records: impl IntoIterator<Item = Record>) -> Answer {
        (ResponseCode::NoError, records.into_iter().collect())
    }

    /// Answers every query on a local UDP port with what `answer` makes of
    /// it, and records the queries asked.
    async fn serve(
        answer: impl Fn(&Query) -> Answer + Send + 'static,
    ) -> (SocketAddr, Arc<Mutex<Vec<Query>>>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queries = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = [0; 1024];
            loop {
                let (len, client) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..len]).unwrap();
                let query = request.queries[0].clone();
                let (code, records) = answer(&query);
                queries.lock().unwrap().push(query.clone());

                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.response_code = code;
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.add_query(query).add_answers(records);
                socket
                    .send_to(&response.to_vec().unwrap(), client)
                    .await
                    .unwrap();
            }
        });
        (addr, seen)
    }

    #[expect(
        clippy::result_large_err,
        reason = "the problem is the product here, not an exceptional path"
    )]
    async fn validate(name_server: SocketAddr) -> Result<(), Problem> {
        validator(name_server)
            .validate(&request(Identifier::dns("example.org")))
            .await
    }

    fn kind(outcome: Result<(), Problem>) -> ErrorType {
        outcome.unwrap_err().kind
    }

    #[tokio::test]
    async fn offers_dns_01_for_names_and_wildcards_only() {
        let validator = validator((Ipv4Addr::LOCALHOST, 53).into());
        let dns = Identifier::dns("example.org");
        assert_eq!(
            validator.challenge_types(&dns, false),
            [ChallengeType::Dns01]
        );
        assert_eq!(
            validator.challenge_types(&dns, true),
            [ChallengeType::Dns01]
        );
        let ip = Identifier::ip(Ipv4Addr::LOCALHOST.into());
        assert_eq!(validator.challenge_types(&ip, false), []);
        let email = Identifier::email("someone@example.org");
        assert_eq!(validator.challenge_types(&email, false), []);
    }

    #[test]
    fn names_the_record() {
        let name = |identifier| build_record_name(&identifier).unwrap().to_string();
        assert_eq!(name(Identifier::dns("example.org")), RECORD);
        assert_eq!(name(Identifier::dns("example.org.")), RECORD);
        let ip = Identifier::ip(Ipv4Addr::LOCALHOST.into());
        assert_eq!(
            build_record_name(&ip).unwrap_err().kind,
            ErrorType::ServerInternal
        );
    }

    #[tokio::test]
    async fn accepts_the_digest() {
        let (addr, seen) = serve(|_| records([txt(RECORD, &[VALUE])])).await;
        assert_eq!(validate(addr).await, Ok(()));

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].name.to_string(), RECORD);
        assert_eq!(seen[0].query_type, RecordType::TXT);
    }

    #[tokio::test]
    async fn asks_for_the_same_record_for_a_wildcard() {
        let (addr, seen) = serve(|_| records([txt(RECORD, &[VALUE])])).await;
        let mut request = request(Identifier::dns("example.org"));
        request.wildcard = true;
        assert_eq!(validator(addr).validate(&request).await, Ok(()));
        assert_eq!(seen.lock().unwrap()[0].name.to_string(), RECORD);
    }

    #[tokio::test]
    async fn accepts_one_record_among_several() {
        let (addr, _) = serve(|_| {
            records([
                txt(RECORD, &["left over from another order"]),
                txt(RECORD, &[VALUE]),
            ])
        })
        .await;
        assert_eq!(validate(addr).await, Ok(()));
    }

    #[tokio::test]
    async fn joins_the_strings_of_a_record() {
        let (head, tail) = VALUE.split_at(20);
        let (addr, _) = serve(move |_| records([txt(RECORD, &[head, tail])])).await;
        assert_eq!(validate(addr).await, Ok(()));
    }

    #[tokio::test]
    async fn accepts_a_delegated_record() {
        let (addr, _) = serve(|_| {
            let target = "example.org.acme.example.net.";
            let alias = Record::from_rdata(
                Name::from_ascii(RECORD).unwrap(),
                300,
                RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
            );
            records([alias, txt(target, &[VALUE])])
        })
        .await;
        assert_eq!(validate(addr).await, Ok(()));
    }

    #[tokio::test]
    async fn refuses_other_values() {
        let (addr, _) = serve(|_| {
            records([
                txt(RECORD, &["something else"]),
                // The key authorization itself is not what belongs here.
                txt(RECORD, &["token.thumbprint"]),
            ])
        })
        .await;
        let problem = validate(addr).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::IncorrectResponse);
        assert!(
            problem
                .detail
                .unwrap()
                .contains("none of the 2 TXT records")
        );
    }

    #[tokio::test]
    async fn refuses_a_missing_record() {
        let (addr, _) = serve(|_| (ResponseCode::NXDomain, Vec::new())).await;
        let problem = validate(addr).await.unwrap_err();
        assert_eq!(problem.kind, ErrorType::IncorrectResponse);
        assert!(problem.detail.unwrap().contains(RECORD));

        // The name exists, but has no TXT records.
        let (addr, _) = serve(|_| records([])).await;
        assert_eq!(kind(validate(addr).await), ErrorType::IncorrectResponse);
    }

    #[tokio::test]
    async fn sees_a_record_that_has_changed() {
        let current = Arc::new(Mutex::new("stale"));
        let served = Arc::clone(&current);
        let (addr, seen) = serve(move |_| records([txt(RECORD, &[*served.lock().unwrap()])])).await;
        let validator = validator(addr);
        let request = request(Identifier::dns("example.org"));

        assert_eq!(
            kind(validator.validate(&request).await),
            ErrorType::IncorrectResponse
        );
        *current.lock().unwrap() = VALUE;
        assert_eq!(validator.validate(&request).await, Ok(()));
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn reports_a_failing_resolver() {
        let (addr, _) = serve(|_| (ResponseCode::ServFail, Vec::new())).await;
        assert_eq!(kind(validate(addr).await), ErrorType::Dns);
    }

    #[tokio::test]
    async fn reports_a_timeout() {
        // A resolver that never answers.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let validator = Dns01Validator::builder()
            .name_servers([socket.local_addr().unwrap()])
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let problem = validator
            .validate(&request(Identifier::dns("example.org")))
            .await
            .unwrap_err();
        assert_eq!(problem.kind, ErrorType::Dns);
        assert!(problem.detail.unwrap().contains("timed out"));
    }

    #[tokio::test]
    #[ignore = "needs the system resolver and the network"]
    async fn asks_the_system_resolver() {
        let outcome = Dns01Validator::new()
            .unwrap()
            .validate(&request(Identifier::dns("example.org")))
            .await;
        assert_eq!(kind(outcome), ErrorType::IncorrectResponse);
    }

    #[tokio::test]
    async fn refuses_other_challenge_types_and_identifiers() {
        let validator = validator((Ipv4Addr::LOCALHOST, 53).into());
        let mut other = request(Identifier::dns("example.org"));
        other.kind = ChallengeType::Http01;
        assert_eq!(
            kind(validator.validate(&other).await),
            ErrorType::ServerInternal
        );
        let ip = request(Identifier::ip(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(
            kind(validator.validate(&ip).await),
            ErrorType::ServerInternal
        );
    }
}
