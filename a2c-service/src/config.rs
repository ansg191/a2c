use std::time::Duration;

/// Settings of a [`Service`](crate::Service).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The URL the server is reachable at, without a trailing slash, e.g.
    /// `https://acme.example.com`. Every resource URL starts with it.
    ///
    /// Clients sign the URL they send a request to, and the signed URL must
    /// equal the one built from this value byte for byte, so it has to be
    /// the externally visible one.
    pub base_url: String,
    /// How long a nonce can be used after it was handed out.
    pub nonce_lifetime: Duration,
    /// How long the client has to get an order from pending to finalized.
    pub order_lifetime: Duration,
    /// How long the client has to complete a challenge of an authorization.
    pub authorization_lifetime: Duration,
    /// How long a client should wait before fetching a processing order or
    /// challenge again.
    pub retry_after: Duration,
    /// How long a client should wait before fetching renewal information
    /// again (RFC 9773 Section 4.3).
    pub renewal_info_retry_after: Duration,
    /// URL of the terms of service. If set, new accounts must agree to them.
    pub terms_of_service: Option<String>,
    /// URL of a website about the server, advertised in the directory.
    pub website: Option<String>,
    /// Hostnames the CA recognizes as itself in CAA records, advertised in
    /// the directory.
    pub caa_identities: Vec<String>,
}

impl Config {
    /// The defaults, for a server reachable at `base_url`.
    pub fn new(base_url: impl Into<String>) -> Self {
        const HOUR: u64 = 60 * 60;
        Self {
            base_url: base_url.into(),
            nonce_lifetime: Duration::from_secs(HOUR),
            order_lifetime: Duration::from_secs(7 * 24 * HOUR),
            authorization_lifetime: Duration::from_secs(7 * 24 * HOUR),
            retry_after: Duration::from_secs(5),
            renewal_info_retry_after: Duration::from_secs(6 * HOUR),
            terms_of_service: None,
            website: None,
            caa_identities: Vec::new(),
        }
    }
}
