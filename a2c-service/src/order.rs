//! Orders: creation, status and finalization (RFC 8555 Section 7.4).

use a2c_api::{
    Account, Authorization, AuthorizationId, CaError, CaHandler, Certificate, CertificateId,
    Challenge, ChallengeId, ChallengeValidator, Issuance, IssuanceRequest, Order, OrderId, Store,
};
use a2c_proto::{
    self as proto, AuthorizationStatus, CertId, ChallengeStatus, ErrorType, Finalize, FlattenedJws,
    Identifier, NewOrder, OrderStatus, Problem,
};

use crate::{
    Error, Response, Service,
    account::ID_BYTES,
    crypto, expiry, identifier,
    jws::{payload, post_as_get},
    x509,
};

/// Random bytes in a challenge token: 256 bits of entropy, twice what
/// RFC 8555 Section 11.3 asks for.
const TOKEN_BYTES: usize = 32;

/// Outcome of asking the CA again about a processing order.
pub(crate) enum Poll {
    /// The certificate is there; the order is valid.
    Issued,
    /// The CA is still working on it.
    Pending,
    /// The CA refused; the order is invalid.
    Rejected,
    /// The CA could not be asked.
    Failed(Error),
}

fn sort_key(identifier: &Identifier) -> (&str, &str) {
    (identifier.kind.as_str(), &identifier.value)
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    fn wire_order(&self, order: &Order) -> proto::Order {
        proto::Order {
            status: order.status,
            expires: Some(order.expires),
            identifiers: order.identifiers.clone(),
            not_before: order.not_before,
            not_after: order.not_after,
            error: order.error.clone(),
            authorizations: order
                .authorization_ids
                .iter()
                .map(|id| self.urls.authorization(id))
                .collect(),
            finalize: self.urls.finalize(&order.id),
            certificate: order
                .certificate_id
                .as_ref()
                .map(|id| self.urls.certificate(id)),
            replaces: order.replaces.clone(),
        }
    }

    fn order_response(&self, status: u16, order: &Order) -> Response<proto::Order> {
        let processing = order.status == OrderStatus::Processing;
        self.respond(status, self.wire_order(order))
            .location(self.urls.order(&order.id))
            .retry_after(processing.then_some(self.config.retry_after))
    }

    /// Loads an order of `account` and brings its status up to date.
    async fn load_order(&self, id: &OrderId, account: &Account) -> Result<Order, Error> {
        let mut order = self
            .store
            .order(id)
            .await?
            .ok_or_else(|| Error::not_found("order"))?;
        if order.account_id != account.id {
            return Err(Error::unauthorized(
                "the order belongs to a different account",
            ));
        }
        self.refresh_order(&mut order).await?;
        Ok(order)
    }

    /// Applies what has happened to an order without anyone telling it: its
    /// expiry, or the CA finishing a pending issuance.
    async fn refresh_order(&self, order: &mut Order) -> Result<(), Error> {
        match order.status {
            OrderStatus::Pending | OrderStatus::Ready if order.expires <= self.now() => {
                self.expire_order(order).await
            }
            OrderStatus::Processing => {
                // A CA that cannot be reached leaves the order processing;
                // the client will be back.
                self.poll_issuance(order).await.map(|_| ())
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn expire_order(&self, order: &mut Order) -> Result<(), Error> {
        self.invalidate_order(
            order,
            Problem::new(
                ErrorType::Malformed,
                "the order expired before it was finalized",
            ),
        )
        .await
    }

    async fn invalidate_order(&self, order: &mut Order, problem: Problem) -> Result<(), Error> {
        order.status = OrderStatus::Invalid;
        order.error = Some(problem);
        order.issuance_token = None;
        Ok(self.store.update_order(order).await?)
    }

    /// Re-derives the status of a pending order from its authorizations
    /// (RFC 8555 Section 7.1.6): ready once all are valid, invalid as soon
    /// as one can no longer become valid.
    pub(crate) async fn settle_order(&self, order_id: &OrderId) -> Result<(), Error> {
        let Some(mut order) = self.store.order(order_id).await? else {
            return Ok(());
        };
        if order.status != OrderStatus::Pending {
            return Ok(());
        }
        let authorizations = self.store.authorizations_by_order(order_id).await?;
        let failed = authorizations.iter().find(|authorization| {
            !matches!(
                authorization.status,
                AuthorizationStatus::Pending | AuthorizationStatus::Valid
            )
        });
        if let Some(failed) = failed {
            let mut problem = Problem::new(
                ErrorType::Unauthorized,
                "an authorization of the order can no longer be completed",
            );
            let mut cause = Problem::new(
                ErrorType::Unauthorized,
                format!("the authorization is {:?}", failed.status).to_lowercase(),
            );
            // Prefer the error of the challenge that failed, if one did.
            let challenges = self.store.challenges_by_authorization(&failed.id).await?;
            if let Some(error) = challenges.into_iter().find_map(|challenge| challenge.error) {
                cause = error;
            }
            cause.identifier = Some(failed.identifier.clone());
            problem.subproblems.push(cause);
            self.invalidate_order(&mut order, problem).await
        } else if authorizations
            .iter()
            .all(|authorization| authorization.status == AuthorizationStatus::Valid)
        {
            order.status = OrderStatus::Ready;
            Ok(self.store.update_order(&order).await?)
        } else {
            Ok(())
        }
    }

    /// Checks the `replaces` field of a new order (RFC 9773 Section 5) and
    /// returns the certificate it names.
    async fn check_replaces(
        &self,
        cert_id: &CertId,
        account: &Account,
        identifiers: &[Identifier],
    ) -> Result<Certificate, Error> {
        let certificate = self
            .store
            .certificate_by_cert_id(cert_id)
            .await?
            .ok_or_else(|| {
                Error::malformed("replaces names a certificate this server did not issue")
            })?;
        if certificate.account_id != account.id {
            return Err(Error::unauthorized(
                "replaces names a certificate of a different account",
            ));
        }
        let replaced = match self.store.order(&certificate.order_id).await? {
            Some(order) => order,
            None => return Err(Error::internal("certificate without an order")),
        };
        if !identifiers
            .iter()
            .any(|identifier| replaced.identifiers.contains(identifier))
        {
            return Err(Error::malformed(
                "the order shares no identifier with the certificate it replaces",
            ));
        }
        if let Some(successor_id) = &certificate.replaced_by {
            // A failed replacement order does not use up the certificate.
            let successor = self.store.order(successor_id).await?;
            if successor.is_some_and(|order| order.status != OrderStatus::Invalid) {
                return Err(Error::new(
                    ErrorType::AlreadyReplaced,
                    "the certificate has already been replaced by another order",
                ));
            }
        }
        Ok(certificate)
    }

    /// The newOrder resource (RFC 8555 Section 7.4).
    pub async fn new_order(&self, jws: &FlattenedJws) -> Result<Response<proto::Order>, Error> {
        let account = self.authenticate(jws, &self.urls.new_order()).await?;
        let request: NewOrder = payload(jws)?;
        if request.identifiers.is_empty() {
            return Err(Error::malformed("an order needs at least one identifier"));
        }
        if let (Some(not_before), Some(not_after)) = (request.not_before, request.not_after)
            && not_after <= not_before
        {
            return Err(Error::malformed("notAfter must be later than notBefore"));
        }

        // Check every identifier and pick its challenges, collecting all the
        // refusals rather than stopping at the first.
        let mut checked = Vec::new();
        let mut refused = Vec::new();
        for requested in &request.identifiers {
            match identifier::check(requested) {
                Ok(identifier) if checked.iter().any(|(seen, _)| *seen == identifier) => {}
                Ok(identifier) => {
                    let kinds = self
                        .validator
                        .challenge_types(&identifier.base, identifier.wildcard);
                    if kinds.is_empty() {
                        let mut problem = Problem::new(
                            ErrorType::RejectedIdentifier,
                            "the server cannot validate this identifier",
                        );
                        problem.identifier = Some(requested.clone());
                        refused.push(problem);
                    } else {
                        checked.push((identifier, kinds));
                    }
                }
                Err(problem) => refused.push(problem),
            }
        }
        if !refused.is_empty() {
            let mut problem = Problem::new(
                refused[0].kind.clone(),
                "some identifiers of the order were refused",
            );
            problem.subproblems = refused;
            return Err(problem.into());
        }
        let identifiers: Vec<Identifier> = checked
            .iter()
            .map(|(identifier, _)| identifier.identifier.clone())
            .collect();

        let replaced = match &request.replaces {
            Some(cert_id) => Some(self.check_replaces(cert_id, &account, &identifiers).await?),
            None => None,
        };

        let now = self.now();
        let order_id = OrderId::new(crypto::random_token(ID_BYTES)?);
        let mut authorizations = Vec::new();
        let mut challenges = Vec::new();
        for (identifier, kinds) in checked {
            let authorization = Authorization {
                id: AuthorizationId::new(crypto::random_token(ID_BYTES)?),
                account_id: account.id.clone(),
                order_id: order_id.clone(),
                status: AuthorizationStatus::Pending,
                expires: expiry(now, self.config.authorization_lifetime),
                wildcard: identifier.wildcard,
                identifier: identifier.base,
            };
            for kind in kinds {
                challenges.push(Challenge {
                    id: ChallengeId::new(crypto::random_token(ID_BYTES)?),
                    authorization_id: authorization.id.clone(),
                    kind,
                    token: crypto::random_token(TOKEN_BYTES)?,
                    status: ChallengeStatus::Pending,
                    validated: None,
                    error: None,
                });
            }
            authorizations.push(authorization);
        }
        let order = Order {
            id: order_id,
            account_id: account.id,
            status: OrderStatus::Pending,
            expires: expiry(now, self.config.order_lifetime),
            identifiers,
            not_before: request.not_before,
            not_after: request.not_after,
            error: None,
            authorization_ids: authorizations.iter().map(|a| a.id.clone()).collect(),
            certificate_id: None,
            replaces: request.replaces,
            issuance_token: None,
            created_at: now,
        };
        self.store
            .insert_order(&order, &authorizations, &challenges)
            .await?;
        if let Some(mut replaced) = replaced {
            replaced.replaced_by = Some(order.id.clone());
            self.store.update_certificate(&replaced).await?;
        }
        Ok(self.order_response(201, &order))
    }

    /// An order resource, fetched with POST-as-GET.
    pub async fn order(
        &self,
        id: &OrderId,
        jws: &FlattenedJws,
    ) -> Result<Response<proto::Order>, Error> {
        let account = self.authenticate(jws, &self.urls.order(id)).await?;
        post_as_get(jws)?;
        let order = self.load_order(id, &account).await?;
        Ok(self.order_response(200, &order))
    }

    /// An order's finalize resource: takes the CSR and asks the CA for the
    /// certificate (RFC 8555 Section 7.4).
    ///
    /// A CSR the server or the CA refuses is answered with an error; if it
    /// was the CA that refused, the order is invalid from then on.
    pub async fn finalize(
        &self,
        id: &OrderId,
        jws: &FlattenedJws,
    ) -> Result<Response<proto::Order>, Error> {
        let account = self.authenticate(jws, &self.urls.finalize(id)).await?;
        let request: Finalize = payload(jws)?;
        let mut order = self.load_order(id, &account).await?;
        if order.status != OrderStatus::Ready {
            return Err(Error::new(
                ErrorType::OrderNotReady,
                format!("the order is {:?}, not ready", order.status).to_lowercase(),
            ));
        }

        let bad_csr = |detail: String| Error::new(ErrorType::BadCsr, detail);
        let requested = x509::csr_identifiers(&request.csr.0).map_err(bad_csr)?;
        let mut ordered = order.identifiers.clone();
        ordered.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
        if requested != ordered {
            return Err(bad_csr(
                "the CSR does not ask for exactly the identifiers of the order".into(),
            ));
        }

        // Claim the order before the possibly slow CA call, so that a second
        // finalize request is turned away.
        order.status = OrderStatus::Processing;
        self.store.update_order(&order).await?;

        let request = IssuanceRequest {
            order_id: order.id.clone(),
            account_id: order.account_id.clone(),
            identifiers: order.identifiers.clone(),
            csr: request.csr.0,
            not_before: order.not_before,
            not_after: order.not_after,
            now: self.now(),
        };
        match self.ca.issue(&request).await {
            Ok(issuance) => self.record_issuance(&mut order, issuance).await?,
            Err(CaError::Rejected(problem)) => {
                self.invalidate_order(&mut order, (*problem).clone())
                    .await?;
                return Err((*problem).into());
            }
            Err(error @ CaError::Failed(_)) => {
                // Nothing was issued: let the client try again.
                order.status = OrderStatus::Ready;
                self.store.update_order(&order).await?;
                return Err(error.into());
            }
        }
        Ok(self.order_response(200, &order))
    }

    /// Asks the CA again about a processing order and records the answer.
    ///
    /// Only a failure to record is an error; a CA that fails is reported in
    /// the outcome and leaves the order as it was.
    pub(crate) async fn poll_issuance(&self, order: &mut Order) -> Result<Poll, Error> {
        let Some(token) = order.issuance_token.clone() else {
            return Ok(Poll::Pending);
        };
        match self.ca.poll(&token).await {
            Ok(issuance) => {
                self.record_issuance(order, issuance).await?;
                Ok(match order.status {
                    OrderStatus::Valid => Poll::Issued,
                    _ => Poll::Pending,
                })
            }
            Err(CaError::Rejected(problem)) => {
                self.invalidate_order(order, *problem).await?;
                Ok(Poll::Rejected)
            }
            Err(error @ CaError::Failed(_)) => Ok(Poll::Failed(error.into())),
        }
    }

    /// Records the CA's answer on a processing order.
    async fn record_issuance(&self, order: &mut Order, issuance: Issuance) -> Result<(), Error> {
        let chain = match issuance {
            Issuance::Pending(token) => {
                if order.issuance_token.as_ref() != Some(&token) {
                    order.issuance_token = Some(token);
                    self.store.update_order(order).await?;
                }
                return Ok(());
            }
            Issuance::Issued(chain) => chain,
        };

        let info = chain
            .first()
            .ok_or("the CA returned an empty chain")
            .and_then(|leaf| x509::inspect_certificate(leaf));
        let info = match info {
            Ok(info) => info,
            Err(detail) => {
                let problem = Problem::new(
                    ErrorType::ServerInternal,
                    "the CA returned an unusable certificate",
                );
                self.invalidate_order(order, problem).await?;
                return Err(Error::internal(detail));
            }
        };
        let certificate = Certificate {
            id: CertificateId::new(crypto::random_token(ID_BYTES)?),
            order_id: order.id.clone(),
            account_id: order.account_id.clone(),
            chain,
            fingerprint: info.fingerprint,
            cert_id: info.cert_id,
            not_before: info.not_before,
            not_after: info.not_after,
            issued_at: self.now(),
            revocation: None,
            replaced_by: None,
        };
        self.store.insert_certificate(&certificate).await?;
        order.status = OrderStatus::Valid;
        order.certificate_id = Some(certificate.id);
        order.issuance_token = None;
        Ok(self.store.update_order(order).await?)
    }
}
