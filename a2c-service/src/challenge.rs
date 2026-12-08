//! Challenges: the client's response and its validation (RFC 8555
//! Sections 7.5.1 and 8).

use a2c_api::{CaHandler, Challenge, ChallengeId, ChallengeValidator, Store, ValidationRequest};
use a2c_proto::{
    self as proto, AuthorizationStatus, ChallengeResponse, ChallengeStatus, FlattenedJws,
};

use crate::{Error, Response, Service, crypto, jws::payload};

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    pub(crate) fn wire_challenge(&self, challenge: &Challenge) -> proto::Challenge {
        proto::Challenge {
            kind: challenge.kind.clone(),
            url: self.urls.challenge(&challenge.id),
            status: challenge.status,
            validated: challenge.validated,
            error: challenge.error.clone(),
            token: Some(challenge.token.clone()),
            from: None,
        }
    }

    /// A challenge resource: fetch (POST-as-GET), or tell the server the
    /// challenge is ready to be validated by POSTing `{}` (RFC 8555
    /// Section 7.5.1).
    ///
    /// Responding to a pending challenge only moves it to processing. Of
    /// any number of requests, exactly one does so, and its
    /// [`ChallengeReply::validate`] is set: after answering the client, that
    /// caller must run [`validate_challenge`](Self::validate_challenge) with
    /// the same ID.
    pub async fn challenge(
        &self,
        id: &ChallengeId,
        jws: &FlattenedJws,
    ) -> Result<ChallengeReply, Error> {
        let account = self.authenticate(jws, &self.urls.challenge(id)).await?;
        let mut challenge = self.load_challenge(id).await?;
        let authorization = self
            .load_authorization(&challenge.authorization_id, &account)
            .await?;

        // A response to a challenge that is past pending changes nothing:
        // the client gets the current state, as it would with a fetch.
        let mut validate = false;
        if !jws.is_post_as_get() && challenge.status == ChallengeStatus::Pending {
            let ChallengeResponse {} = payload(jws)?;
            if authorization.status != AuthorizationStatus::Pending {
                return Err(Error::malformed(
                    format!(
                        "the authorization is {:?}, its challenges can no longer be attempted",
                        authorization.status
                    )
                    .to_lowercase(),
                ));
            }
            challenge.status = ChallengeStatus::Processing;
            validate = self
                .store
                .update_challenge(&challenge, ChallengeStatus::Pending)
                .await?;
            if !validate {
                // A concurrent request got there first.
                challenge = self.load_challenge(id).await?;
            }
        }

        let processing = challenge.status == ChallengeStatus::Processing;
        let response = self
            .respond(200, self.wire_challenge(&challenge))
            .link(self.urls.authorization(&authorization.id), "up")
            .retry_after(processing.then_some(self.config.retry_after));
        Ok(ChallengeReply { response, validate })
    }

    async fn load_challenge(&self, id: &ChallengeId) -> Result<Challenge, Error> {
        self.store
            .challenge(id)
            .await?
            .ok_or_else(|| Error::not_found("challenge"))
    }

    /// Validates a challenge the client has responded to, and lets the
    /// result ripple to its authorization and order.
    ///
    /// Call it once [`challenge`](Self::challenge) says so. It runs for as
    /// long as the [`ChallengeValidator`] takes. It does nothing unless the
    /// challenge is processing, and the result is only recorded if nothing
    /// else has settled the challenge or its authorization in the meantime.
    pub async fn validate_challenge(&self, id: &ChallengeId) -> Result<(), Error> {
        let Some(mut challenge) = self.store.challenge(id).await? else {
            return Ok(());
        };
        if challenge.status != ChallengeStatus::Processing {
            return Ok(());
        }
        let orphaned = || Error::internal("challenge without its authorization or account");
        let mut authorization = self
            .store
            .authorization(&challenge.authorization_id)
            .await?
            .ok_or_else(orphaned)?;
        let account = self
            .store
            .account(&authorization.account_id)
            .await?
            .ok_or_else(orphaned)?;

        // RFC 8555 Section 8.1.
        let key_authorization = format!("{}.{}", challenge.token, account.thumbprint);
        let request = ValidationRequest {
            identifier: authorization.identifier.clone(),
            wildcard: authorization.wildcard,
            kind: challenge.kind.clone(),
            token: challenge.token.clone(),
            key_authorization_digest: crypto::sha256(key_authorization.as_bytes()),
            key_authorization,
        };
        let outcome = self.validator.validate(&request).await;

        let now = self.now();
        let status = match outcome {
            Ok(()) => {
                challenge.status = ChallengeStatus::Valid;
                challenge.validated = Some(now);
                AuthorizationStatus::Valid
            }
            Err(mut problem) => {
                problem.status.get_or_insert(400);
                challenge.status = ChallengeStatus::Invalid;
                challenge.error = Some(problem);
                AuthorizationStatus::Invalid
            }
        };
        if !self
            .store
            .update_challenge(&challenge, ChallengeStatus::Processing)
            .await?
        {
            // Another validation of the challenge recorded its result first.
            return Ok(());
        }

        // The authorization may have been settled by another of its
        // challenges, or expired or been deactivated, while the validator
        // was at work; then the result comes too late, and the update below
        // does not apply.
        if authorization.status == AuthorizationStatus::Pending {
            let status = if authorization.expires <= now {
                AuthorizationStatus::Expired
            } else {
                status
            };
            self.set_authorization_status(&mut authorization, status)
                .await?;
        }
        Ok(())
    }
}

/// What [`Service::challenge`] answers.
#[derive(Debug)]
pub struct ChallengeReply {
    /// The response for the client.
    pub response: Response<proto::Challenge>,
    /// Whether this request moved the challenge to processing. If so, the
    /// caller must run [`Service::validate_challenge`] once it has answered
    /// the client; no other request will.
    pub validate: bool,
}
