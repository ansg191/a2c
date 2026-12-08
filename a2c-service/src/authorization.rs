//! Authorizations (RFC 8555 Sections 7.1.4 and 7.5).

use a2c_api::{Account, Authorization, AuthorizationId, CaHandler, ChallengeValidator, Store};
use a2c_proto::{
    self as proto, AuthorizationStatus, AuthorizationUpdate, ChallengeStatus, FlattenedJws,
};

use crate::{Error, Response, Service, jws::payload};

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// Loads an authorization of `account` and brings its status up to date.
    pub(crate) async fn load_authorization(
        &self,
        id: &AuthorizationId,
        account: &Account,
    ) -> Result<Authorization, Error> {
        let mut authorization = self
            .store
            .authorization(id)
            .await?
            .ok_or_else(|| Error::not_found("authorization"))?;
        if authorization.account_id != account.id {
            return Err(Error::unauthorized(
                "the authorization belongs to a different account",
            ));
        }
        if authorization.status == AuthorizationStatus::Pending
            && authorization.expires <= self.now()
        {
            self.expire_authorization(&mut authorization).await?;
        }
        Ok(authorization)
    }

    /// Expires a pending authorization, unless something else settles it
    /// first. Either way `authorization` ends up as stored.
    pub(crate) async fn expire_authorization(
        &self,
        authorization: &mut Authorization,
    ) -> Result<bool, Error> {
        self.set_authorization_status(authorization, AuthorizationStatus::Expired)
            .await
    }

    /// Moves an authorization from the status it has to `status`, and lets
    /// its order follow.
    ///
    /// Returns `false`, and reloads `authorization` as stored, if its status
    /// has changed in the store since it was loaded: then nothing is written.
    pub(crate) async fn set_authorization_status(
        &self,
        authorization: &mut Authorization,
        status: AuthorizationStatus,
    ) -> Result<bool, Error> {
        let expected = authorization.status;
        authorization.status = status;
        if !self
            .store
            .update_authorization(authorization, expected)
            .await?
        {
            *authorization = self
                .store
                .authorization(&authorization.id)
                .await?
                .ok_or_else(|| Error::internal("authorization vanished from the store"))?;
            return Ok(false);
        }
        self.settle_order(&authorization.order_id).await?;
        Ok(true)
    }

    /// An authorization resource: fetch (POST-as-GET) or deactivate
    /// (RFC 8555 Section 7.5.2).
    pub async fn authorization(
        &self,
        id: &AuthorizationId,
        jws: &FlattenedJws,
    ) -> Result<Response<proto::Authorization>, Error> {
        let account = self.authenticate(jws, &self.urls.authorization(id)).await?;
        let mut authorization = self.load_authorization(id, &account).await?;

        if !jws.is_post_as_get() {
            let update: AuthorizationUpdate = payload(jws)?;
            if update.status != AuthorizationStatus::Deactivated {
                return Err(Error::malformed(
                    "a client can only set the authorization status to deactivated",
                ));
            }
            // A status that changes under the request is looked at again:
            // statuses only move forward, so this ends.
            loop {
                match authorization.status {
                    AuthorizationStatus::Pending | AuthorizationStatus::Valid => {
                        if self
                            .set_authorization_status(
                                &mut authorization,
                                AuthorizationStatus::Deactivated,
                            )
                            .await?
                        {
                            break;
                        }
                    }
                    AuthorizationStatus::Deactivated => break,
                    status => {
                        return Err(Error::malformed(
                            format!("an authorization that is {status:?} cannot be deactivated")
                                .to_lowercase(),
                        ));
                    }
                }
            }
        }

        let challenges = self
            .store
            .challenges_by_authorization(&authorization.id)
            .await?;
        // A valid authorization only shows the challenge that made it so
        // (RFC 8555 Section 7.1.4).
        let only_valid = authorization.status == AuthorizationStatus::Valid;
        let body = proto::Authorization {
            identifier: authorization.identifier,
            status: authorization.status,
            expires: Some(authorization.expires),
            challenges: challenges
                .iter()
                .filter(|challenge| !only_valid || challenge.status == ChallengeStatus::Valid)
                .map(|challenge| self.wire_challenge(challenge))
                .collect(),
            wildcard: authorization.wildcard,
        };
        Ok(self.respond(200, body))
    }
}
