//! Account management (RFC 8555 Section 7.3).

use a2c_api::{Account, AccountId, CaHandler, ChallengeValidator, Store, StoreError};
use a2c_proto::{
    self as proto, AccountStatus, AccountUpdate, ErrorType, FlattenedJws, KeyChange, NewAccount,
    OrderList,
};

use crate::{
    Error, Response, Service, crypto,
    jws::{payload, post_as_get, verify_inner},
};

/// Random bytes in the ID of an account, order, authorization, challenge or
/// certificate.
pub(crate) const ID_BYTES: usize = 16;

/// Checks contact URLs (RFC 8555 Section 7.3): only `mailto` with a single
/// address and no header fields.
fn check_contacts(contacts: &[String]) -> Result<(), Error> {
    for contact in contacts {
        let Some(address) = contact.strip_prefix("mailto:") else {
            return Err(Error::new(
                ErrorType::UnsupportedContact,
                format!("contact {contact:?} is not a mailto URL"),
            ));
        };
        let well_formed = matches!(
            address.split_once('@'),
            Some((local, domain)) if !local.is_empty() && !domain.is_empty()
        );
        if !well_formed || address.contains([',', '?', ' ']) {
            return Err(Error::new(
                ErrorType::InvalidContact,
                format!("contact {contact:?} is not a single email address"),
            ));
        }
    }
    Ok(())
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    fn wire_account(&self, account: &Account) -> proto::Account {
        proto::Account {
            status: account.status,
            contact: account.contact.clone(),
            terms_of_service_agreed: account.terms_of_service_agreed.then_some(true),
            external_account_binding: None,
            orders: Some(self.urls.account_orders(&account.id)),
        }
    }

    fn account_response(&self, status: u16, account: &Account) -> Response<proto::Account> {
        self.respond(status, self.wire_account(account))
            .location(self.urls.account(&account.id))
    }

    /// Checks that the authenticated account is the one a URL names.
    fn check_account_url(account: &Account, id: &AccountId) -> Result<(), Error> {
        if account.id == *id {
            Ok(())
        } else {
            Err(Error::unauthorized(
                "the request is not signed by this account",
            ))
        }
    }

    /// The newAccount resource: creates an account for the request's key, or
    /// finds the existing one (RFC 8555 Sections 7.3 and 7.3.1).
    pub async fn new_account(&self, jws: &FlattenedJws) -> Result<Response<proto::Account>, Error> {
        let key = self.authenticate_key(jws, &self.urls.new_account()).await?;
        let request: NewAccount = payload(jws)?;
        let thumbprint = crypto::thumbprint(&key);

        if let Some(existing) = self.store.account_by_thumbprint(&thumbprint).await? {
            return self.existing_account(&existing);
        }
        if request.only_return_existing {
            return Err(Error::new(
                ErrorType::AccountDoesNotExist,
                "no account exists for this key",
            ));
        }
        let agreed = request.terms_of_service_agreed.unwrap_or(false);
        if self.config.terms_of_service.is_some() && !agreed {
            return Err(Error::malformed(
                "the terms of service must be agreed to: set termsOfServiceAgreed",
            ));
        }
        check_contacts(&request.contact)?;

        let account = Account {
            id: AccountId::new(crypto::random_token(ID_BYTES)?),
            key,
            thumbprint,
            status: AccountStatus::Valid,
            contact: request.contact,
            terms_of_service_agreed: agreed,
            created_at: self.now(),
        };
        match self.store.insert_account(&account).await {
            Ok(()) => Ok(self.account_response(201, &account)),
            // A concurrent request registered the same key first.
            Err(StoreError::Conflict) => {
                let existing = self
                    .store
                    .account_by_thumbprint(&account.thumbprint)
                    .await?
                    .ok_or_else(|| Error::internal("account key conflict without an account"))?;
                self.existing_account(&existing)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn existing_account(&self, account: &Account) -> Result<Response<proto::Account>, Error> {
        if account.status == AccountStatus::Valid {
            Ok(self.account_response(200, account))
        } else {
            Err(Error::unauthorized("the account for this key is not valid"))
        }
    }

    /// An account resource: fetch (POST-as-GET), update the contacts
    /// (RFC 8555 Section 7.3.2) or deactivate (Section 7.3.6).
    pub async fn account(
        &self,
        id: &AccountId,
        jws: &FlattenedJws,
    ) -> Result<Response<proto::Account>, Error> {
        let mut account = self.authenticate(jws, &self.urls.account(id)).await?;
        Self::check_account_url(&account, id)?;
        if jws.is_post_as_get() {
            return Ok(self.account_response(200, &account));
        }

        let update: AccountUpdate = payload(jws)?;
        match update.status {
            None | Some(AccountStatus::Valid) => {}
            Some(AccountStatus::Deactivated) => account.status = AccountStatus::Deactivated,
            Some(AccountStatus::Revoked) => {
                return Err(Error::malformed(
                    "a client can only set the account status to deactivated",
                ));
            }
        }
        if let Some(contact) = update.contact {
            check_contacts(&contact)?;
            account.contact = contact;
        }
        self.store.update_account(&account).await?;
        Ok(self.account_response(200, &account))
    }

    /// The list of an account's orders (RFC 8555 Section 7.1.2.1).
    pub async fn account_orders(
        &self,
        id: &AccountId,
        jws: &FlattenedJws,
    ) -> Result<Response<OrderList>, Error> {
        let account = self
            .authenticate(jws, &self.urls.account_orders(id))
            .await?;
        Self::check_account_url(&account, id)?;
        post_as_get(jws)?;
        let orders = self
            .store
            .orders_by_account(&account.id)
            .await?
            .iter()
            .map(|order_id| self.urls.order(order_id))
            .collect();
        Ok(self.respond(200, OrderList { orders }))
    }

    /// The keyChange resource: replaces the account's key (RFC 8555
    /// Section 7.3.5).
    pub async fn key_change(&self, jws: &FlattenedJws) -> Result<Response<proto::Account>, Error> {
        let url = self.urls.key_change();
        let mut account = self.authenticate(jws, &url).await?;
        let inner: FlattenedJws = payload(jws)?;
        let new_key = verify_inner(&inner, &url)?;
        let change: KeyChange = payload(&inner)?;

        if change.account != self.urls.account(&account.id) {
            return Err(Error::malformed(
                "the inner JWS names a different account than the outer one",
            ));
        }
        if change.old_key != account.key {
            return Err(Error::malformed("oldKey is not the account's current key"));
        }

        let thumbprint = crypto::thumbprint(&new_key);
        let conflict = |other: &Account| {
            Error::malformed("the new key is already in use by an account")
                .with_status(409)
                .with_location(self.urls.account(&other.id))
        };
        if let Some(other) = self.store.account_by_thumbprint(&thumbprint).await? {
            return Err(conflict(&other));
        }
        account.key = new_key;
        account.thumbprint = thumbprint;
        match self.store.update_account(&account).await {
            Ok(()) => Ok(self.account_response(200, &account)),
            Err(StoreError::Conflict) => {
                match self
                    .store
                    .account_by_thumbprint(&account.thumbprint)
                    .await?
                {
                    Some(other) => Err(conflict(&other)),
                    None => Err(StoreError::Conflict.into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contacts() {
        let check =
            |contact: &str| check_contacts(&[contact.to_owned()]).map_err(|e| e.problem.kind);
        assert_eq!(check("mailto:admin@example.org"), Ok(()));
        assert_eq!(
            check("tel:+12125551212"),
            Err(ErrorType::UnsupportedContact)
        );
        for bad in [
            "mailto:admin",
            "mailto:@example.org",
            "mailto:a@example.org,b@example.org",
            "mailto:a@example.org?subject=hi",
        ] {
            assert_eq!(check(bad), Err(ErrorType::InvalidContact), "{bad}");
        }
    }
}
