use a2c_api::{Account, AccountId};
use a2c_proto::{self as proto, Jwk};
use toasty::{Deferred, Json};

use super::{AuthorizationRow, CertificateRow, OrderRow, RowError, codec::Instant};

#[derive(Debug, toasty::Model)]
#[table = "accounts"]
pub struct AccountRow {
    #[key]
    pub id: String,
    #[cfg_attr(any(feature = "sqlite", feature = "turso"), column(type = text))]
    #[cfg_attr(not(any(feature = "sqlite", feature = "turso")), column(type = json))]
    pub jwk: Json<Jwk>,
    #[unique]
    pub thumbprint: String,
    pub status: AccountStatus,
    pub contact: Vec<String>,
    pub terms_of_service_agreed: bool,
    pub created_at: Instant,

    #[has_many(pair = account)]
    pub orders: Deferred<Vec<OrderRow>>,
    #[has_many(pair = account)]
    pub authorizations: Deferred<Vec<AuthorizationRow>>,
    #[has_many(pair = account)]
    pub certificates: Deferred<Vec<CertificateRow>>,
}

/// [`proto::AccountStatus`] as a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub enum AccountStatus {
    Valid,
    Deactivated,
    Revoked,
}

impl From<proto::AccountStatus> for AccountStatus {
    fn from(status: proto::AccountStatus) -> Self {
        match status {
            proto::AccountStatus::Valid => Self::Valid,
            proto::AccountStatus::Deactivated => Self::Deactivated,
            proto::AccountStatus::Revoked => Self::Revoked,
        }
    }
}

impl From<AccountStatus> for proto::AccountStatus {
    fn from(status: AccountStatus) -> Self {
        match status {
            AccountStatus::Valid => Self::Valid,
            AccountStatus::Deactivated => Self::Deactivated,
            AccountStatus::Revoked => Self::Revoked,
        }
    }
}

impl From<&Account> for AccountRow {
    fn from(account: &Account) -> Self {
        Self {
            id: account.id.as_str().to_owned(),
            jwk: Json(account.key.clone()),
            thumbprint: account.thumbprint.clone(),
            status: account.status.into(),
            contact: account.contact.clone(),
            terms_of_service_agreed: account.terms_of_service_agreed,
            created_at: account.created_at.into(),
            orders: Deferred::default(),
            authorizations: Deferred::default(),
            certificates: Deferred::default(),
        }
    }
}

impl TryFrom<AccountRow> for Account {
    type Error = RowError;

    fn try_from(row: AccountRow) -> Result<Self, RowError> {
        Ok(Self {
            id: AccountId::new(row.id),
            key: row.jwk.0,
            thumbprint: row.thumbprint,
            status: row.status.into(),
            contact: row.contact,
            terms_of_service_agreed: row.terms_of_service_agreed,
            created_at: row.created_at.timestamp("created_at")?,
        })
    }
}

impl AccountRow {
    pub fn insert(self) -> <Self as toasty::schema::Model>::Create {
        toasty::create!(AccountRow {
            id: self.id,
            jwk: self.jwk,
            thumbprint: self.thumbprint,
            status: self.status,
            contact: self.contact,
            terms_of_service_agreed: self.terms_of_service_agreed,
            created_at: self.created_at,
        })
    }

    /// Replaces every column of the row with the same ID.
    pub async fn replace(self, executor: &mut dyn toasty::Executor) -> toasty::Result<()> {
        Self::update_by_id(self.id)
            .jwk(self.jwk)
            .thumbprint(self.thumbprint)
            .status(self.status)
            .contact(self.contact)
            .terms_of_service_agreed(self.terms_of_service_agreed)
            .created_at(self.created_at)
            .exec(executor)
            .await
    }
}
