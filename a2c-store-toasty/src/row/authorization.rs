use a2c_api::{AccountId, Authorization, AuthorizationId, OrderId};
use a2c_proto::{self as proto, IdentifierType};
use toasty::Deferred;

use super::{AccountRow, ChallengeRow, OrderRow, RowError, codec::Instant};

#[derive(Debug, toasty::Model)]
#[table = "authorizations"]
pub struct AuthorizationRow {
    #[key]
    pub id: String,
    #[index]
    pub account_id: String,
    #[belongs_to]
    pub account: Deferred<AccountRow>,
    #[index]
    pub order_id: String,
    #[belongs_to]
    pub order: Deferred<OrderRow>,
    pub identifier: Identifier,
    pub wildcard: bool,
    #[index]
    pub status: AuthorizationStatus,
    pub expires: Instant,
    /// Bumped by every write. An update through a loaded row only applies
    /// if the row has not been written since it was loaded.
    #[version]
    pub version: u64,

    #[has_many(pair = authorization)]
    pub challenges: Deferred<Vec<ChallengeRow>>,
}

/// [`proto::Identifier`] as columns.
#[derive(Debug, Clone, PartialEq, Eq, toasty::Embed)]
pub struct Identifier {
    /// The wire name of the type, which is an open registry.
    pub kind: String,
    /// `TEXT`: a DNS name may be 253 characters long, past MySQL's default
    /// `VARCHAR(191)`.
    #[column(type = text)]
    pub value: String,
}

impl From<&proto::Identifier> for Identifier {
    fn from(identifier: &proto::Identifier) -> Self {
        Self {
            kind: identifier.kind.as_str().to_owned(),
            value: identifier.value.clone(),
        }
    }
}

impl From<Identifier> for proto::Identifier {
    fn from(identifier: Identifier) -> Self {
        Self {
            kind: IdentifierType::from(identifier.kind),
            value: identifier.value,
        }
    }
}

/// [`proto::AuthorizationStatus`] as a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

impl From<proto::AuthorizationStatus> for AuthorizationStatus {
    fn from(status: proto::AuthorizationStatus) -> Self {
        match status {
            proto::AuthorizationStatus::Pending => Self::Pending,
            proto::AuthorizationStatus::Valid => Self::Valid,
            proto::AuthorizationStatus::Invalid => Self::Invalid,
            proto::AuthorizationStatus::Deactivated => Self::Deactivated,
            proto::AuthorizationStatus::Expired => Self::Expired,
            proto::AuthorizationStatus::Revoked => Self::Revoked,
        }
    }
}

impl From<AuthorizationStatus> for proto::AuthorizationStatus {
    fn from(status: AuthorizationStatus) -> Self {
        match status {
            AuthorizationStatus::Pending => Self::Pending,
            AuthorizationStatus::Valid => Self::Valid,
            AuthorizationStatus::Invalid => Self::Invalid,
            AuthorizationStatus::Deactivated => Self::Deactivated,
            AuthorizationStatus::Expired => Self::Expired,
            AuthorizationStatus::Revoked => Self::Revoked,
        }
    }
}

impl From<&Authorization> for AuthorizationRow {
    fn from(authorization: &Authorization) -> Self {
        Self {
            id: authorization.id.as_str().to_owned(),
            account_id: authorization.account_id.as_str().to_owned(),
            account: Deferred::default(),
            order_id: authorization.order_id.as_str().to_owned(),
            order: Deferred::default(),
            identifier: (&authorization.identifier).into(),
            wildcard: authorization.wildcard,
            status: authorization.status.into(),
            expires: authorization.expires.into(),
            // Set by toasty when the row is inserted.
            version: 0,
            challenges: Deferred::default(),
        }
    }
}

impl TryFrom<AuthorizationRow> for Authorization {
    type Error = RowError;

    fn try_from(row: AuthorizationRow) -> Result<Self, RowError> {
        Ok(Self {
            id: AuthorizationId::new(row.id),
            account_id: AccountId::new(row.account_id),
            order_id: OrderId::new(row.order_id),
            identifier: row.identifier.into(),
            wildcard: row.wildcard,
            status: row.status.into(),
            expires: row.expires.timestamp("expires")?,
        })
    }
}

impl AuthorizationRow {
    pub fn insert(self) -> <Self as toasty::schema::Model>::Create {
        toasty::create!(AuthorizationRow {
            id: self.id,
            account_id: self.account_id,
            order_id: self.order_id,
            identifier: self.identifier,
            wildcard: self.wildcard,
            status: self.status,
            expires: self.expires,
        })
    }

    /// Overwrites this row, as loaded, with the columns of `new`.
    ///
    /// Fails with a condition-failed error if the row has been written since
    /// it was loaded, and with a record-not-found error if it is gone.
    pub async fn overwrite(
        &mut self,
        new: Self,
        executor: &mut dyn toasty::Executor,
    ) -> toasty::Result<()> {
        self.update()
            .account_id(new.account_id)
            .order_id(new.order_id)
            .identifier(new.identifier)
            .wildcard(new.wildcard)
            .status(new.status)
            .expires(new.expires)
            .exec(executor)
            .await
    }
}
