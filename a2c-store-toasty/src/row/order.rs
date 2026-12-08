use a2c_api::{AccountId, AuthorizationId, CertificateId, Order, OrderId};
use a2c_proto::{self as proto, Identifier, Problem};
use toasty::{Deferred, Json};

use super::{
    AccountRow, AuthorizationRow, CertificateRow, RowError,
    codec::{Instant, optional_timestamp, parse},
};

#[derive(Debug, toasty::Model)]
#[table = "orders"]
pub struct OrderRow {
    #[key]
    pub id: String,
    #[index]
    pub account_id: String,
    #[belongs_to]
    pub account: Deferred<AccountRow>,
    #[index]
    pub status: OrderStatus,
    pub expires: Instant,
    #[cfg_attr(any(feature = "sqlite", feature = "turso"), column(type = text))]
    #[cfg_attr(not(any(feature = "sqlite", feature = "turso")), column(type = json))]
    pub identifiers: Json<Vec<Identifier>>,
    pub not_before: Option<Instant>,
    pub not_after: Option<Instant>,
    #[cfg_attr(any(feature = "sqlite", feature = "turso"), column(type = text))]
    #[cfg_attr(not(any(feature = "sqlite", feature = "turso")), column(type = json))]
    pub error: Option<Json<Problem>>,
    pub authorization_ids: Vec<String>,
    pub certificate_id: Option<String>,
    /// The `Display` form of a [`proto::CertId`].
    pub replaces: Option<String>,
    #[column(type = text)]
    pub issuance_token: Option<String>,
    pub created_at: Instant,

    #[has_many(pair = order)]
    pub authorizations: Deferred<Vec<AuthorizationRow>>,
    /// The certificates issued for the order, of which the server core
    /// makes at most one. `certificate_id` names it.
    #[has_many(pair = order)]
    pub certificates: Deferred<Vec<CertificateRow>>,
}

/// [`proto::OrderStatus`] as a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub enum OrderStatus {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

impl From<proto::OrderStatus> for OrderStatus {
    fn from(status: proto::OrderStatus) -> Self {
        match status {
            proto::OrderStatus::Pending => Self::Pending,
            proto::OrderStatus::Ready => Self::Ready,
            proto::OrderStatus::Processing => Self::Processing,
            proto::OrderStatus::Valid => Self::Valid,
            proto::OrderStatus::Invalid => Self::Invalid,
        }
    }
}

impl From<OrderStatus> for proto::OrderStatus {
    fn from(status: OrderStatus) -> Self {
        match status {
            OrderStatus::Pending => Self::Pending,
            OrderStatus::Ready => Self::Ready,
            OrderStatus::Processing => Self::Processing,
            OrderStatus::Valid => Self::Valid,
            OrderStatus::Invalid => Self::Invalid,
        }
    }
}

impl From<&Order> for OrderRow {
    fn from(order: &Order) -> Self {
        Self {
            id: order.id.as_str().to_owned(),
            account_id: order.account_id.as_str().to_owned(),
            account: Deferred::default(),
            status: order.status.into(),
            expires: order.expires.into(),
            identifiers: Json(order.identifiers.clone()),
            not_before: order.not_before.map(Instant::from),
            not_after: order.not_after.map(Instant::from),
            error: order.error.clone().map(Json),
            authorization_ids: order
                .authorization_ids
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            certificate_id: order
                .certificate_id
                .as_ref()
                .map(|id| id.as_str().to_owned()),
            replaces: order.replaces.as_ref().map(ToString::to_string),
            issuance_token: order.issuance_token.clone(),
            created_at: order.created_at.into(),
            authorizations: Deferred::default(),
            certificates: Deferred::default(),
        }
    }
}

impl TryFrom<OrderRow> for Order {
    type Error = RowError;

    fn try_from(row: OrderRow) -> Result<Self, RowError> {
        Ok(Self {
            authorization_ids: row.authorization_ids(),
            id: OrderId::new(row.id),
            account_id: AccountId::new(row.account_id),
            status: row.status.into(),
            expires: row.expires.timestamp("expires")?,
            identifiers: row.identifiers.0,
            not_before: optional_timestamp(row.not_before, "not_before")?,
            not_after: optional_timestamp(row.not_after, "not_after")?,
            error: row.error.map(|error| error.0),
            certificate_id: row.certificate_id.map(CertificateId::new),
            replaces: row
                .replaces
                .as_deref()
                .map(|cert_id| parse("replaces", cert_id))
                .transpose()?,
            issuance_token: row.issuance_token,
            created_at: row.created_at.timestamp("created_at")?,
        })
    }
}

impl OrderRow {
    pub fn authorization_ids(&self) -> Vec<AuthorizationId> {
        self.authorization_ids
            .iter()
            .map(|id| AuthorizationId::new(id.as_str()))
            .collect()
    }

    pub fn insert(self) -> <Self as toasty::schema::Model>::Create {
        toasty::create!(OrderRow {
            id: self.id,
            account_id: self.account_id,
            status: self.status,
            expires: self.expires,
            identifiers: self.identifiers,
            not_before: self.not_before,
            not_after: self.not_after,
            error: self.error,
            authorization_ids: self.authorization_ids,
            certificate_id: self.certificate_id,
            replaces: self.replaces,
            issuance_token: self.issuance_token,
            created_at: self.created_at,
        })
    }

    /// Replaces every column of the row with the same ID.
    pub async fn replace(self, executor: &mut dyn toasty::Executor) -> toasty::Result<()> {
        Self::update_by_id(self.id)
            .account_id(self.account_id)
            .status(self.status)
            .expires(self.expires)
            .identifiers(self.identifiers)
            .not_before(self.not_before)
            .not_after(self.not_after)
            .error(self.error)
            .authorization_ids(self.authorization_ids)
            .certificate_id(self.certificate_id)
            .replaces(self.replaces)
            .issuance_token(self.issuance_token)
            .created_at(self.created_at)
            .exec(executor)
            .await
    }
}
