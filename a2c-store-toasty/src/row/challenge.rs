use a2c_api::{AuthorizationId, Challenge, ChallengeId};
use a2c_proto::{self as proto, ChallengeType, Problem};
use toasty::{Deferred, Json};

use super::{
    AuthorizationRow, RowError,
    codec::{Instant, optional_timestamp},
};

#[derive(Debug, toasty::Model)]
#[table = "challenges"]
pub struct ChallengeRow {
    #[key]
    pub id: String,
    #[index]
    pub authorization_id: String,
    #[belongs_to]
    pub authorization: Deferred<AuthorizationRow>,
    /// Where the challenge stood among those it was inserted with. Not part
    /// of the domain object: it only keeps the challenges of an
    /// authorization in insertion order.
    pub position: i64,
    /// The wire name of the type, which is an open registry.
    pub kind: String,
    pub token: String,
    pub status: ChallengeStatus,
    pub validated: Option<Instant>,
    #[cfg_attr(any(feature = "sqlite", feature = "turso"), column(type = text))]
    #[cfg_attr(not(any(feature = "sqlite", feature = "turso")), column(type = json))]
    pub error: Option<Json<Problem>>,
    /// Bumped by every write. An update through a loaded row only applies
    /// if the row has not been written since it was loaded.
    #[version]
    pub version: u64,
}

/// [`proto::ChallengeStatus`] as a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub enum ChallengeStatus {
    Pending,
    Processing,
    Valid,
    Invalid,
}

impl From<proto::ChallengeStatus> for ChallengeStatus {
    fn from(status: proto::ChallengeStatus) -> Self {
        match status {
            proto::ChallengeStatus::Pending => Self::Pending,
            proto::ChallengeStatus::Processing => Self::Processing,
            proto::ChallengeStatus::Valid => Self::Valid,
            proto::ChallengeStatus::Invalid => Self::Invalid,
        }
    }
}

impl From<ChallengeStatus> for proto::ChallengeStatus {
    fn from(status: ChallengeStatus) -> Self {
        match status {
            ChallengeStatus::Pending => Self::Pending,
            ChallengeStatus::Processing => Self::Processing,
            ChallengeStatus::Valid => Self::Valid,
            ChallengeStatus::Invalid => Self::Invalid,
        }
    }
}

impl ChallengeRow {
    /// The row for `challenge`. `position` is only stored on insert.
    pub fn new(challenge: &Challenge, position: i64) -> Self {
        Self {
            id: challenge.id.as_str().to_owned(),
            authorization_id: challenge.authorization_id.as_str().to_owned(),
            authorization: Deferred::default(),
            position,
            kind: challenge.kind.as_str().to_owned(),
            token: challenge.token.clone(),
            status: challenge.status.into(),
            validated: challenge.validated.map(Instant::from),
            error: challenge.error.clone().map(Json),
            // Set by toasty when the row is inserted.
            version: 0,
        }
    }

    pub fn insert(self) -> <Self as toasty::schema::Model>::Create {
        toasty::create!(ChallengeRow {
            id: self.id,
            authorization_id: self.authorization_id,
            position: self.position,
            kind: self.kind,
            token: self.token,
            status: self.status,
            validated: self.validated,
            error: self.error,
        })
    }

    /// Overwrites this row, as loaded, with the columns of `new`, except its
    /// `position`.
    ///
    /// Fails with a condition-failed error if the row has been written since
    /// it was loaded, and with a record-not-found error if it is gone.
    pub async fn overwrite(
        &mut self,
        new: Self,
        executor: &mut dyn toasty::Executor,
    ) -> toasty::Result<()> {
        self.update()
            .authorization_id(new.authorization_id)
            .kind(new.kind)
            .token(new.token)
            .status(new.status)
            .validated(new.validated)
            .error(new.error)
            .exec(executor)
            .await
    }
}

impl TryFrom<ChallengeRow> for Challenge {
    type Error = RowError;

    fn try_from(row: ChallengeRow) -> Result<Self, RowError> {
        Ok(Self {
            id: ChallengeId::new(row.id),
            authorization_id: AuthorizationId::new(row.authorization_id),
            kind: ChallengeType::from(row.kind),
            token: row.token,
            status: row.status.into(),
            validated: optional_timestamp(row.validated, "validated")?,
            error: row.error.map(|error| error.0),
        })
    }
}
