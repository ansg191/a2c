use std::time::Duration;

use a2c_api::{
    Account, AccountId, Authorization, AuthorizationId, Certificate, CertificateId, Challenge,
    ChallengeId, Order, OrderId, Store, StoreError,
};
use a2c_proto::{self as proto, CertId, Timestamp};
use backon::ExponentialBuilder;

use crate::{
    ToastyStore,
    row::{
        AccountRow, AuthorizationRow, AuthorizationStatus, CertificateRow, ChallengeRow, Instant,
        NonceRow, OrderRow, OrderStatus, RowError, fingerprint_to_hex,
    },
};

impl From<RowError> for StoreError {
    fn from(error: RowError) -> Self {
        Self::Backend(error.into())
    }
}

/// Converts the rows of a query into domain objects.
fn decode<R, T>(rows: Vec<R>) -> Result<Vec<T>, StoreError>
where
    T: TryFrom<R, Error = RowError>,
{
    rows.into_iter()
        .map(|row| T::try_from(row).map_err(StoreError::from))
        .collect()
}

/// Converts the row of a lookup into a domain object.
fn decode_one<R, T>(row: Option<R>) -> Result<Option<T>, StoreError>
where
    T: TryFrom<R, Error = RowError>,
{
    row.map(T::try_from).transpose().map_err(StoreError::from)
}

/// Whether the database rolled the operation back for colliding with a
/// concurrent one, in which case it is to be tried again: a serialization
/// failure on PostgreSQL, a deadlock on MySQL, a locked database on SQLite or
/// Turso.
pub(crate) fn is_collision(error: &StoreError) -> bool {
    match error {
        StoreError::Backend(error) => error
            .downcast_ref::<toasty::Error>()
            .is_some_and(|error| error.is_serialization_failure() || is_sqlite_busy(error)),
        _ => false,
    }
}

/// Whether SQLite refused the operation because another connection held the
/// lock it needed.
///
/// SQLite waits out a busy lock up to its busy timeout, except when a
/// transaction that has read tries to start writing: waiting could deadlock,
/// so it fails right away, as a conditional write's read-then-write does
/// when a concurrent one got the write lock first. Toasty's SQLite driver
/// reports this as a plain driver error, unlike Turso's, which reports a
/// serialization failure.
#[cfg(feature = "sqlite")]
fn is_sqlite_busy(error: &toasty::Error) -> bool {
    std::iter::successors(Some(error as &(dyn std::error::Error + 'static)), |error| {
        error.source()
    })
    .filter_map(|error| error.downcast_ref::<rusqlite::Error>())
    .any(|error| error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy))
}

#[cfg(not(feature = "sqlite"))]
fn is_sqlite_busy(_: &toasty::Error) -> bool {
    false
}

/// The waits between the tries of an operation that keeps
/// [colliding](is_collision): from 1 ms, doubling up to 64 ms, for 16 retries.
///
/// With jitter, so that operations that collided do not all come back at the
/// same moment and collide again.
pub(crate) fn backoff() -> ExponentialBuilder {
    ExponentialBuilder::default()
        .with_min_delay(Duration::from_millis(1))
        .with_max_delay(Duration::from_millis(64))
        .with_max_times(16)
        .with_jitter()
}

impl Store for ToastyStore {
    // --- Nonces ---

    async fn insert_nonce(&self, nonce: &str, expires: Timestamp) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            toasty::create!(NonceRow {
                nonce: nonce,
                expires: Instant::from(expires),
            })
            .exec(&mut db)
            .await
            .map_err(|e| StoreError::Backend(e.into()))?;
            Ok(())
        })
    }

    async fn consume_nonce(&self, nonce: &str, now: Timestamp) -> Result<bool, StoreError> {
        retrying!({
            let mut db = self.db.clone();

            // One statement, so of any number of concurrent calls the database
            // lets a single one delete the row.
            let consumed = NonceRow::filter_by_nonce(nonce)
                .filter(at_or_before!(NonceRow::fields().expires(), now.into()).not())
                .delete()
                .affected_count()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            if consumed > 0 {
                return Ok(true);
            }

            // Unknown or expired. An expired nonce is to be removed all the
            // same.
            NonceRow::filter_by_nonce(nonce)
                .delete()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            Ok(false)
        })
    }

    async fn delete_expired_nonces(&self, now: Timestamp) -> Result<u64, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            NonceRow::filter(at_or_before!(NonceRow::fields().expires(), now.into()))
                .delete()
                .affected_count()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))
        })
    }

    // --- Accounts ---

    async fn insert_account(&self, account: &Account) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = AccountRow::from(account);
            match row.insert().exec(&mut db).await {
                Ok(_) => Ok(()),
                Err(error) => Err(self
                    .thumbprint_conflict(account)
                    .await
                    .unwrap_or_else(|| StoreError::Backend(error.into()))),
            }
        })
    }

    async fn account(&self, id: &AccountId) -> Result<Option<Account>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = AccountRow::filter_by_id(id.as_str())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn account_by_thumbprint(&self, thumbprint: &str) -> Result<Option<Account>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = AccountRow::filter_by_thumbprint(thumbprint)
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn update_account(&self, account: &Account) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = AccountRow::from(account);
            if !exists!(AccountRow::filter_by_id(account.id.as_str()), &mut db)? {
                return Err(StoreError::NotFound);
            }
            match row.replace(&mut db).await {
                Ok(()) => Ok(()),
                Err(error) => Err(self
                    .thumbprint_conflict(account)
                    .await
                    .unwrap_or_else(|| StoreError::Backend(error.into()))),
            }
        })
    }

    // --- Orders ---

    async fn insert_order(
        &self,
        order: &Order,
        authorizations: &[Authorization],
        challenges: &[Challenge],
    ) -> Result<(), StoreError> {
        retrying!({
            let order = OrderRow::from(order);
            let mut authorization_rows = AuthorizationRow::create_many();
            for authorization in authorizations {
                authorization_rows =
                    authorization_rows.item(AuthorizationRow::from(authorization).insert());
            }
            let mut challenge_rows = ChallengeRow::create_many();
            for (position, challenge) in (0..).zip(challenges) {
                challenge_rows =
                    challenge_rows.item(ChallengeRow::new(challenge, position).insert());
            }

            // The transaction rolls back when dropped without a commit.
            let mut db = self.db.clone();
            let mut tx = db
                .transaction()
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            order
                .insert()
                .exec(&mut tx)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            if !authorizations.is_empty() {
                authorization_rows
                    .exec(&mut tx)
                    .await
                    .map_err(|e| StoreError::Backend(e.into()))?;
            }
            if !challenges.is_empty() {
                challenge_rows
                    .exec(&mut tx)
                    .await
                    .map_err(|e| StoreError::Backend(e.into()))?;
            }
            tx.commit().await.map_err(|e| StoreError::Backend(e.into()))
        })
    }

    async fn order(&self, id: &OrderId) -> Result<Option<Order>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = OrderRow::filter_by_id(id.as_str())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn update_order(&self, order: &Order) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = OrderRow::from(order);
            if !exists!(OrderRow::filter_by_id(order.id.as_str()), &mut db)? {
                return Err(StoreError::NotFound);
            }
            row.replace(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))
        })
    }

    async fn orders_by_account(&self, account_id: &AccountId) -> Result<Vec<OrderId>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let fields = OrderRow::fields();
            let ids: Vec<String> = OrderRow::filter_by_account_id(account_id.as_str())
                .order_by((
                    fields.created_at().seconds().asc(),
                    fields.created_at().nanos().asc(),
                    fields.id().asc(),
                ))
                .select(fields.id())
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            Ok(ids.into_iter().map(OrderId::new).collect())
        })
    }

    async fn expired_orders(&self, now: Timestamp) -> Result<Vec<Order>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let fields = OrderRow::fields();
            let statuses = [OrderStatus::Pending, OrderStatus::Ready];
            let rows = OrderRow::filter(fields.status().in_list(statuses))
                .filter(at_or_before!(fields.expires(), now.into()))
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode(rows)
        })
    }

    async fn orders_awaiting_issuance(&self) -> Result<Vec<Order>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let rows = OrderRow::filter_by_status(OrderStatus::Processing)
                .filter(OrderRow::fields().issuance_token().is_some())
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode(rows)
        })
    }

    // --- Authorizations ---

    async fn authorization(
        &self,
        id: &AuthorizationId,
    ) -> Result<Option<Authorization>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = AuthorizationRow::filter_by_id(id.as_str())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn update_authorization(
        &self,
        authorization: &Authorization,
        expected: proto::AuthorizationStatus,
    ) -> Result<bool, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            compare_and_set!(
                AuthorizationRow::filter_by_id(authorization.id.as_str()),
                AuthorizationRow::from(authorization),
                expected,
                &mut db
            )
        })
    }

    async fn authorizations_by_order(
        &self,
        order_id: &OrderId,
    ) -> Result<Vec<Authorization>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            // The order comes along because it says in which order to return
            // its authorizations.
            let order = OrderRow::filter_by_id(order_id.as_str())
                .include(OrderRow::fields().authorizations())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            let Some(mut order) = order else {
                return Ok(Vec::new());
            };
            let listed = order.authorization_ids();
            let rows = std::mem::take(&mut order.authorizations).into_inner();
            let mut authorizations: Vec<Authorization> = decode(rows)?;

            // One the order does not list, which the server core never
            // produces, goes last.
            authorizations.sort_by(|a, b| {
                let rank = |authorization: &Authorization| {
                    listed
                        .iter()
                        .position(|id| *id == authorization.id)
                        .unwrap_or(usize::MAX)
                };
                rank(a).cmp(&rank(b)).then_with(|| a.id.cmp(&b.id))
            });
            Ok(authorizations)
        })
    }

    async fn expired_authorizations(
        &self,
        now: Timestamp,
    ) -> Result<Vec<Authorization>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let rows = AuthorizationRow::filter_by_status(AuthorizationStatus::Pending)
                .filter(at_or_before!(
                    AuthorizationRow::fields().expires(),
                    now.into()
                ))
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode(rows)
        })
    }

    // --- Challenges ---

    async fn challenge(&self, id: &ChallengeId) -> Result<Option<Challenge>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = ChallengeRow::filter_by_id(id.as_str())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn update_challenge(
        &self,
        challenge: &Challenge,
        expected: proto::ChallengeStatus,
    ) -> Result<bool, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            compare_and_set!(
                ChallengeRow::filter_by_id(challenge.id.as_str()),
                // The position is not updated, so its value here does not
                // matter.
                ChallengeRow::new(challenge, 0),
                expected,
                &mut db
            )
        })
    }

    async fn challenges_by_authorization(
        &self,
        authorization_id: &AuthorizationId,
    ) -> Result<Vec<Challenge>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let fields = ChallengeRow::fields();
            let rows = ChallengeRow::filter_by_authorization_id(authorization_id.as_str())
                .order_by((fields.position().asc(), fields.id().asc()))
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode(rows)
        })
    }

    // --- Certificates ---

    async fn insert_certificate(&self, certificate: &Certificate) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            CertificateRow::try_from(certificate)?
                .insert()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            Ok(())
        })
    }

    async fn certificate(&self, id: &CertificateId) -> Result<Option<Certificate>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = CertificateRow::filter_by_id(id.as_str())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn certificate_by_fingerprint(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<Certificate>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = CertificateRow::filter_by_fingerprint(fingerprint_to_hex(fingerprint))
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn certificate_by_cert_id(
        &self,
        cert_id: &CertId,
    ) -> Result<Option<Certificate>, StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = CertificateRow::filter_by_cert_id(cert_id.to_string())
                .first()
                .exec(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))?;
            decode_one(row)
        })
    }

    async fn update_certificate(&self, certificate: &Certificate) -> Result<(), StoreError> {
        retrying!({
            let mut db = self.db.clone();
            let row = CertificateRow::try_from(certificate)?;
            if !exists!(
                CertificateRow::filter_by_id(certificate.id.as_str()),
                &mut db
            )? {
                return Err(StoreError::NotFound);
            }
            row.replace(&mut db)
                .await
                .map_err(|e| StoreError::Backend(e.into()))
        })
    }
}

impl ToastyStore {
    /// Tells whether writing `account` failed because another account holds
    /// its thumbprint, in which case this returns [`StoreError::Conflict`].
    ///
    /// The unique index is what makes the check atomic with the write. This
    /// lookup only classifies the failure afterwards, because the drivers do
    /// not report constraint violations in a common form.
    ///
    /// Only a holder with a different ID is a conflict. When the thumbprint
    /// belongs to a different account, the write could never succeed, so
    /// [`StoreError::Conflict`] is the true answer whatever error the driver
    /// reported. A row with the account's own ID is no conflict: on an
    /// update it is the row being replaced, and on an insert it means the
    /// row is already there (a duplicate ID, or an insert that committed
    /// before its reply was lost), which the caller sees as the original
    /// backend error.
    async fn thumbprint_conflict(&self, account: &Account) -> Option<StoreError> {
        let mut db = self.db.clone();
        let holder = AccountRow::filter_by_thumbprint(account.thumbprint.as_str())
            .first()
            .exec(&mut db)
            .await
            .ok()??;
        (holder.id != account.id.as_str()).then_some(StoreError::Conflict)
    }
}
