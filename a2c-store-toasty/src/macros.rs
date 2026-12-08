//! Macros for the bodies of the store's methods.

/// Whether the [`Instant`](crate::row::Instant) column `$field` is at or before
/// `$instant`.
macro_rules! at_or_before {
    ($field:expr, $instant:expr) => {{
        let instant: $crate::row::Instant = $instant;
        $field.seconds().lt(instant.seconds).or($field
            .seconds()
            .eq(instant.seconds)
            .and($field.nanos().le(instant.nanos)))
    }};
}

/// Whether a row with the given key exists.
///
/// A query-based update does not tell whether it matched a row, so the
/// `update_*` methods ask first. Nothing but a nonce is ever deleted, so a
/// row that exists here still does when the update runs.
macro_rules! exists {
    ($query:expr, $db:expr) => {
        $query
            .count()
            .exec($db)
            .await
            .map(|count| count > 0)
            .map_err(|e| ::a2c_api::StoreError::Backend(e.into()))
    };
}

/// Overwrites the row `$query` finds with the row `$new` evaluates to, if
/// the stored row's status is still `$expected`, and says whether it did.
///
/// The overwrite is conditioned on the row's `#[version]`, so it is atomic:
/// should another write land between loading the row and overwriting it, the
/// overwrite fails, and the row is loaded and checked again.
macro_rules! compare_and_set {
    ($query:expr, $new:expr, $expected:expr, $db:expr) => {
        loop {
            let Some(mut row) = $query
                .first()
                .exec($db)
                .await
                .map_err(|e| ::a2c_api::StoreError::Backend(e.into()))?
            else {
                break Err(::a2c_api::StoreError::NotFound);
            };
            if row.status != $expected.into() {
                break Ok(false);
            }
            match row.overwrite($new, $db).await {
                Ok(()) => break Ok(true),
                Err(e) if e.is_condition_failed() => continue,
                Err(e) if e.is_record_not_found() => break Err(::a2c_api::StoreError::NotFound),
                Err(e) => break Err(::a2c_api::StoreError::Backend(e.into())),
            }
        }
    };
}

/// Runs the body of a `Store` method, again if it
/// [collides](crate::store::is_collision) with a concurrent operation.
///
/// Every method is one unit of work that a collision rolls back as a whole,
/// so running it again is safe.
macro_rules! retrying {
    ($body:block) => {
        ::backon::Retryable::retry(|| async $body, $crate::store::backoff())
            .when($crate::store::is_collision)
            .await
    };
}
