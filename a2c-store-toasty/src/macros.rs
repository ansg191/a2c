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
