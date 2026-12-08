//! Periodic maintenance.

use a2c_api::{CaHandler, ChallengeValidator, Store};

use crate::{Error, Service, order::Poll};

/// What a [`Service::housekeeping`] run did.
#[derive(Debug, Default)]
pub struct HousekeepingReport {
    /// Expired nonces removed from the store.
    pub nonces_deleted: u64,
    /// Pending authorizations marked expired.
    pub authorizations_expired: u64,
    /// Pending or ready orders that expired and were marked invalid.
    pub orders_expired: u64,
    /// Processing orders the CA has now issued a certificate for.
    pub certificates_issued: u64,
    /// Processing orders the CA has now refused, which were marked invalid.
    pub issuances_rejected: u64,
    /// Processing orders the CA could not be asked about. They are tried
    /// again on the next run.
    pub ca_failures: Vec<Error>,
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// Cleans up and catches up: removes expired nonces, expires
    /// authorizations and orders whose time is up, and asks the CA about
    /// orders that are waiting for their certificate.
    ///
    /// Meant to be called periodically. The states it settles are also
    /// settled lazily whenever a client looks at the object, so the interval
    /// only bounds how long stale state stays in the store and how soon an
    /// asynchronous CA is polled when the client is not polling itself.
    ///
    /// Fails as soon as the store does; a failing CA only shows up in the
    /// report.
    pub async fn housekeeping(&self) -> Result<HousekeepingReport, Error> {
        let now = self.now();
        let mut report = HousekeepingReport {
            nonces_deleted: self.store.delete_expired_nonces(now).await?,
            ..HousekeepingReport::default()
        };

        // Authorizations first: expiring one invalidates its order, which
        // then no longer shows up as an expired order.
        for mut authorization in self.store.expired_authorizations(now).await? {
            if self.expire_authorization(&mut authorization).await? {
                report.authorizations_expired += 1;
            }
        }
        for mut order in self.store.expired_orders(now).await? {
            self.expire_order(&mut order).await?;
            report.orders_expired += 1;
        }
        for mut order in self.store.orders_awaiting_issuance().await? {
            match self.poll_issuance(&mut order).await? {
                Poll::Issued => report.certificates_issued += 1,
                Poll::Rejected => report.issuances_rejected += 1,
                Poll::Pending => {}
                Poll::Failed(error) => report.ca_failures.push(error),
            }
        }
        Ok(report)
    }
}
