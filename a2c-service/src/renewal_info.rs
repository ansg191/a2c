//! ACME Renewal Information (RFC 9773).

use a2c_api::{CaHandler, Certificate, ChallengeValidator, Store};
use a2c_proto::{CertId, RenewalInfo, SuggestedWindow, Timestamp};

use crate::{Error, Response, Service};

/// The window in which to renew `certificate`.
///
/// A healthy certificate should be renewed in the last third of its
/// lifetime: the window opens when two thirds have passed and stays open for
/// half of what remains, which leaves the last sixth as a safety margin. A
/// revoked certificate should be renewed right away, which a window in the
/// past says (RFC 9773 Section 4.2).
fn suggested_window(certificate: &Certificate, now: Timestamp) -> SuggestedWindow {
    let at = |second| Timestamp::from_second(second).unwrap_or(now);
    if certificate.revocation.is_some() {
        let end = now.as_second();
        return SuggestedWindow {
            start: at(end.saturating_sub(60 * 60)),
            end: at(end),
        };
    }
    let not_before = certificate.not_before.as_second();
    let not_after = certificate.not_after.as_second();
    // At least a second, so that `end` is after `start` as required.
    let sixth = (not_after.saturating_sub(not_before) / 6).max(1);
    let start = not_after.saturating_sub(2 * sixth);
    SuggestedWindow {
        start: at(start),
        end: at(start.saturating_add(sixth)),
    }
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// The renewal information of a certificate, given the last path segment
    /// of the request URL (RFC 9773 Section 4.1). This is a plain,
    /// unauthenticated GET.
    pub async fn renewal_info(&self, cert_id: &str) -> Result<Response<RenewalInfo>, Error> {
        let cert_id: CertId = cert_id.parse().map_err(|error| {
            Error::malformed(format!("invalid certificate identifier: {error}"))
        })?;
        let certificate = self
            .store
            .certificate_by_cert_id(&cert_id)
            .await?
            .ok_or_else(|| Error::not_found("certificate"))?;
        let body = RenewalInfo {
            suggested_window: suggested_window(&certificate, self.now()),
            explanation_url: None,
        };
        Ok(self
            .respond(200, body)
            .retry_after(Some(self.config.renewal_info_retry_after)))
    }
}
