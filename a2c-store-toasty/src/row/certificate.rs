use a2c_api::{self as api, AccountId, Certificate, CertificateId, OrderId};
use a2c_proto::{Base64Url, RevocationReason};
use toasty::Deferred;

use super::{
    AccountRow, OrderRow, RowError,
    codec::{Instant, fingerprint_from_hex, fingerprint_to_hex, parse},
    decode_error,
};

#[derive(Debug, toasty::Model)]
#[table = "certificates"]
pub struct CertificateRow {
    #[key]
    pub id: String,
    #[index]
    pub order_id: String,
    #[belongs_to]
    pub order: Deferred<OrderRow>,
    #[index]
    pub account_id: String,
    #[belongs_to]
    pub account: Deferred<AccountRow>,
    /// One certificate per element, as unpadded base64url DER.
    ///
    /// A list of strings, not one blob: toasty stores it as an array on
    /// PostgreSQL and a JSON document elsewhere, none of which is held to
    /// the 64 KiB of MySQL's `BLOB`.
    pub chain: Vec<String>,
    /// Lowercase hex. Unique: it is a hash of the certificate, so a second
    /// row with the same one is the same certificate stored twice.
    #[unique]
    pub fingerprint: String,
    /// Unique: the issuer's key identifier and the serial, which RFC 5280
    /// requires a CA never to repeat. Certificates without one (`None`) do
    /// not collide.
    #[unique]
    pub cert_id: Option<String>,
    pub not_before: Instant,
    pub not_after: Instant,
    pub issued_at: Instant,
    pub revocation: Option<Revocation>,
    pub replaced_by: Option<String>,
}

/// [`api::Revocation`] as columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub struct Revocation {
    pub revoked_at: Instant,
    /// The CRL reason code.
    pub reason: Option<u8>,
}

impl From<api::Revocation> for Revocation {
    fn from(revocation: api::Revocation) -> Self {
        Self {
            revoked_at: revocation.revoked_at.into(),
            reason: revocation.reason.map(u8::from),
        }
    }
}

impl TryFrom<Revocation> for api::Revocation {
    type Error = RowError;

    fn try_from(revocation: Revocation) -> Result<Self, RowError> {
        Ok(Self {
            revoked_at: revocation.revoked_at.timestamp("revocation_revoked_at")?,
            reason: revocation
                .reason
                .map(RevocationReason::try_from)
                .transpose()
                .map_err(|e| decode_error("revocation_reason", e))?,
        })
    }
}

impl TryFrom<&Certificate> for CertificateRow {
    type Error = RowError;

    fn try_from(certificate: &Certificate) -> Result<Self, RowError> {
        Ok(Self {
            id: certificate.id.as_str().to_owned(),
            order_id: certificate.order_id.as_str().to_owned(),
            order: Deferred::default(),
            account_id: certificate.account_id.as_str().to_owned(),
            account: Deferred::default(),
            chain: certificate
                .chain
                .iter()
                .map(|der| Base64Url::from(der.as_slice()).to_string())
                .collect(),
            fingerprint: fingerprint_to_hex(&certificate.fingerprint),
            cert_id: certificate.cert_id.as_ref().map(ToString::to_string),
            not_before: certificate.not_before.into(),
            not_after: certificate.not_after.into(),
            issued_at: certificate.issued_at.into(),
            revocation: certificate.revocation.map(Revocation::from),
            replaced_by: certificate
                .replaced_by
                .as_ref()
                .map(|id| id.as_str().to_owned()),
        })
    }
}

impl TryFrom<CertificateRow> for Certificate {
    type Error = RowError;

    fn try_from(row: CertificateRow) -> Result<Self, RowError> {
        Ok(Self {
            id: CertificateId::new(row.id),
            order_id: OrderId::new(row.order_id),
            account_id: AccountId::new(row.account_id),
            chain: row
                .chain
                .iter()
                .map(|der| parse::<Base64Url>("chain", der).map(|der| der.0))
                .collect::<Result<_, _>>()?,
            fingerprint: fingerprint_from_hex(&row.fingerprint)?,
            cert_id: row
                .cert_id
                .as_deref()
                .map(|cert_id| parse("cert_id", cert_id))
                .transpose()?,
            not_before: row.not_before.timestamp("not_before")?,
            not_after: row.not_after.timestamp("not_after")?,
            issued_at: row.issued_at.timestamp("issued_at")?,
            revocation: row.revocation.map(api::Revocation::try_from).transpose()?,
            replaced_by: row.replaced_by.map(OrderId::new),
        })
    }
}

impl CertificateRow {
    pub fn insert(self) -> <Self as toasty::schema::Model>::Create {
        toasty::create!(CertificateRow {
            id: self.id,
            order_id: self.order_id,
            account_id: self.account_id,
            chain: self.chain,
            fingerprint: self.fingerprint,
            cert_id: self.cert_id,
            not_before: self.not_before,
            not_after: self.not_after,
            issued_at: self.issued_at,
            revocation: self.revocation,
            replaced_by: self.replaced_by,
        })
    }

    /// Replaces every column of the row with the same ID.
    pub async fn replace(self, executor: &mut dyn toasty::Executor) -> toasty::Result<()> {
        Self::update_by_id(self.id)
            .order_id(self.order_id)
            .account_id(self.account_id)
            .chain(self.chain)
            .fingerprint(self.fingerprint)
            .cert_id(self.cert_id)
            .not_before(self.not_before)
            .not_after(self.not_after)
            .issued_at(self.issued_at)
            .revocation(self.revocation)
            .replaced_by(self.replaced_by)
            .exec(executor)
            .await
    }
}
