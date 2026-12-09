//! The CA of each `[ca] type`.

use a2c_ca_local::{
    LocalCa,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};

use super::StartError;
use crate::config::LocalCaConfig;

/// The `local` CA: a certificate chain and key from PEM files.
pub async fn local(config: &LocalCaConfig) -> Result<LocalCa, StartError> {
    let certificate = &config.certificate;
    let pem = tokio::fs::read(certificate)
        .await
        .map_err(|source| StartError::ReadFile {
            path: certificate.clone(),
            source,
        })?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| StartError::ParsePem {
            path: certificate.clone(),
            source,
        })?;

    let key = &config.key;
    let pem = tokio::fs::read(key)
        .await
        .map_err(|source| StartError::ReadFile {
            path: key.clone(),
            source,
        })?;
    let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|source| StartError::ParsePem {
        path: key.clone(),
        source,
    })?;

    let mut builder = LocalCa::builder(chain, key);
    if let Some(validity) = config.validity {
        builder = builder.cert_validity(validity);
    }
    if let Some(backdate) = config.backdate {
        builder = builder.backdate(backdate);
    }
    builder.build().map_err(StartError::LocalCa)
}
