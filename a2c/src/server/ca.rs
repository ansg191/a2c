//! The CA of each `[ca] type`.

use std::path::Path;

use a2c_ca_local::{
    LocalCa,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use a2c_ca_msicpr::{Credentials, KerberosSecret, MsicprCa};

use super::StartError;
use crate::config::{LocalCaConfig, MsicprAuth, MsicprCaConfig};

/// The `local` CA: a certificate chain and key from PEM files.
pub async fn local(config: &LocalCaConfig) -> Result<LocalCa, StartError> {
    let chain = certificates(&config.certificate).await?;
    let pem = read(&config.key).await?;
    let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|source| StartError::ParsePem {
        path: config.key.clone(),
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

/// The `msicpr` CA: Active Directory Certificate Services. Does not connect
/// to it yet.
pub async fn msicpr(config: &MsicprCaConfig) -> Result<MsicprCa, StartError> {
    let username = config.username.clone();
    let domain = config.domain.clone();
    // Left out, the password is empty, which the builder refuses.
    // `ServerConfig::validate` has a better error for it.
    let password = config.password.clone().unwrap_or_default();
    let credentials = match config.auth {
        MsicprAuth::Kerberos => Credentials::Kerberos {
            username,
            domain,
            secret: match &config.keytab {
                Some(keytab) => KerberosSecret::Keytab(read(keytab).await?),
                None => KerberosSecret::Password(password),
            },
            kdc: config.kdc.clone(),
        },
        MsicprAuth::Ntlm => Credentials::Ntlm {
            username,
            domain,
            password,
        },
    };

    let mut builder =
        MsicprCa::builder(&config.host, &config.ca_name, &config.template, credentials);
    if let Some(chain) = &config.chain {
        let chain = certificates(chain).await?;
        builder = builder.chain(chain.iter().map(|der| der.to_vec()).collect());
    }
    if let Some(timeout) = config.timeout {
        builder = builder.timeout(timeout);
    }
    builder.build().map_err(StartError::MsicprCa)
}

async fn read(path: &Path) -> Result<Vec<u8>, StartError> {
    tokio::fs::read(path)
        .await
        .map_err(|source| StartError::ReadFile {
            path: path.to_owned(),
            source,
        })
}

/// The certificates in a PEM file.
async fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, StartError> {
    CertificateDer::pem_slice_iter(&read(path).await?)
        .collect::<Result<_, _>>()
        .map_err(|source| StartError::ParsePem {
            path: path.to_owned(),
            source,
        })
}
