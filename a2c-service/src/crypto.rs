//! The cryptography the flows need, all of it from `aws-lc-rs`.

use a2c_proto::{Base64Url, Jwk, SignatureAlgorithm};
use aws_lc_rs::{
    digest,
    signature::{self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey},
};

use crate::Error;

/// The algorithms a request may be signed with.
pub(crate) const SUPPORTED_ALGORITHMS: [SignatureAlgorithm; 10] = [
    SignatureAlgorithm::Es256,
    SignatureAlgorithm::Es384,
    SignatureAlgorithm::Es512,
    SignatureAlgorithm::EdDsa,
    SignatureAlgorithm::Rs256,
    SignatureAlgorithm::Rs384,
    SignatureAlgorithm::Rs512,
    SignatureAlgorithm::Ps256,
    SignatureAlgorithm::Ps384,
    SignatureAlgorithm::Ps512,
];

/// Smallest RSA modulus accepted, in bits.
const MIN_RSA_BITS: usize = 2048;

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyError {
    /// The key cannot be used with the algorithm.
    Mismatch,
    /// The signature is not the key's signature of the message.
    BadSignature,
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

/// `len` random bytes, base64url-encoded.
pub(crate) fn random_token(len: usize) -> Result<String, Error> {
    let mut bytes = vec![0; len];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| Error::internal("system random number generator failed"))?;
    Ok(Base64Url(bytes).encode())
}

/// The RFC 7638 SHA-256 thumbprint of a key, base64url-encoded.
pub(crate) fn thumbprint(key: &Jwk) -> String {
    Base64Url(sha256(key.thumbprint_input().as_bytes()).to_vec()).encode()
}

/// The bytes of a big-endian integer without leading zeros.
pub(crate) fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    &bytes[zeros..]
}

/// The coordinate size of the curve, if it is one we can verify with.
fn ec_coordinate_len(crv: &str) -> Option<usize> {
    match crv {
        "P-256" => Some(32),
        "P-384" => Some(48),
        "P-521" => Some(66),
        _ => None,
    }
}

/// The uncompressed SEC1 encoding of an EC public key.
pub(crate) fn sec1_point(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04], x, y].concat()
}

/// Checks that an account can be keyed by `key`: that it is of a kind and
/// strength some supported algorithm can verify with.
pub(crate) fn check_key(key: &Jwk) -> Result<(), &'static str> {
    match key {
        Jwk::Ec { crv, x, y } => {
            let len = ec_coordinate_len(crv).ok_or("unsupported elliptic curve")?;
            if x.0.len() != len || y.0.len() != len {
                return Err("elliptic curve point has the wrong size");
            }
        }
        Jwk::Rsa { n, e } => {
            if strip_zeros(&n.0).len() * 8 < MIN_RSA_BITS {
                return Err("RSA modulus is shorter than 2048 bits");
            }
            if strip_zeros(&e.0).is_empty() {
                return Err("RSA exponent is zero");
            }
        }
        Jwk::Okp { crv, x } => {
            if crv != "Ed25519" {
                return Err("unsupported octet key pair curve");
            }
            if x.0.len() != 32 {
                return Err("Ed25519 key has the wrong size");
            }
        }
    }
    Ok(())
}

/// Verifies a JWS signature (RFC 7518 Section 3, RFC 8037 Section 3.1).
pub(crate) fn verify(
    algorithm: &SignatureAlgorithm,
    key: &Jwk,
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    use SignatureAlgorithm as Alg;

    let unparsed = |algorithm, key: &[u8]| {
        UnparsedPublicKey::new(algorithm, key)
            .verify(message, signature)
            .map_err(|_| VerifyError::BadSignature)
    };
    let rsa = |params: &RsaParameters, n: &Base64Url, e: &Base64Url| {
        RsaPublicKeyComponents {
            n: strip_zeros(&n.0),
            e: strip_zeros(&e.0),
        }
        .verify(params, message, signature)
        .map_err(|_| VerifyError::BadSignature)
    };

    match (algorithm, key) {
        (Alg::Es256, Jwk::Ec { crv, x, y }) if crv == "P-256" => {
            unparsed(&signature::ECDSA_P256_SHA256_FIXED, &sec1_point(&x.0, &y.0))
        }
        (Alg::Es384, Jwk::Ec { crv, x, y }) if crv == "P-384" => {
            unparsed(&signature::ECDSA_P384_SHA384_FIXED, &sec1_point(&x.0, &y.0))
        }
        (Alg::Es512, Jwk::Ec { crv, x, y }) if crv == "P-521" => {
            unparsed(&signature::ECDSA_P521_SHA512_FIXED, &sec1_point(&x.0, &y.0))
        }
        (Alg::EdDsa, Jwk::Okp { crv, x }) if crv == "Ed25519" => {
            unparsed(&signature::ED25519, &x.0)
        }
        (Alg::Rs256, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA256, n, e),
        (Alg::Rs384, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA384, n, e),
        (Alg::Rs512, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA512, n, e),
        (Alg::Ps256, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA256, n, e),
        (Alg::Ps384, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA384, n, e),
        (Alg::Ps512, Jwk::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA512, n, e),
        _ => Err(VerifyError::Mismatch),
    }
}
