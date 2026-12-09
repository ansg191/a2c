# a2c-ca-local

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
A `CaHandler` (`LocalCa`) that signs certificates in-process with a CA certificate and private key held in memory, using rcgen on its `aws_lc_rs` backend. Certificates are built from the order, not copied from the CSR: the CSR supplies only its public key. It is the `[ca] type = "local"` backend of the binary (`acme2certifier/src/server/ca.rs`), and the CA used by `a2c-axum`'s HTTP test. Revocation is accepted and not tracked here: the local CA keeps no CRL or OCSP state, and the server core records revocations.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Deps: `a2c-api`, `a2c-proto`, `aws-lc-rs` (serial randomness), `rcgen` (`aws_lc_rs`, `x509-parser` features), `rustls-pki-types`, `thiserror`, `time`, `x509-parser`. Dev-deps add `tokio` and rcgen's `pem` feature |
| `BUILD.bazel` | `rust_library` `a2c-ca-local` and `rust_test` `unit_test` (runs `src/tests.rs`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | `LocalCa`, its builder, and tests (see `src/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Public API: `LocalCa::builder(chain, private_key) -> LocalCaBuilder` with `cert_validity` (default 90 days) and `backdate` (default 1 hour), `build() -> Result<LocalCa, BuildError>`; `BuildError` variants `EmptyChain`, `MalformedCaCertificate`, `NotCa`, `CannotSignCertificates`, `PrivateKey`, `KeyMismatch`, `CaCertificate`; and `pub use rustls_pki_types as pki_types` so callers can parse PEM via `pki_types::pem::PemObject` without their own dependency.
- `chain` is the CA certificate first, then its issuers; the whole chain is appended after the leaf in every `Issuance::Issued`. `build` checks the first certificate is a CA (basicConstraints `ca`), that keyUsage (if present) allows `keyCertSign`, and that the key matches its SPKI.
- Issued certificate profile (tested): empty subject; order identifiers as SANs (critical); random 16-byte positive serial; keyUsage `digitalSignature` (+ `keyEncipherment` for RSA); EKU `serverAuth`; AKI matching the CA's SKI. `email` and other identifier types are rejected with `unsupportedIdentifier`.
- CSR policy: must be exactly one DER PKCS#10 (`badCSR` otherwise); RSA keys must be 2048–8192 bits (`badPublicKey`). The CSR signature itself is checked by `a2c-service`, not here.
- Error split matters: client faults are `CaError::Rejected(Box<Problem>)`; CA-side faults (CA certificate not valid at `now`, CA expiring before the requested start, RNG failure, signing failure) are `CaError::Failed`, so orders stay retryable. Keep that split when adding checks.
- Validity window (`validity_window`): starts at `max(now - backdate, ca_not_before, requested notBefore)`, ends at `min(start + cert_validity, ca_not_after, requested notAfter)`. Only self-contradicting (`notAfter <= notBefore`) or already-ended requests are `malformed`. Time comes from `IssuanceRequest.now`; never read the clock here.
- `LocalCaBuilder`'s `Debug` impl omits the private key; keep it that way.

### Testing Requirements
- Cargo: `cargo test -p a2c-ca-local`.
- Bazel: `bazel test //a2c-ca-local:unit_test`.
- Tests are hermetic: they generate CAs with rcgen and pin `NOW` to 2026-12-08T00:00:00Z.

### Common Patterns
- Timestamps are `a2c_proto::Timestamp` (jiff) internally and converted to `time::OffsetDateTime` only at the rcgen boundary (`to_offset_date_time`).

## Dependencies

### Internal
- `a2c-api` (`CaHandler`, `CaError`, `Issuance`, `IssuanceRequest`), `a2c-proto` (`Problem`, `ErrorType`, `IdentifierType`, `RevocationReason`, `Timestamp`).

### External
- `rcgen` 0.14 (`CertificateParams`, `Issuer`, `KeyPair`, `SubjectPublicKeyInfo`), `x509-parser` (CA cert and CSR parsing), `aws-lc-rs` (`rand::fill`), `rustls-pki-types`, `time`, `thiserror`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
