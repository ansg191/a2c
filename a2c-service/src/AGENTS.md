# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Source of the `a2c_service` library: the `Service` type in `lib.rs`, one module per ACME resource that adds methods to `Service`, and private helpers for JWS authentication, cryptography, identifier syntax and X.509 parsing. All modules are private; `lib.rs` re-exports the public types.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Crate docs (route table, embedder duties, not-implemented list), `Service` struct (`store`, `ca`, `validator`, `config`, `urls`, `clock`), `Service::new`, `with_clock`, accessors, `directory`, private `now`/`respond`, and the free fn `expiry(from, lifetime)` (saturating) |
| `config.rs` | `Config` and `Config::new(base_url)` defaults: nonce 1 h, order and authorization 7 days, `retry_after` 5 s, `renewal_info_retry_after` 6 h |
| `urls.rs` | `Urls`: builds every resource URL from the base; `parse_account` turns a JWS `kid` back into an `AccountId` (only exact `{base}/acme/account/{id}`) |
| `error.rs` | `Error { problem: Box<Problem>, location, source }`, constructor helpers, `default_status` per `ErrorType`, `From<Problem/StoreError/CaError>` |
| `response.rs` | `Response<T> { status, body, location, links, retry_after }`, `Link`, builder methods |
| `jws.rs` | `Signer`, `payload`, `post_as_get`, `check_header` (alg + url), `verify_inner` (key-change inner JWS), `Service::authenticate_any`/`authenticate`/`authenticate_key` |
| `crypto.rs` | `SUPPORTED_ALGORITHMS`, `MIN_RSA_BITS` (2048), `VerifyError`, `sha256`, `random_token`, `thumbprint` (RFC 7638), `check_key`, `verify`, `strip_zeros`, `sec1_point` |
| `nonce.rs` | `Service::new_nonce` (16 random bytes, stored with expiry) |
| `account.rs` | `ID_BYTES`, `check_contacts` (single `mailto:` addresses only), `new_account`, `account` (fetch/update contacts/deactivate), `account_orders`, `key_change`; unit test `contacts` |
| `order.rs` | `TOKEN_BYTES`, `Poll`, `new_order`, `order`, `finalize`, and the internal state machine: `load_order`, `refresh_order`, `expire_order`, `invalidate_order`, `settle_order`, `check_replaces`, `poll_issuance`, `record_issuance` |
| `authorization.rs` | `load_authorization` (lazy expiry), `expire_authorization`, `set_authorization_status` (conditional update, then `settle_order`), `authorization` (fetch/deactivate) |
| `challenge.rs` | `wire_challenge`, `challenge` (pending -> processing), `validate_challenge` (runs the validator, records the result), `ChallengeReply` |
| `certificate.rs` | `certificate` (PEM chain download), `revoke_certificate`, `LenientRevocation` (tells `badRevocationReason` from a malformed payload) |
| `renewal_info.rs` | `suggested_window` and `Service::renewal_info` (RFC 9773, unauthenticated GET) |
| `housekeeping.rs` | `HousekeepingReport` and `Service::housekeeping` |
| `identifier.rs` | `Checked`, `check` (DNS/IP syntax and canonicalization, wildcard split), `check_dns_name`; unit tests `dns_names`, `ip_addresses`, `other_types` |
| `x509.rs` | `CertificateInfo`, `fingerprint`, `inspect_certificate` (derives `CertId` from AKI + serial), `certificate_has_key`, `csr_identifiers`, `pem_chain` |

## For AI Agents

### Working In This Directory
- A new resource: add a module, declare it in `lib.rs`'s `mod` list, add its URL builder to `Urls`, add a row to the route table in the `lib.rs` doc comment, and route it in `a2c-axum`.
- `authenticate_any` checks `alg`/`url`, verifies the signature, then (for `kid`) requires `AccountStatus::Valid`, and only then consumes the nonce. Keep the nonce last.
- A `kid` that `Urls::parse_account` does not recognize is reported as `accountDoesNotExist`, the same as an unknown ID.
- `new_order` collects every refused identifier as a subproblem instead of failing on the first; the top-level problem takes the first refusal's type. Duplicate identifiers (after canonicalization) are silently merged. An identifier for which `ChallengeValidator::challenge_types` returns nothing is `rejectedIdentifier`.
- `finalize` compares `x509::csr_identifiers` (sorted, deduplicated, DNS lowercased, CN included) with the order's identifiers sorted by `sort_key`; both sides must use the same ordering `(kind.as_str(), value)`.
- `finalize` sets the order to `processing` before calling the CA, so a second finalize gets `orderNotReady`. On `CaError::Failed` it puts the order back to `ready`; on `CaError::Rejected` the order becomes `invalid`.
- `record_issuance` invalidates the order if the CA returns an empty chain or an unparseable leaf. `CertId` is only recorded when the leaf has an Authority Key Identifier; without it the certificate gets no renewal info and cannot be named by `replaces`.
- `check_replaces`: a certificate is "already replaced" only if its `replaced_by` order exists and is not `invalid`.
- `validate_challenge` records the result only if `update_challenge(.., Processing)` succeeds and the authorization is still `pending`; a validation that finishes after the authorization expired sets it to `expired`. Validator problems without a status get 400.
- `authorization` with only a valid status shows just the valid challenge (RFC 8555 Section 7.1.4).
- `housekeeping` expires authorizations before orders on purpose: expiring an authorization invalidates its order via `settle_order`, so it is not counted again as an expired order.
- Status strings in error details are produced with `format!("{:?}", status).to_lowercase()`; keep that if you add similar messages.

### Testing Requirements
- Unit tests live in `#[cfg(test)] mod tests` in `account.rs` and `identifier.rs`; run with `cargo test -p a2c-service --lib` or `bazel test //a2c-service:unit_test`. They only have normal dependencies (no `rcgen`).
- Anything that crosses the store, CA or validator is tested in `../tests/flows.rs`.

### Common Patterns
- Free helpers that cannot fail on the store return `Result<_, &'static str>` or `Result<_, String>` and are mapped to a problem type at the call site (`check_key` -> `badPublicKey`, `csr_identifiers` -> `badCsr`).
- `identifier::check` returns `Result<Checked, Problem>` with `problem.identifier` set; it carries an `#[expect(clippy::result_large_err, ..)]`.
- Lookups of a missing resource use `Error::not_found("order")` etc. (404 `malformed`); a resource of another account is `Error::unauthorized` (403).

## Dependencies

### Internal
- `a2c-api`, `a2c-proto` (see `../AGENTS.md`)

### External
- `aws-lc-rs` (`crypto.rs`), `x509-parser` (`x509.rs`), `base64` (`x509.rs::pem_chain`), `serde` (`certificate.rs`, `jws.rs`), `thiserror` (`error.rs`)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
