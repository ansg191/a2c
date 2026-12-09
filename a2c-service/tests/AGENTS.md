# tests

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
End-to-end tests of the ACME flows through the public `a2c_service` API only. `flows.rs` is the single test crate; it drives a `Service<MemoryStore, TestCa, TestValidator>` with a signing test client, all defined in `support/`. No HTTP, no network, no async runtime.

## Key Files
| File | Description |
|------|-------------|
| `flows.rs` | Crate root of the test binary (`mod support;`). Helpers `id`, `register`, `new_order`, `order_for`, `fetch_order`, `fetch_authorization`, `post_challenge`, `respond`, `authorize`, `finalize`, `issue` (returns `Issued`), `download` (PEM -> DER), `revoke`, `cert_id`; then one `#[test]` per scenario |

Tests in `flows.rs`: `directory`, `issuance`, `accounts`, `terms_of_service`, `key_change`, `request_authentication`, `weak_keys_are_refused`, `order_isolation`, `refused_identifiers`, `failed_validation`, `one_request_starts_validation`, `deactivation_during_validation_stands`, `first_challenge_result_stands`, `deactivated_authorization`, `finalize_errors`, `asynchronous_issuance`, `asynchronous_issuance_polled_by_client`, `expiry`, `lazy_expiry`, `revocation_by_account`, `revocation_by_certificate_key`, `renewal_information`, `replacement_orders`.

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `support/` | In-memory `Store`, test CA, test validator, signing client, clock and `block_on` (see `support/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Add scenarios as new `#[test]` functions in `flows.rs`, reusing `register` / `order_for` / `authorize` / `issue` rather than building requests by hand. Use `Client::sign_raw` only when the test is about a malformed or mis-signed header.
- Every service call is synchronous via `block_on(service.method(..))`; there is no tokio.
- Each request needs a fresh nonce: `Client::request` / `Client::get` fetch one from `service.new_nonce()` per call. Reusing a `FlattenedJws` tests replay and fails with `badNonce`.
- `respond` mirrors the embedder contract: it calls `validate_challenge` only when `ChallengeReply::validate` is true. To test races, call `post_challenge` and `validate_challenge` separately and interleave other requests.
- Control the doubles through the service accessors: `service.ca().set_mode(CaMode::…)`, `*service.validator().fail_with.lock().unwrap() = Some(problem)`, `service.store()`; move time with `advance(seconds)`.
- Assert refusals with `expect_error(result, ErrorType::…, status)`, which checks both problem type and HTTP status.
- Do not add a second top-level `.rs` file here without a matching `rust_test` in `../BUILD.bazel`: Bazel's `flows_test` compiles only from `crate_root = "tests/flows.rs"`.

### Testing Requirements
- Cargo: `cargo test -p a2c-service --test flows` (or a single test: `cargo test -p a2c-service --test flows -- issuance`).
- Bazel: `bazel test //a2c-service:flows_test`.

### Common Patterns
- Resource IDs are recovered from URLs with `id(url)` (last path segment), e.g. `OrderId::new(id(response.location.as_deref().unwrap()))`.
- Payloads are built with `serde_json::json!` and passed as `Some(&payload)`; `None` means POST-as-GET.

## Dependencies

### Internal
- `a2c-service` (public API only), `a2c-api` (ID types, `Store` for direct store reads), `a2c-proto` (wire types)

### External
- `rcgen` (dev-dependency) for CSRs and the test CA, `serde_json`, `base64` (PEM decoding in `download`)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
