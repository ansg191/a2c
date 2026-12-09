# tests

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Integration tests that drive `a2c_axum::router` the way an ACME client would, over in-process HTTP (`tower::ServiceExt::oneshot`), against a real `ToastyStore` on in-memory SQLite, a `LocalCa` with a freshly generated self-signed CA, and an `AcceptAll` validator that offers `http-01` and accepts every validation.

## Key Files
| File | Description |
|------|-------------|
| `http.rs` | Harness (`server`, `send`, `get`, `post_raw`, `Reply` with `json()`/`problem()` assertions, `Client` with an ES256 key that signs flattened JWS requests and tracks `kid` and the last nonce) and tests: `directory`, `new_nonce`, `refuses_other_media_types`, `refuses_a_body_that_is_not_a_jws`, `bad_nonce_comes_with_a_fresh_one`, `unknown_order_is_not_found`, `malformed_renewal_info_id`, `issues_and_revokes_a_certificate` (full order → challenge → finalize → download → revoke flow) |

## For AI Agents

### Working In This Directory
- URLs are built against `BASE = "http://acme.test"` and stripped back to paths by `path()` before sending; use full URLs from server responses (`Location`, `authorizations`, `finalize`, `certificate`) and pass them through `Client::post`.
- `Client::post` asserts every response carries `Replay-Nonce` and stores it; payload `None` is POST-as-GET. Call `register` before account-bound requests so `kid` is set.
- Challenge validation is asynchronous (spawned task), so tests poll the order (up to 100 × 50 ms) rather than asserting immediately. Tests use `#[tokio::test(flavor = "multi_thread")]`.
- `Reply::problem(kind, status)` checks status, `application/problem+json`, the problem type and that `problem.status` matches; use it for every error assertion.
- Adding another test file here requires a new `rust_test` target in `../BUILD.bazel` (see `http_test`).

### Testing Requirements
- Cargo: `cargo test -p a2c-axum --test http`.
- Bazel: `bazel test //a2c-axum:http_test`.

## Dependencies

### Internal
- `a2c-axum`, `a2c-service` (`Service`, `Config`), `a2c-api` (`ChallengeValidator`, `ValidationRequest`), `a2c-proto`, `a2c-ca-local` (`LocalCa`), `a2c-store-toasty` (`ToastyStore::connect("sqlite::memory:")` + `push_schema`).

### External
- `tower`, `http-body-util`, `aws-lc-rs`, `rcgen`, `rustls-pki-types`, `serde_json`, `tokio`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
