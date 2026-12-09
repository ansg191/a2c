# a2c-service

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The ACME server flows, minus the transport. `Service<S, C, V>` implements the server side of RFC 8555, RFC 8738 IP identifiers and RFC 9773 renewal information on top of the `a2c-api` traits `Store` (`S`), `CaHandler` (`C`) and `ChallengeValidator` (`V`). It authenticates JWS requests, runs the account/order/authorization/challenge/certificate state machines, and returns transport-neutral `Response<T>` or `Error` values. It has no HTTP, no database and no CA of its own: `a2c-axum` routes HTTP requests to it, and the `acme2certifier` binary builds it with concrete backends. Not implemented: external account binding, `newAuthz` pre-authorization, `email` identifiers.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Deps: `a2c-api`, `a2c-proto`, `aws-lc-rs`, `base64`, `serde`, `serde_json`, `thiserror`, `x509-parser` (feature `verify-aws`). Dev-dep: `rcgen` (`aws_lc_rs`, `pem`, `x509-parser`). No cargo features, no async runtime |
| `BUILD.bazel` | `rust_library` `a2c-service` (crate name `a2c_service`, public), `rust_test` `unit_test` (in-crate tests) and `rust_test` `flows_test` (`crate_root = "tests/flows.rs"`, `srcs = glob(["tests/**/*.rs"])`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | The `Service` type and one module per ACME resource (see `src/AGENTS.md`) |
| `tests/` | End-to-end flow tests through the public API, with in-memory doubles (see `tests/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- **Public API** (re-exported from `src/lib.rs`): `Service`, `Config`, `Error`, `Response`, `Link`, `Urls`, `ChallengeReply`, `HousekeepingReport`. Everything else is private modules with `pub(crate)` items; keep that style here (see root note).
- **Resource layout is fixed** by `Urls` (`src/urls.rs`): `/directory`, `/acme/new-nonce`, `/acme/new-account`, `/acme/account/{id}`, `/acme/account/{id}/orders`, `/acme/key-change`, `/acme/new-order`, `/acme/order/{id}`, `/acme/order/{id}/finalize`, `/acme/authz/{id}`, `/acme/challenge/{id}`, `/acme/cert/{id}`, `/acme/revoke-cert`, `/acme/renewal-info/{certid}`. The route table is in the `src/lib.rs` doc comment. Changing a path breaks `a2c-axum`'s router and every client's signed `url`; update both together.
- **Signed URL must match byte for byte.** `check_header` in `src/jws.rs` compares the JWS `url` with the URL built from `Config::base_url`, so `base_url` must be the externally visible URL (trailing `/` is trimmed by `Urls::new`).
- **The embedder's duties** (documented in `src/lib.rs`): add a `Replay-Nonce` from `Service::new_nonce` to every POST response including errors; when `ChallengeReply::validate` is `true`, call `Service::validate_challenge` after answering (exactly one concurrent caller gets `true`); call `Service::housekeeping` periodically.
- **Time**: flows read the clock only through `self.now()` (the `clock: fn() -> Timestamp` field, default `Timestamp::now`, replaceable with `Service::with_clock`). Pass `now` into store/CA calls; never call `Timestamp::now()` directly in a flow, or tests that advance time break.
- **Concurrency invariants** rely on the store's conditional updates: `Store::update_challenge(challenge, expected)` and `Store::update_authorization(authorization, expected)` return `false` when the stored status is no longer `expected`. Flows treat `false` as "someone else settled it" and reload, never as an error. `insert_account`/`update_account` returning `StoreError::Conflict` means another account has the same key thumbprint.
- **Lazy settlement**: expiry of orders/authorizations and polling of a deferred CA happen both in `housekeeping` and whenever a client loads the object (`load_order`/`refresh_order` in `order.rs`, `load_authorization` in `authorization.rs`). A new status transition triggered by time must be added in both places.
- **Order status** is derived from authorizations in `Service::settle_order` (`order.rs`); call it (via `set_authorization_status`) whenever an authorization's status changes.
- **Errors**: build them with the `Error` helpers (`Error::new`, `malformed`, `unauthorized`, `not_found` (404), `internal`, `with_status`, `with_location`). Default HTTP status per `ErrorType` lives in `default_status` in `src/error.rs`. `Error::internal` hides its `source` from the client; never put backend error text in `problem.detail`.
- **IDs** are `crypto::random_token(ID_BYTES)` (16 random bytes, base64url); challenge tokens are 32 bytes (`TOKEN_BYTES` in `order.rs`); nonces 16 bytes (`NONCE_BYTES` in `nonce.rs`).
- **Accepted JWS algorithms** are `SUPPORTED_ALGORITHMS` in `src/crypto.rs` (ES256/384/512, EdDSA (Ed25519), RS256/384/512, PS256/384/512); RSA keys under 2048 bits are refused with `badPublicKey`.

### Testing Requirements
- Cargo: `cargo test -p a2c-service` (runs the in-crate unit tests and `tests/flows.rs`).
- Bazel: `bazel test //a2c-service:unit_test //a2c-service:flows_test` (or `//a2c-service/...`).
- `unit_test` is built from the library crate with normal deps only: unit tests cannot use `rcgen`. Put anything needing certificates or CSRs in `tests/`.
- A new top-level file under `tests/` becomes its own test binary under cargo but is only matched by `flows_test`'s `srcs` glob in Bazel, not compiled; give it its own `rust_test` in `BUILD.bazel`, or add it as a `mod` of `tests/flows.rs`.
- New flow behavior needs a test in `tests/flows.rs`; new pure helpers (identifier syntax, contact checks) get `#[cfg(test)] mod tests` next to the code, as in `src/identifier.rs` and `src/account.rs`.

### Common Patterns
- Each resource module adds methods to the one `impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V>` block per file. Public flow methods take the resource ID (if any) and `&FlattenedJws`, authenticate first, then decode the payload.
- Authentication: `authenticate` (must be `kid`), `authenticate_key` (must be `jwk`, used by `new_account`), `authenticate_any` (either, used by `revoke_certificate`). The nonce is consumed last, so only a correctly signed request uses one up.
- Payload: `jws::payload::<T>()` for requests that must carry one, `jws::post_as_get()` for fetch-only resources, `jws.is_post_as_get()` for resources that do both.
- Responses go through `Service::respond`, which adds the `Link: <directory>;rel="index"` header; add `.location(..)`, `.link(.., "up")`, `.retry_after(..)` as needed.
- Wire conversion is per module: `wire_account`, `wire_order`, `wire_challenge`.

## Dependencies

### Internal
- `a2c-api` - `Store`, `CaHandler`, `ChallengeValidator`, domain types (`Account`, `Order`, `Authorization`, `Challenge`, `Certificate`, `Issuance`, ID newtypes), `StoreError`, `CaError`, `BoxError`
- `a2c-proto` - wire types (`FlattenedJws`, `ProtectedHeader`, `Jwk`, `Problem`, `ErrorType`, `Directory`, `CertId`, `RenewalInfo`, `Timestamp`, ...)
- Used by: `a2c-axum`, `acme2certifier`

### External
- `aws-lc-rs` - signature verification, SHA-256, random tokens (`src/crypto.rs`)
- `x509-parser` (`verify-aws`) - CSR parsing and signature check, certificate inspection (`src/x509.rs`)
- `base64` - PEM chain encoding
- `serde`, `serde_json`, `thiserror`
- `rcgen` (dev) - test CA and CSRs

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
