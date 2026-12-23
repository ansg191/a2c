# a2c-api

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The extension points of the ACME server. `a2c-service` implements the ACME flows only against the three traits defined here: `Store` (persistence), `CaHandler` (CSR to certificate, revocation) and `ChallengeValidator` (proof of identifier control). The rest of the crate is the domain model those traits exchange: `Account`, `Order`, `Authorization`, `Challenge`, `Certificate`, `Revocation`, and string-backed IDs. Unlike the `a2c-proto` wire types, domain objects reference each other by ID instead of URL and carry server-only data (owning account, thumbprint, issuance token, fingerprint). The crate has no logic beyond trait signatures and data, and no runtime dependency on any async executor.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Package `a2c-api`; deps `a2c-proto` (path) and `thiserror` only |
| `BUILD.bazel` | `rust_library` `a2c-api` (`glob(["src/**/*.rs"])`, crate name `a2c_api`, public). No test target |
| `src/lib.rs` | Crate docs with the trait conventions, re-exports, `BoxError` alias (see `src/AGENTS.md`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | Traits, domain model, IDs (see `src/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Changing a trait is a cross-crate change. Every implementation must be updated in the same commit:
  - `Store`: `ToastyStore` (`a2c-store-toasty/src/store.rs`) and the test `MemoryStore` (`a2c-service/tests/support/mod.rs`).
  - `CaHandler`: `LocalCa` (`a2c-ca-local/src/lib.rs`), `MsicprCa` (`a2c-ca-msicpr/src/lib.rs`) and `TestCa` (`a2c-service/tests/support/mod.rs`).
  - `ChallengeValidator`: `Http01Validator`, `Dns01Validator`, `CombinedValidator` (`a2c-challenge/src/`), `TestValidator` (`a2c-service/tests/support/mod.rs`) and `AcceptAll` (`a2c-axum/tests/http.rs`).
  - Changing a domain struct field usually also means a schema change and migration in `a2c-store-toasty`.
- Trait conventions (from `src/lib.rs`):
  - Async methods are declared as `fn ... -> impl Future<Output = ...> + Send` so implementors can write `async fn` and the core stays runtime-agnostic. `ChallengeValidator::challenge_types` is the one synchronous method.
  - Every method takes `&self`; implementations are shared across concurrent requests, and each trait requires `Send + Sync`.
  - Implementations never read the clock. Anything time-dependent takes `now: Timestamp` (`consume_nonce`, `delete_expired_nonces`, `expired_orders`, `expired_authorizations`, `IssuanceRequest::now`).
- `Store` contract: a dumb keyed container. Unknown keys return `Ok(None)`, not an error; `update_*` replaces the whole object and returns `StoreError::NotFound` if absent. The store itself enforces only what the core cannot without a race:
  - `consume_nonce` is atomic (at most one concurrent caller gets `true`).
  - `insert_account` / `update_account` enforce thumbprint uniqueness atomically (`StoreError::Conflict`).
  - `insert_order` writes the order, its authorizations and challenges all-or-nothing.
  - `update_authorization` / `update_challenge` are compare-and-set on status and return `Ok(false)` without writing if the stored status is not `expected`.
  - Ordering guarantees: `orders_by_account` oldest first, `authorizations_by_order` in `Order::authorization_ids` order, `challenges_by_authorization` in insertion order.
- `CaHandler` contract: the core has already checked identifier control, that the CSR names exactly the order's identifiers, and the CSR self-signature; key and extension policy is the handler's. `Issuance::Pending(token)` defers issuance and the core calls `poll(token)` on order fetch and on every housekeeping run; the default `poll` fails, for CAs that never return `Pending`. `CaError::Rejected(Box<Problem>)` is shown to the client and invalidates the order; `CaError::Failed(BoxError)` becomes an opaque internal error the client may retry.
- `ChallengeValidator` contract: `challenge_types` returns types most-preferred first, an empty list refuses the order, and `wildcard` is passed separately from the base identifier. A `validate` error is final (challenge and authorization become invalid) and should use the matching `ErrorType` (`connection`, `dns`, `tls`, `caa`, `incorrectResponse`). Retries are the validator's job.
- Authorizations are never shared between orders: each belongs to exactly one `order_id`.

### Testing Requirements
- There are no tests in this crate and no Bazel test target; `cargo test -p a2c-api` only compiles it. Build with `cargo build -p a2c-api` or `bazel build //a2c-api`.
- The contracts are exercised through the implementors: `cargo test -p a2c-service` (in-memory fakes), `cargo test -p a2c-store-toasty`, `cargo test -p a2c-ca-local`, `cargo test -p a2c-ca-msicpr`, `cargo test -p a2c-challenge`, `cargo test -p a2c-axum`, or `bazel test //...`. After a trait change, run `cargo clippy --workspace --all-targets --locked -- -D warnings` to catch every implementor.

### Common Patterns
- Document each trait method with the invariants an implementor must uphold, especially atomicity and what the core has already checked.
- Errors carry a `BoxError` (`Box<dyn std::error::Error + Send + Sync>`) for backend failures so the core can log them without knowing the backend.
- Wire-level enums (`AccountStatus`, `OrderStatus`, `ChallengeType`, `Identifier`, `Problem`, `CertId`, `RevocationReason`, `Jwk`, `Timestamp`) are reused from `a2c-proto`, not redefined. `a2c-api` does not re-export them, so dependents also depend on `a2c-proto` directly.

## Dependencies

### Internal
- `a2c-proto` - wire types used in the model and trait signatures
- Implemented by `a2c-store-toasty`, `a2c-ca-local`, `a2c-ca-msicpr`, `a2c-challenge`; consumed by `a2c-service`, `a2c-axum`, `a2c`

### External
- `thiserror` - `StoreError`, `CaError`

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
