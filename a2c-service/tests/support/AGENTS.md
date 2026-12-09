# support

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Test doubles and a test ACME client for `../flows.rs`: an in-memory implementation of each `a2c-api` trait, a thread-local fake clock, a `block_on` that polls once, and a `Client` that signs JWS requests with an ECDSA key. Included as `mod support;` from `flows.rs`, not a test binary of its own.

## Key Files
| File | Description |
|------|-------------|
| `mod.rs` | `BASE` (`https://acme.test`); `block_on`; clock `now` / `advance` over thread-local `NOW` (starts at 1 800 000 000 s); `MemoryStore` (implements `Store`, plus `nonce_count`); `CaMode` (`Issue`, `Defer`, `Reject`, `Fail`) and `TestCa` (implements `CaHandler`, signs with a throwaway rcgen root, records `revoked`); `TestValidator` (implements `ChallengeValidator`, records `requests`, fails with `fail_with`); `TestService`, `service()`, `service_with(config)`; `Client` (`new`, `from_rcgen`, `jwk`, `thumbprint`, `account_id`, `sign_raw`, `header`, `request`, `get`); `csr(names)`; `expect_error` |

## For AI Agents

### Working In This Directory
- `block_on` polls the future once with a no-op waker and panics on `Pending`. Every double must therefore complete without awaiting anything that can be pending: use `std::sync::Mutex` and return immediately. Do not introduce channels, timers or tokio here.
- The clock is thread-local because each `#[test]` runs on its own thread; `service_with` installs it with `.with_clock(now)`. Tests that spawn threads would see a fresh clock.
- `MemoryStore` must keep the `Store` contract the service depends on:
  - `update_challenge` / `update_authorization` replace only if the stored status equals `expected` and return whether they did (via `replace_if`);
  - `insert_account` / `update_account` return `StoreError::Conflict` on a duplicate thumbprint;
  - `consume_nonce` removes the nonce and returns `true` only if it existed and `expires > now`;
  - `orders_awaiting_issuance` returns `processing` orders with an `issuance_token`;
  - `expired_orders` covers `pending`/`ready` orders and `expired_authorizations` `pending` ones, with `expires <= now`.
  When `a2c-api`'s `Store` trait gains a method, add it here or the tests stop compiling.
- `TestCa`: `CaMode::Defer` stores the CSR under a `poll-{n}` token and returns `Issuance::Pending`; `poll` keeps answering pending while the mode is `Defer`, and otherwise answers as the current mode. Issued leaves get an Authority Key Identifier (`use_authority_key_identifier_extension = true`), which the service needs to compute a `CertId`; keep it.
- `TestValidator::challenge_types` returns nothing for names ending in `.unvalidatable.test` (to trigger `rejectedIdentifier`), only `dns-01` for wildcards, else `http-01` and `dns-01`.
- `Client::new` signs ES256 with P-256; `Client::from_rcgen` takes an rcgen key (P-384) and signs ES384, used to revoke with the certificate's own key. The header carries `jwk` until `kid` is set.
- `csr` clears rcgen's default subject so the CSR has no placeholder common name; otherwise the CN becomes an extra identifier and `finalize` fails with `badCsr`.
- Items unused by `flows.rs` trigger dead-code warnings, and clippy runs with `-D warnings` on all targets; remove helpers that lose their last caller.

### Testing Requirements
- Exercised only through `../flows.rs`: `cargo test -p a2c-service --test flows`, `bazel test //a2c-service:flows_test`.

## Dependencies

### Internal
- `a2c-service` (`Config`, `Error`, `Service`), `a2c-api` (traits and domain types), `a2c-proto` (wire types)

### External
- `rcgen` (keys, root CA, CSRs, signing), `aws-lc-rs` (client ECDSA signing, thumbprint digest), `serde`/`serde_json` (JWS encoding)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
