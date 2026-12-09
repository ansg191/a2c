# a2c-challenge

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
First-party `a2c_api::ChallengeValidator` implementations, one per ACME challenge type, each behind a cargo feature named after it: `Http01Validator` (`http-01`, RFC 8555 Section 8.3, also for `ip` identifiers per RFC 8738) and `Dns01Validator` (`dns-01`, Section 8.4). `CombinedValidator` bundles whichever validators are configured, offers types in a fixed order (`http-01` before `dns-01`) and dispatches each validation by challenge type. The binary builds a `CombinedValidator` from its `[challenges]` config (`acme2certifier/src/server/validator.rs`).

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Features: `default = ["dns-01", "http-01"]`; `dns-01` enables `hickory-resolver` + `tokio/time`; `http-01` enables `reqwest` (rustls, no default features) + `tokio/net`; private `__validator` enables the shared deps (`a2c-api`, `a2c-proto`, `thiserror`, `tokio`). Every normal dependency is optional |
| `BUILD.bazel` | `rust_library` `a2c-challenge` and `rust_test` `unit_test`, both with `crate_features = FEATURES` (`__validator`, `dns-01`, `http-01`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | The validators and `CombinedValidator` (see `src/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Bazel always builds with all features (the `FEATURES` list). Feature subsets are only exercised by cargo; after touching `cfg(feature = ...)` code, check `cargo check -p a2c-challenge --no-default-features --features http-01` and `--features dns-01` (and `--no-default-features`, which yields an empty crate) still compile without warnings.
- Adding a challenge type (e.g. `tls-alpn-01`): add a feature in `Cargo.toml` that enables `__validator` plus its deps, add it to `FEATURES` in `BUILD.bazel`, add a feature-gated module and re-export in `src/lib.rs`, extend the `cfg(any(...))` gates on `combined`, and add an `Option<...>` field, a builder method and a `match` arm to `CombinedValidator`. Keep the offer order deterministic.
- Validator rules the server relies on: `http-01` is offered for `dns` and `ip` identifiers but never for wildcards; `dns-01` is offered for `dns` identifiers only, wildcards included (the record looked up is that of the base name; `ValidationRequest.identifier` never carries the `*.`). A request for a type a validator doesn't handle is a `serverInternal` problem, not a client error.
- Validation outcomes are `Problem`s with client-facing details: `incorrectResponse` for wrong content, `connection` for HTTP transport failures, `dns` for resolution failures/timeouts.
- `validate` must run inside a Tokio runtime (both validators use Tokio I/O and timers).
- `BuildError` is the single construction error type (gated on `__validator`), wrapping an `a2c_api::BoxError`. Its message currently reads "could not set up the challenge validator", which predates the "failed to …" wording rule.

### Testing Requirements
- Cargo: `cargo test -p a2c-challenge` (all default features; also runs the doc example on `CombinedValidator`, which Bazel does not). Network-dependent test `dns01::tests::asks_the_system_resolver` is `#[ignore]`d; run it with `cargo test -p a2c-challenge -- --ignored`.
- Bazel: `bazel test //a2c-challenge:unit_test`.
- Tests need no external network: they spin up local TCP (HTTP) and UDP (DNS) servers on `127.0.0.1` port 0, and use a UDP socket that never answers to provoke timeouts. Two `http01` tests use the system resolver for `localhost` and `nonexistent.invalid`.

### Common Patterns
- Each validator has `new()` (defaults) and `builder()` → `*ValidatorBuilder` with `#[must_use]` setters and a fallible `build()`. Default timeout is 10 s for both.
- `Problem`-returning helpers carry `#[expect(clippy::result_large_err, reason = ...)]`.
- `CombinedValidator` uses `#[cfg(feature = ...)]` on fields, methods and `match` arms (with `if let` guards).

## Dependencies

### Internal
- `a2c-api` (`ChallengeValidator`, `ValidationRequest`, `BoxError`), `a2c-proto` (`ChallengeType`, `Identifier`, `IdentifierType`, `Problem`, `ErrorType`, `Base64Url`).

### External
- `reqwest` 0.13 (`http-01`), `hickory-resolver` 0.26 with `system-config` and `tokio` (`dns-01`), `tokio`, `thiserror`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
