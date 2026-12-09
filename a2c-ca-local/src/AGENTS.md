# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Source of `a2c-ca-local`: the whole implementation in `lib.rs`, with its tests in a separate `tests.rs` module.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Constants (`DEFAULT_CERT_VALIDITY`, `DEFAULT_BACKDATE`, `MIN_RSA_BITS`, `MAX_RSA_BITS`, `SERIAL_BYTES`), `LocalCa` (private `sign`, `validity_window`), `LocalCaBuilder`, `BuildError`, the `CaHandler` impl (`issue`, no-op `revoke`), and helpers `csr_public_key`, `random_serial`, `to_offset_date_time`, `rejected_identifier`. Declares `#[cfg(test)] mod tests;` |
| `tests.rs` | Unit tests (`use super::*`, so private items are reachable): issued-certificate profile, serial uniqueness, RSA key usage, validity window and its clipping, CA-validity failures, rejections (`email` identifiers, garbage CSR), builder errors, PEM loading, timestamp conversion |

## For AI Agents

### Working In This Directory
- Add tests to `tests.rs`, not inline in `lib.rs`. Helpers there: `ca()` / `ca_between(not_before, not_after)` for CA material, `local_ca`, `csr(key, names)`, `request(identifiers, csr)`, `simple_request()`, `issue` (unwraps `Issuance::Issued`), `parse`, `validity`, `rejection`. Use the fixed `NOW`, `HOUR`, `DAY` constants for times.
- `random_serial` forces the top byte into `0x40..=0x7f` so the serial is positive and its DER encoding is exactly `SERIAL_BYTES` long; the `issues_for_the_order_identifiers` test checks the length.
- `to_offset_date_time` `expect`s success because jiff's range lies within `time`'s; `every_timestamp_converts` guards that.
- RSA detection for `keyEncipherment` compares the SPKI algorithm against `PKCS_RSA_SHA256/384/512`; extending key-type rules belongs in `csr_public_key` (policy) and `sign` (key usage).

### Testing Requirements
- `cargo test -p a2c-ca-local` / `bazel test //a2c-ca-local:unit_test`. Async tests use `#[tokio::test]` (current-thread; dev-dep `tokio` has only `macros` and `rt`).

## Dependencies

### Internal
- `a2c_api`, `a2c_proto`.

### External
- `rcgen`, `x509-parser`, `aws-lc-rs`, `rustls-pki-types`, `time`, `thiserror`; `tokio` in tests.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
