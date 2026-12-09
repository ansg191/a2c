# tests

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Integration tests for `a2c_proto`: the JSON examples from the RFCs, parsed into the wire types and serialized back.

## Key Files
| File | Description |
|------|-------------|
| `wire.rs` | The `roundtrip<T>` helper and one `#[test]` per object family: `directory`, `account`, `order`, `timestamps_with_offsets_are_accepted`, `authorization`, `unknown_status_is_rejected`, `problem`, `jws`, `protected_header_key_must_be_unambiguous`, `jwk`, `base64url_is_strict`, `revocation`, `renewal_info`, `cert_id` |

## For AI Agents

### Working In This Directory
- `roundtrip::<T>(json!({...}))` deserializes the value, asserts that serializing it gives back an identical `serde_json::Value`, and returns the parsed `T`. Use it for every wire type; it catches dropped, renamed or wrongly-skipped fields. Because the comparison is exact, the input must already be in canonical output form (e.g. timestamps in UTC `Z`, no `false` flags, no empty arrays for skipped `Vec`s).
- Inputs that are valid but not canonical (e.g. a timestamp with a `+01:00` offset) get a separate test with `serde_json::from_value` and an explicit assertion, as `timestamps_with_offsets_are_accepted` does.
- Rejection cases use `.unwrap_err()` (see `unknown_status_is_rejected`, `base64url_is_strict`, the bad codes in `revocation`, the bad strings in `cert_id`).
- The file imports `a2c_proto::*`, so anything not re-exported from `lib.rs` cannot be tested here; that is a useful check that new types were exported.
- Prefer example JSON copied from the RFC section the type implements.

### Testing Requirements
- Cargo: `cargo test -p a2c-proto` (or `cargo test -p a2c-proto --test wire`).
- Bazel: `bazel test //a2c-proto:wire_test`.
- A new test file here is picked up by Cargo automatically but not by Bazel: add a `rust_test` target to `../BUILD.bazel` with its `srcs`, `deps = [":a2c-proto"] + all_crate_deps(normal = True, normal_dev = True)`. Any new dev-only crate also needs a `[dev-dependencies]` entry in `../Cargo.toml`; today the tests use only normal deps (`serde`, `serde_json`).

## Dependencies

### Internal
- `a2c-proto` (the crate under test)

### External
- `serde`, `serde_json` (`json!`, `Value`)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
