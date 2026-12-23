# a2c-proto

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The ACME wire types: the JSON objects a client and server exchange (RFC 8555, plus RFC 8737 `tls-alpn-01`, RFC 8738 IP identifiers, RFC 8823 `email-reply-00`, RFC 9773 renewal information), as plain `serde` structs and enums. It does no I/O and no cryptography: it decodes a flattened JWS and builds the RFC 7638 thumbprint input, but signature verification and hashing happen elsewhere (`a2c-service`). It is the bottom of the crate graph; every other workspace crate depends on it directly.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Package `a2c-proto`; deps `base64`, `jiff` (`std`+`serde` only), `serde`, `serde_json`, `thiserror`. No dev-dependencies |
| `BUILD.bazel` | `rust_library` `a2c-proto` (`glob(["src/**/*.rs"])`, crate name `a2c_proto`, public) and `rust_test` `wire_test` (`tests/wire.rs`) |
| `src/lib.rs` | Crate docs and conventions, the flat public re-export list, media-type and header constants (see `src/AGENTS.md`) |
| `tests/wire.rs` | Round-trip tests against the RFC JSON examples (see `tests/AGENTS.md`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | One module per ACME object family, plus the `string_enum!` macro (see `src/AGENTS.md`) |
| `tests/` | Integration test `wire.rs` (see `tests/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Public API is flat: every type is re-exported from `src/lib.rs` (`a2c_proto::Order`, not `a2c_proto::order::Order`); modules are private. A new public type must be added to the `pub use self::{...}` list.
- `jiff::Timestamp` is re-exported as `a2c_proto::Timestamp`; downstream crates use that re-export rather than depending on `jiff` for it.
- Wire invariants (from the `lib.rs` crate docs):
  - URLs are `String`s, never parsed or normalized; ACME compares them byte-for-byte.
  - Timestamps are `Timestamp`, (de)serialized as RFC 3339. Offsets are accepted on input and normalized to UTC (`Z`) on output.
  - Open registries (`IdentifierType`, `ChallengeType`, `ErrorType`, `SignatureAlgorithm`) are built with `string_enum!` and have an `Other(String)` variant, so unknown values round-trip. Closed sets (`AccountStatus`, `OrderStatus`, `AuthorizationStatus`, `ChallengeStatus`) are plain `#[serde(rename_all = "lowercase")]` enums, and unknown values fail to deserialize.
  - Binary fields are `Base64Url`, which decodes strictly: padding, the standard alphabet and non-zero trailing bits are all rejected.
- Optional fields follow one pattern: `Option<T>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`, `Vec<T>` with `skip_serializing_if = "Vec::is_empty"`, and flags as `bool` with `skip_serializing_if = "std::ops::Not::not"`. Keep it, or the round-trip tests fail.
- Do not add I/O, crypto, or server policy here. Things like "only `deactivated` is a valid status in an update" are documented on the type but enforced by `a2c-service`.
- `Account::orders` is `Option<String>` although RFC 8555 requires it, because widely deployed servers omit it. Keep such leniencies documented on the field.

### Testing Requirements
- Cargo: `cargo test -p a2c-proto`.
- Bazel: `bazel test //a2c-proto:wire_test` (or `//a2c-proto/...`).
- Every new or changed wire type needs a `roundtrip` case in `tests/wire.rs`, preferably using the example JSON from the RFC section it implements.

### Common Patterns
- Each type's doc comment cites its RFC and section; keep doing so.
- Request payloads are named after the request (`NewAccount`, `NewOrder`, `NewAuthorization`, `Finalize`, `RevokeCertificate`, `KeyChange`); POST-to-resource payloads are `*Update` (`AccountUpdate`, `AuthorizationUpdate`) or `ChallengeResponse` (the empty object `{}`).
- Rust field `kind` maps to the JSON `type` member (`#[serde(rename = "type")]`) on `Identifier`, `Challenge` and `Problem`.
- Errors are small `thiserror` types: `JwsDecodeError`, `ParseCertIdError`, `InvalidRevocationReason`. `Problem` itself implements `std::error::Error`.

## Dependencies

### Internal
None. Depended on directly by every other workspace crate (`a2c-api`, `a2c-service`, `a2c-axum`, `a2c-challenge`, `a2c-ca-local`, `a2c-ca-msicpr`, `a2c-store-toasty`, `a2c`).

### External
- `serde`, `serde_json` - (de)serialization; `serde_json` also decodes JWS parts and escapes `crv` in `Jwk::thumbprint_input`
- `base64` - `URL_SAFE_NO_PAD` engine behind `Base64Url`
- `jiff` - `Timestamp`
- `thiserror` - error types

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
