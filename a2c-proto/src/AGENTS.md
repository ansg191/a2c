# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Source of `a2c_proto`. Each private module holds one ACME object family; `lib.rs` re-exports everything at the crate root.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Crate docs (RFC list, conventions), module list, `pub use` re-exports, `pub use jiff::Timestamp`, constants `CONTENT_TYPE_JOSE_JSON`, `CONTENT_TYPE_PROBLEM_JSON`, `CONTENT_TYPE_PEM_CERTIFICATE_CHAIN`, `HEADER_REPLAY_NONCE` |
| `macros.rs` | `string_enum!`: builds an open-registry enum with an `Other(String)` variant, `as_str()`, `From<&str>`, `From<String>`, `Display`, and string `Serialize`/`Deserialize`. Derives `Debug, Clone, PartialEq, Eq, Hash` itself |
| `base64url.rs` | `Base64Url(pub Vec<u8>)`: unpadded base64url (`URL_SAFE_NO_PAD`), strict decode; `decode`, `encode`, `FromStr`, `Display`, conversions to/from `Vec<u8>` |
| `identifier.rs` | `IdentifierType` (`dns`, `ip`, `email`) and `Identifier { kind, value }` with constructors `dns`, `ip(IpAddr)`, `email` |
| `jose.rs` | `SignatureAlgorithm` (ES/RS/PS 256-512, `EdDSA`, HS256-512 for EAB only), `Jwk` (`EC`/`RSA`/`OKP`, tagged by `kty`) with `thumbprint_input()`, `ProtectedHeader` with `key()` -> `JwsKey` (`Jwk` or `Kid`), `FlattenedJws` (`signing_input`, `is_post_as_get`, `header`, `payload<T>`), `JwsDecodeError` |
| `directory.rs` | `Directory` (optional `new_authz`, `renewal_info`, `meta`) and `DirectoryMeta` |
| `account.rs` | `AccountStatus`, `Account`, `NewAccount`, `AccountUpdate`, `KeyChange`, `OrderList` |
| `order.rs` | `OrderStatus`, `Order` (incl. RFC 9773 `replaces`), `NewOrder`, `Finalize { csr }` |
| `authorization.rs` | `AuthorizationStatus`, `Authorization`, `NewAuthorization`, `AuthorizationUpdate`, `ChallengeType`, `ChallengeStatus`, `Challenge`, `ChallengeResponse`, and the RFC 8737 constants `ACME_TLS_ALPN_PROTOCOL`, `ACME_IDENTIFIER_OID` |
| `problem.rs` | `ErrorType` (every `urn:ietf:params:acme:error:*` from RFC 8555 plus `alreadyReplaced` and `about:blank`) and `Problem` (RFC 7807 document; `Problem::new(kind, detail)`) |
| `renewal.rs` | RFC 9773: `RenewalInfo`, `SuggestedWindow`, `CertId` (`key_identifier "." serial`, parsed via `FromStr`, serialized as a string), `ParseCertIdError` |
| `revocation.rs` | `RevokeCertificate`, `RevocationReason` (serialized as its `u8` CRL code; 7 and >10 rejected), `InvalidRevocationReason` |

## For AI Agents

### Working In This Directory
- `#[macro_use] mod macros;` is declared first in `lib.rs` so `string_enum!` is visible in every later module. Keep it first.
- `string_enum!` variants must each carry a `=> "wire-string"` literal and a trailing comma. Do not add your own `#[derive(...)]` on the enum; the macro already derives `Debug, Clone, PartialEq, Eq, Hash`.
- Adding a variant to a `string_enum!` enum changes how that string deserializes (from `Other("...")` to the new variant). Check `match`es on `Other` in downstream crates.
- `FlattenedJws` keeps `protected` and `payload` as the encoded `String`s because the signature covers exactly those characters; do not change them to decoded types. `payload()` fails on POST-as-GET (empty payload); callers check `is_post_as_get()` first.
- `ProtectedHeader::key()` returns `None` when both or neither of `jwk`/`kid` are set; that is how header ambiguity is detected.
- `Jwk` keeps only the required members per key type and drops `alg`, `use`, `kid`. Unknown `kty` fails to deserialize. `thumbprint_input()` hand-builds the RFC 7638 JSON (members sorted, no whitespace); only `crv` is JSON-escaped because the `Base64Url` members cannot contain characters that need escaping. If you add a `Jwk` member, update `thumbprint_input()` only if RFC 7638 lists it as required.
- `Problem` deserializes a missing `type` as `ErrorType::AboutBlank` but always serializes `type`. Its `Display` is `"{type}: {detail or title}"`.
- `SuggestedWindow` does not validate `start < end`, and `CertId` parsing rejects empty halves, padding and extra dots. Validation beyond wire syntax belongs in `a2c-service`.
- Doc comments cite the RFC section for every type and non-obvious field; follow suit.

### Testing Requirements
Covered by `../tests/wire.rs`; there are no unit tests in `src/`. New files are picked up by the Bazel library's `glob`, so `BUILD.bazel` needs no change for a new module.

### Common Patterns
- Status enums: `#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]` plus `#[serde(rename_all = "lowercase")]`.
- Objects: `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]`, usually `#[serde(rename_all = "camelCase")]`.
- Custom string forms (`Base64Url`, `CertId`) implement `Display` + `FromStr` and serialize through them; `CertId` uses `serializer.collect_str(self)`.
- Integer-coded enums (`RevocationReason`) use `#[serde(try_from = "u8", into = "u8")]` with `#[repr(u8)]`.

## Dependencies

### External
`serde`, `serde_json`, `base64`, `jiff`, `thiserror` (see `../AGENTS.md`).

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
