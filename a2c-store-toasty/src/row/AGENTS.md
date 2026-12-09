# row

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
One `#[derive(toasty::Model)]` per table, the `toasty::Embed` types for columns that are more than a scalar (status enums, grouped columns, `Instant`), and the conversions between rows and the `a2c-api` domain types. The module root is `../row.rs` (legacy layout, kept on purpose), which re-exports what `store.rs` uses and defines `RowError { Encode, Decode }`. These types **are** the database schema: the migrations in `../../migrations/` are generated from them.

## Key Files
| File | Description |
|------|-------------|
| `account.rs` | `AccountRow` (table `accounts`; `#[unique] thumbprint`; `jwk: Json<Jwk>` as text; has-many orders/authorizations/certificates), `AccountStatus` embed; `insert`, `replace` |
| `order.rs` | `OrderRow` (table `orders`; indexed `account_id`, `status`; `identifiers`/`error` JSON as text; `issuance_token` text; `replaces` holds `CertId`'s `Display` form), `OrderStatus` embed; `authorization_ids()`, `insert`, `replace` |
| `authorization.rs` | `AuthorizationRow` (table `authorizations`; indexed `account_id`, `order_id`, `status`; `#[version]`), `Identifier` embed (`kind`, `value` as text), `AuthorizationStatus` embed; `insert`, `overwrite` |
| `challenge.rs` | `ChallengeRow` (table `challenges`; indexed `authorization_id`; `position` keeps insertion order; `error` JSON as text; `#[version]`), `ChallengeStatus` embed; `new(challenge, position)`, `insert`, `overwrite` (never touches `position`) |
| `certificate.rs` | `CertificateRow` (table `certificates`; `chain: Vec<String>` of unpadded base64url DER; `#[unique] fingerprint` lowercase hex; `#[unique] cert_id: Option<String>`), `Revocation` embed; `TryFrom<&Certificate>`, `insert`, `replace` |
| `nonce.rs` | `NonceRow` (table `nonces`; key `nonce`, `expires`) |
| `codec.rs` | `Instant { seconds: i64, nanos: i32 }` embed with `timestamp(column)`, `optional_timestamp`, `parse` (from `Display` text), `fingerprint_to_hex`/`fingerprint_from_hex`. Unit tests `instants_order_like_timestamps`, `fingerprint_round_trips_through_hex` |

## For AI Agents

### Working In This Directory
- **Every change to a model or embed here (field, type, `#[column(...)]`, `#[index]`/`#[unique]`, enum variant, table name) is a schema change.** Afterwards run `../../generate-migrations.sh <name>` and commit the new files for all five databases (see `../../migrations/AGENTS.md`). Renaming a Rust field renames the column.
- Adding a column means touching, in the same file: the struct, the `From<&Domain>` / `TryFrom<Row>` conversions, `insert()` (the `toasty::create!` field list), and `replace()` or `overwrite()`. A field missing from `replace`/`overwrite` is silently never updated (that is deliberate only for `ChallengeRow::position`).
- Relation fields (`#[belongs_to]`, `#[has_many(pair = …)]`) are `Deferred<…>` and set to `Deferred::default()` in conversions; they are not columns and are not passed to `create!`.
- `#[version] version: u64` is set to `0` in conversions and assigned by Toasty on insert; don't list it in `create!` or `overwrite`.
- JSON payloads the store never queries go in `Json<T>` with `#[column(type = text)]` (never the native json type), so every feature set produces the same layout. Long strings that may exceed MySQL's default `VARCHAR(191)` (e.g. `Identifier::value`, a DNS name of up to 253 chars) need `#[column(type = text)]`; `OrderRow::issuance_token` is declared text too.
- Timestamps are `Instant` (becomes `<field>_seconds` + `<field>_nanos`), never a native timestamp type. Decode with `Instant::timestamp("<column>")` so errors name the column.
- Status enums are local `toasty::Embed` mirrors of the `a2c-proto` enums with `From` both ways; adding a variant in `a2c-proto` needs one here (an exhaustive `match` will fail to compile) and a migration (PostgreSQL stores them as `CREATE TYPE … AS ENUM`, others as a `CHECK` list).
- Open-registry values (identifier and challenge types) are stored as their wire string in a `kind` column and rebuilt with `From<String>`.
- Decode failures return `RowError::Decode` via `decode_error(column, source)` (defined in `../row.rs`), naming the column; don't `unwrap` stored data.

### Testing Requirements
- `cargo test -p a2c-store-toasty --lib` (or `bazel test //a2c-store-toasty:unit_test`) runs the `codec.rs` tests. Round-trips of every row type through a real database are in `../../tests/store.rs`; extend its fixtures and checks when adding a column.

### Common Patterns
- Rows convert from a borrowed domain object (`From<&Account>`) and into an owned one (`TryFrom<AccountRow> for Account`, `Error = RowError`). `CertificateRow` converts with `TryFrom` both ways.
- Doc comments on fields say why a column has its type or constraint (e.g. why `chain` is a list, why `cert_id` is unique); keep that up for new fields.

## Dependencies

### Internal
- `a2c-api` (domain types, IDs, `BoxError`), `a2c-proto` (status enums, `Jwk`, `Problem`, `Identifier`, `IdentifierType`, `ChallengeType`, `CertId`, `Base64Url`, `RevocationReason`, `Timestamp`)

### External
- `toasty` (`Model`, `Embed`, `Json`, `Deferred`, `create!`), `thiserror`

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
