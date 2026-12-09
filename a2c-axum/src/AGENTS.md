# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Source of `a2c-axum`: the router, one handler per ACME resource, the `Jws` request extractor, and the code that renders `a2c-service` results as HTTP responses.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Crate docs and `router()`: the route table plus the `replay_nonce` layer and `Arc<Service>` state. Re-exports `Jws`, `JwsRejection` |
| `handlers.rs` | `replay_nonce` middleware; handlers `directory`, `new_nonce_get` (204) / `new_nonce_head` (200), `new_account`, `account`, `account_orders`, `key_change`, `new_order`, `order`, `finalize`, `authorization`, `challenge`, `certificate`, `revoke_certificate`, `renewal_info` |
| `jws.rs` | `Jws(FlattenedJws)` extractor (`FromRequest`) and `JwsRejection` (`UnsupportedMediaType` 415, `Body` with axum's status, `NotJws` 400), all rendered as `malformed` problems. Unit test `content_type` for `is_jose_json` |
| `reply.rs` | `Reply`, `Rejection` (wraps `a2c_service::Error`), `render`, `to_json`, `insert_header`; media type constants `JSON`, `PEM_CHAIN` and the `REPLAY_NONCE` header name |

## For AI Agents

### Working In This Directory
- A new handler follows the existing shape: `State(service): Shared<S, C, V>`, then `Path(id): Path<String>` wrapped into the matching `a2c_api` ID type, then `Jws(jws): Jws` last (it consumes the body, so it must be the final extractor). Call the `Service` method, `?` the error, and `render` the result.
- `challenge` is the only handler that spawns work: when `ChallengeReply::validate` is true it runs `service.validate_challenge(&id)` on `tokio::spawn` after building the reply; failures there are only logged. No other request will start that validation, so don't drop this.
- `is_jose_json` compares the media type essence case-insensitively and ignores parameters; keep the `content_type` test in sync if you change it.
- `to_json` `expect`s success on purpose (protocol types are plain data); don't turn it into a fallible path.
- New `Rejection`s created before reaching the service use `Rejection::new(ErrorType, detail, StatusCode)`, which sets `problem.status`.

### Testing Requirements
- In-crate unit tests run under `cargo test -p a2c-axum --lib` and `bazel test //a2c-axum:unit_test`. Behaviour of handlers is covered by `../tests/http.rs`.

### Common Patterns
- `Link` headers are appended (`append_header`), one per `response.links` entry, formatted `<url>;rel="rel"`; `Location` is inserted.
- The newNonce responses carry `Cache-Control: no-store` and `Link: <directory>;rel="index"`.

## Dependencies

### Internal
- `a2c_service::{Service, Response, Error}`, `a2c_api` ID types and traits, `a2c_proto::{FlattenedJws, Problem, ErrorType}`.

### External
- `axum`, `tokio`, `serde`, `serde_json`, `thiserror`, `tracing`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
