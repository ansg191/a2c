# a2c-axum

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The axum HTTP front end for `a2c-service`. Its one public function, `router`, turns an `Arc<Service<S, C, V>>` into an `axum::Router` that serves every ACME resource, and does the HTTP-level parts of RFC 8555 the service leaves to its embedder: requiring `application/jose+json` flattened-JWS POST bodies, adding a `Replay-Nonce` to every POST response (errors included), rendering bodies with the right media type, translating `a2c_service::Response` metadata into `Location`, `Link` and `Retry-After` headers, and spawning challenge validation onto a Tokio task. It has no business logic: each handler is a thin wrapper around the `Service` method of the same name.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Crate manifest. `axum` with `default-features = false`, `tokio` with only `rt`. Dev-deps pull in `a2c-ca-local`, `a2c-store-toasty`, `aws-lc-rs`, `rcgen`, `tower`, `http-body-util` for the HTTP test |
| `BUILD.bazel` | `rust_library` `a2c-axum`, `rust_test` `unit_test` (in-crate tests) and `rust_test` `http_test` (`tests/http.rs`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | Router, handlers, JWS extractor, response rendering (see `src/AGENTS.md`) |
| `tests/` | End-to-end HTTP test against a real store and local CA (see `tests/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Public API is only `router`, `Jws` and `JwsRejection` (re-exported from the private `jws` module). Keep `handlers` and `reply` private.
- Route paths in `router` (`src/lib.rs`) must match the URLs `a2c-service` hands out (`a2c-service/src/urls.rs`, and the route table in `a2c-service/src/lib.rs` docs). The paths are relative; when the service's `base_url` has a path, the embedder nests the router (`Router::new().nest("/acme2", router(service))`). Adding a resource means: a `Service` method, a `Urls` method, a handler in `src/handlers.rs`, and a `.route(...)` in `src/lib.rs`.
- `router` and `handlers::challenge` require `S/C/V: 'static` because validation runs on `tokio::spawn`. The router must therefore be served from inside a Tokio runtime.
- The `replay_nonce` middleware wraps the whole router, so even extractor rejections (bad media type, non-JWS body) get a nonce. It adds one only to POST responses that lack one; `new-nonce` handlers set their own. If nonce issuance fails, the response goes out without one (logged at error level), not as an error.
- `Service::housekeeping` is not called here; the binary runs it on a timer.
- Errors: a `Rejection` with a 5xx status logs at `error` (with `error.source`), otherwise at `debug`. Header values from the service that aren't valid `HeaderValue`s are dropped with a `warn`, never a failed response.

### Testing Requirements
- Cargo: `cargo test -p a2c-axum` (runs the `jws.rs` unit test and `tests/http.rs`).
- Bazel: `bazel test //a2c-axum:unit_test //a2c-axum:http_test` (or `//a2c-axum/...`).
- A new file under `tests/` needs its own `rust_test` target in `BUILD.bazel` (with `srcs`, `crate_root`, and `deps = [":a2c-axum"] + all_crate_deps(normal = True, normal_dev = True)`), like `http_test`.
- A new dev-dependency goes in `Cargo.toml` `[dev-dependencies]`; Bazel picks it up through `all_crate_deps(normal_dev = True)` after `Cargo.lock` updates.

### Common Patterns
- Handlers return `Reply` (`Result<axum::response::Response, Rejection>`) and use `?` on `a2c_service::Error`, which converts to `Rejection` and renders as `application/problem+json` with the problem's status and optional `Location`.
- Success bodies go through `render(&response, content_type, body)`: JSON via `to_json`, certificates as raw PEM with `application/pem-certificate-chain`, revocation with no content type and an empty body.
- `Retry-After` is in whole seconds, rounded up.
- Generic bounds sit in `where` clauses on every handler.

## Dependencies

### Internal
- `a2c-service` (`Service`, `Response`, `Error`, `ChallengeReply`), `a2c-api` (traits and ID newtypes `AccountId`, `OrderId`, ...), `a2c-proto` (`FlattenedJws`, `Problem`, `ErrorType`).
- Dev only: `a2c-ca-local` (`LocalCa`), `a2c-store-toasty` (`ToastyStore` on `sqlite::memory:`).

### External
- `axum` 0.8 (routing, extractors, `middleware::from_fn_with_state`), `tokio` (spawn), `serde`/`serde_json`, `thiserror`, `tracing`.
- Dev: `tower` (`ServiceExt::oneshot`), `http-body-util`, `aws-lc-rs` (ES256 client key), `rcgen` (CA and CSR), `rustls-pki-types`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
