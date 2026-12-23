# config

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The configuration file model. It parses the TOML text into a `toml::Table`, applies the `A2C_` env overlay (`crate::env::overlay`), deserializes into `ServerConfig`, then runs the checks serde cannot express. It also turns the config into the settings of each part (`service_config`, `base_path`).

## Key Files
| File | Description |
|------|-------------|
| `mod.rs` | `ServerConfig` (`listen`, `housekeeping_interval`, `service`, `database`, `ca`, `challenges`), defaults `DEFAULT_LISTEN` (127.0.0.1:8080) and `DEFAULT_HOUSEKEEPING_INTERVAL` (1h). `load(path, vars)` reads the file and `warn!`s ignored vars; `parse(text, vars)` returns `(config, ignored)`. `validate` covers base URL rules, `check_database_url` against `DATABASE_SCHEMES` (cfg-gated by feature), at least one challenge enabled, the login of an `msicpr` CA (`check_msicpr_login`), and a non-zero interval. Also `base_path()` and `service_config()` |
| `defs.rs` | The tables: `ServiceConfig`, `DatabaseConfig`, `CaConfig` (+ `CA_TYPES`, hand-written `Deserialize`, `nested_error`), `LocalCaConfig`, `MsicprCaConfig` (hand-written `Debug` without the password), `MsicprAuth`, `ChallengesConfig`, `Http01Config`, `Dns01Config`. Challenge `enabled` defaults to `true` via `fn yes` |
| `error.rs` | `ConfigError`: `Read { path, source }`, `Parse { path, source: toml::de::Error }`, `Invalid { key: &'static str, reason }`, `Env { var, reason }` |
| `tests.rs` | Unit tests (`#[cfg(test)] mod tests;` in `mod.rs`). Fixtures `MINIMAL`, `full(ca)` and `full_cas()`; helpers `parse`, `parse_with`, `with(section, line)`, `chain` (error + sources as `main` prints them) |

## For AI Agents

### Working In This Directory
- `example_config_parses` does `include_str!("../../config.example.toml")` and asserts specific values (base URL, lifetimes, listen, interval, DB URL, CA paths, validity 90d, backdate 1h, http01 port 80, no dns01 `name_servers`). `msicpr_example_parses` uncomments and parses the `msicpr` table of the same file. Any edit to `config.example.toml` must keep it valid and keep these assertions true, or the test must change with it. Bazel needs the file in `:unit_test`'s `compile_data` (already there).
- Every struct uses `#[serde(deny_unknown_fields)]` and derives `Serialize`. `Serialize` is not used at runtime; `keys_match_the_dto` needs it to enumerate leaf keys. Keep `skip_serializing_if = "Option::is_none"` on optional fields, because TOML cannot represent `None`.
- `CaConfig` derives `Serialize` with `#[serde(tag = "type", rename_all = "kebab-case")]`, but `Deserialize` is hand-written. serde's internally tagged deserialization buffers the input and loses the key path in errors. The manual impl removes `type` from the table, dispatches on it, and uses `nested_error` to prefix the inner key (output like `` `validity`: invalid value … in `ca` ``). When you add a CA type, add the name to `CA_TYPES` (used in the "expected one of" message) and a match arm. See `../../AGENTS.md` for the full checklist.
- `nested_error` relies on `toml::de::Error`'s `Display` ending with a line `` in `key` ``. If a `toml` upgrade changes that format, `ca_validity_error_names_key` will catch it.
- `base_path()` is called both in `validate` and in `Server::start`. It returns the path without a trailing `/` (empty for root). Rejected paths contain `{`, `}`, `*` (axum route syntax) or `%`. `service_config()` also trims the trailing `/` from `base_url`.
- `check_database_url` must not include the URL in its error, because it may contain a password (`database_scheme_rules` asserts this).
- `ConfigError::Invalid.key` is `&'static str`: use the dotted path as written in the file.

### Testing Requirements
- `cargo test -p a2c --lib config::` or `bazel test //a2c:unit_test`.
- When adding a field, set it in `full()` or `full_cas()` (to a non-default value) so `keys_match_the_dto` checks its `env::KEYS` entry and `Kind`. Use `with(section, line)` or `parse_with(MINIMAL, &[("A2C_…", …)])` for single-key cases.
- Assert error text through `chain(&error)`, which matches what the binary prints.

### Common Patterns
- Durations: `Option<Duration>` + `#[serde(default, with = "humantime_serde", skip_serializing_if = "Option::is_none")]`. Required/defaulted top-level durations use `with = "humantime_serde"` plus a `default = "fn"`.
- Optional settings stay `None` in config and are applied onto library defaults (`a2c_service::Config::new`, the validator/CA builders) only when set.

## Dependencies

### Internal
- `a2c_service::Config` (target of `service_config`); `crate::env` (overlay, and `KEYS`/`Kind` in tests).

### External
- `toml`, `serde`, `humantime-serde`, `axum::http::Uri` (base URL parsing), `thiserror`, `tracing`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
