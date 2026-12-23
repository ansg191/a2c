# a2c-ca-msicpr

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-23 · **Updated:** 2026-12-23

## Purpose
A `CaHandler` (`MsicprCa`) that has certificates issued by Active Directory Certificate Services (AD CS) over MS-ICPR, the `ICertPassage` RPC interface. It is the `[ca] type = "msicpr"` backend of the binary (`a2c/src/server/ca.rs`). The crate has its own small DCE/RPC client (TCP only) on top of the `sspi` crate, which does Kerberos and NTLM.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Deps: `a2c-api`, `a2c-proto`, `sspi` (no default features: no TLS and no HTTP client), `picky-krb` (only `CipherSuite`), `thiserror`, `tokio`, `tracing`, `x509-parser`. Dev-deps add `rcgen` |
| `BUILD.bazel` | `rust_library` `a2c-ca-msicpr` and `rust_test` `unit_test` |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | `MsicprCa`, the CSR policy, the ICPR call, keytabs, chains and the RPC client (see `src/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Public API: `MsicprCa::builder(host, ca_name, template, credentials) -> MsicprCaBuilder` with `chain`, `timeout` (default 30 s) and `endpoint_mapper_port` (test setups); `build() -> Result<MsicprCa, BuildError>`, which contacts nobody. `Credentials::{Kerberos, Ntlm}`, `KerberosSecret::{Password, Keytab}`, `KeytabError`.
- Transport: the endpoint mapper on port 135, then the CA's dynamic TCP port. The named pipe (`\pipe\cert` over SMB, port 445) is not supported. Every call opens a connection of its own.
- **The CSR policy (`src/csr.rs`) is a security boundary.** Unlike `LocalCa`, the CA gets the client's CSR as it is, and AD CS honours Microsoft extensions and attributes in it (template, subject alternative names, application policies as in CVE-2024-49019, account SID). The server core only compares the DNS and IP names. So `csr::check` is an allowlist; do not turn it into a denylist, and think about what AD CS does with anything you add.
- Error split: what the client can be blamed for, and denials by the CA, are `CaError::Rejected`; everything else (network, authentication, unknown dispositions such as a missing template) is `CaError::Failed`, so orders stay retryable. The CA's own messages name templates and accounts, so they go to the log or into `Failed`, never into a `Problem`.
- Orders with `notBefore`/`notAfter` are refused: the CA decides on the validity (RFC 8555 Section 7.4 wants an error over a silent change).
- `revoke` always fails: MS-ICPR has no revocation call. (That would be MS-CSRA, over DCOM.)
- Kerberos never falls back to NTLM. Responses must be encrypted (packet privacy); an unprotected one is an error.
- `Debug` of `Credentials` and `MsicprCa` leaves out passwords and keys; keep it that way.

### Testing Requirements
- Cargo: `cargo test -p a2c-ca-msicpr`. Bazel: `bazel test //a2c-ca-msicpr:unit_test`.
- Tests are hermetic: `src/tests.rs` has a fake CA on loopback (endpoint mapper plus `ICertPassage`), with the server side of NTLM from `sspi`. There is no KDC in them, so **Kerberos is only covered as far as the settings go**. After changing `src/rpc/auth.rs` or upgrading `sspi`, try both logins against a real domain controller; Samba's works for everything but the ICPR call itself.
- The ICPR arguments and results in `src/icpr.rs`'s tests were checked against impacket.

## Dependencies

### Internal
- `a2c-api` (`CaHandler`, `CaError`, `Issuance`, `IssuanceRequest`), `a2c-proto` (`Problem`, `ErrorType`, `RevocationReason`).

### External
- `sspi` 0.24, `picky-krb`, `x509-parser` (CSRs, chains, CMS), `tokio` (`net`, `io-util`, `time`), `tracing`, `thiserror`; `rcgen` in tests.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
