# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-23 · **Updated:** 2026-12-23

## Purpose
Source of `a2c-ca-msicpr`.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | `MsicprCa`, its builder, `Credentials`, `BuildError`, the private `Login` (credentials as `sspi` takes them), the mapping of dispositions (`issuance`) and the `CaHandler` impl |
| `csr.rs` | `check`: the allowlist of what a CSR may ask for |
| `icpr.rs` | `CertServerRequest`: `submit` and `inspect` marshal its arguments, `Response::parse` reads its results |
| `chain.rs` | `certificates` takes them out of the CMS structure the CA returns, `build` puts them in order from the leaf up |
| `keytab.rs` | Finds the newest and strongest AES key of a user in a MIT keytab |
| `rpc/ndr.rs` | `Writer` and `Reader` for the NDR types needed |
| `rpc/pdu.rs` | The RPC messages: headers, security trailer, bind |
| `rpc/auth.rs` | `Authenticator`: the `sspi` security context, its KDC traffic over tokio, and message protection |
| `rpc/connection.rs` | `Connection`: bind, authentication, calls and fragments |
| `rpc/epm.rs` | `map_tcp_port`: asks the endpoint mapper |
| `rpc/error.rs` | `rpc::Error` |
| `tests.rs` | Tests of the whole handler against `FakeCa`, and of the CSR policy and the builder |

## For AI Agents

### Working In This Directory
- `rpc/` knows nothing of ICPR or certificates. It speaks little-endian NDR 2.0 with one call at a time, which is all that is needed; it is no general RPC client.
- NTLM is RPC provider 10 and ends with an `rpc_auth_3`; Kerberos goes through SPNEGO, provider 9, and `alter_context`. Header signing is used if the server agrees to it.
- Lengths from the network are checked (`Reader`, `Pdu::from_bytes`, `MAX_RESPONSE`, `MAX_KDC_RESPONSE`): no indexing or allocation by an unchecked length.
- The `#[cfg(test)]` re-exports in `rpc/mod.rs` are for the server side in `tests.rs`.
- In `tests.rs`, `FakeCa::start(replies)` answers one call per `Reply` and records the arguments; `Results` builds what the CA returns.

### Testing Requirements
- See `../AGENTS.md`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
