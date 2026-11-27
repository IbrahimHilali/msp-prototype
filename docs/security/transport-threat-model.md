# Transport, identity and command threat model — v0.2

**Status (2026-11-27):** implemented in simulation only, loopback by default. Internal review done ([research: security review 2026-11-27](https://github.com/IbrahimHilali/model-sensor-protocol-research/blob/main/docs/security/internal-security-review-2026-11-27.md)); **no independent review yet**. Never connect any endpoint to real actuators.

## Assets
1. Command authority: who may cause `inspect`/`stop` on which target.
2. Command ledger integrity: command IDs are never accepted twice, states never move backwards, the clock mark never moves backwards.
3. Sensor truth: an observation accepted as "latest" came from the granted publisher, in order, and was persisted first.
4. Credential state: revocations and rotations, once acknowledged, hold across restarts and power loss.
5. Availability of the `stop` path for legitimate principals.

## Trust boundaries
```
untrusted network ─► QUIC/TLS 1.3 or TLS/TCP (mTLS, ALPN mpcc/0.1, no 0-RTT)
local processes   ─► Unix socket (0600, SO_PEERCRED UID allowlist)
ROS 2 graph       ─► ros2_bridge (unauthenticated without SROS2) ─► mTLS client
                      │
                      ▼
          identity (cert SHA-256 or unix-uid:N) ─► credential store (principal, revocation)
                      │
                      ▼
          capability grants (principal, action, target) ─► command ledger / MSP store (SQLite, synchronous=EXTRA)
                      │
                      ▼
          simulator (no hardware) — safety supervisor proposed separately
```
Trusted: the host OS and kernel, the SQLite files and their directory, the operator running the credential CLI, the CA private key, the system clock (see residual risks).

## Threats and controls
| # | Threat | Control | Status |
|---|---|---|---|
| T1 | Impersonated peer | mTLS with pinned CA; identity is the SHA-256 of the verified leaf, never a payload field; UDS identity from `SO_PEERCRED` | Implemented, negative tests (rogue CA, wrong ALPN, no client cert) |
| T2 | Compromised or retired key keeps working | Durable revocation checked on every request (also on open sessions), principal revocation across rotated keys, CRL at handshake, retirement after rotation grace | Implemented; OCSP and CRL distribution not |
| T3 | Unauthorized action or sensor | Default-deny exact grants on principal; one sensor per (principal, stream) | Implemented |
| T4 | Replayed or duplicated command | Durable (principal, command ID) tombstones, deadline ≤ 5 min, atomic claim + state | Implemented, Python↔Rust differential |
| T5 | Clock rollback revives IDs or keys | Persisted and in-process clock high-water marks in ledger and credential store | Implemented; forward jumps are a residual risk |
| T6 | Power loss loses acknowledged writes | `synchronous=EXTRA` on every store (incl. credential store since 2026-11-27), power-loss simulator | Implemented |
| T7 | Malformed or ambiguous input | Strict MPCC header, size caps, strict JSON (UTF-8, unique keys, exact fields, finite numbers), same acceptance in Python and Rust | Implemented, coverage-guided fuzzing + differential |
| T8 | Resource exhaustion | Per-connection request/observation caps, one stream at a time, whole-frame read deadline, bounded ledger with optional per-principal quota, bridge queue bounds | Partly: no global connection limit or per-principal rate limit |
| T9 | Network exposure | Loopback-only by default; non-loopback QUIC needs an explicit CIDR allowlist, Retry validation, no migration | Implemented |
| T10 | Local socket hijack | 0600 socket in an owner-only directory, refuses to replace non-socket files, removes only its own inode | Implemented (immediate parent directory only) |
| T11 | ROS 2 graph confused deputy | Bridge allowlist, status/cancel only for its own submissions, `stop` not cancellable by default, re-serialized envelopes | Implemented; SROS2 required for any shared graph |
| T12 | Unsafe physical motion | Independent safety supervisor and hardware E-stop | Not part of this transport; see safety work |

## Residual risks (accepted for simulation, must be closed before hardware)
- **Trusted time.** A forward clock jump on the server raises the ledger and credential clock marks; the ledger then refuses every request until real time catches up, and a rotation done under a far-future clock keeps the old key valid until that time plus grace.
- **No global admission control.** Connection count, handshake rate and per-principal request rate are not limited by the library; the caller's accept loop must do it.
- **Tombstones never expire.** Ledger retention/epochs are not designed; the per-principal quota only isolates principals from each other.
- **ROS 2 without SROS2** gives every node on the graph the bridge certificate's authority.
- **Socket directory ancestors** are not checked; place sockets under a directory tree writable only by the service user.

## Acceptance tests
Each control above has tests under `tests/` and `rust/quic/tests/`; run `bash scripts/verify-ci.sh` (CI gates) or `bash scripts/release-check.sh` (plus repeats, fault injection, fuzzing).
