# MRP authenticated command lifecycle v0.1 (experimental, simulation only)

Implemented twice with identical semantics and one shared SQLite format:

| | Python reference | Rust |
|---|---|---|
| Ledger | `lifecycle_store.CommandLedger` | `mpcc_quic::lifecycle::CommandLedger` |
| Transport | `lifecycle_server.LifecycleServer` (mutual TLS 1.3 over TCP) | `mpcc_quic::handle_lifecycle_connection` (QUIC, TLS 1.3, mTLS) |
| MSP | `secure_observations.ObservationReceiver` + `observation_store` | `mpcc_quic::msp` + `handle_observation_connection` |

Loopback only. Never connect to actuators.

## Identity and scope
- Identity is the SHA-256 fingerprint of the verified client certificate. Payloads never carry identity.
- Every command is keyed by `(fingerprint, command_id)`. A peer can only read or cancel its own commands; another peer's command is indistinguishable from a missing one.
- `submit` requires an exact capability grant for `(fingerprint, action, target)`. `status` and `cancel` require ownership only, so a peer can still stop its own queued work.

## Wire envelopes (JSON in an MPCC `ACTION_REQUEST` frame)
| op | fields |
|---|---|
| `submit` | `op`, `command_id`, `deadline_ms`, `action: {name, target}` |
| `status` | `op`, `command_id` |
| `cancel` | `op`, `command_id` |

Unknown ops, extra or duplicate keys, non-UTF-8 encodings, non-integer or out-of-range deadlines, and identifiers over their byte limits (`command_id` 128, target 256 UTF-8 bytes) are rejected identically by both parsers (`conformance/mrp-lifecycle-v0.1-envelopes.json`). The reply is an `ACTION_RESULT` frame carrying `{"command_id", "state"}` with the request's stream ID and sequence. Up to 32 requests may share one TLS session or QUIC connection; QUIC then closes with application code 2. **Any rejection closes the session without a reply** (QUIC application code 1); the client reconnects to continue.

## Revocation
`CapabilityPolicy.revoke` / `Capabilities::revoke` and `ObservationReceiver.revoke` take effect on the next request, including on connections that are already open. A revoked certificate cannot submit, read status, cancel or publish observations. With a file-backed `CredentialStore` revocation is durable and shared by Python and Rust; commands and stream state belong to the peer's principal so they survive key rotation. See [key rotation and durable revocation](../security/key-rotation-revocation.md).

Remote peers cannot drive execution. `running`, `succeeded` and `failed` are set only by the local simulator through `CommandLedger.transition`.

## States
`accepted → running → succeeded | failed`, with `cancelled` and `expired` reachable from any non-terminal state. Terminal states never change. Transition rules come from `SimulatedCommand` in `command_lifecycle.py`.

## Durability, replay and recovery
- Replay claim and lifecycle state are one SQLite row written in one `BEGIN IMMEDIATE` transaction.
- Deadlines must be in the future and at most 300 000 ms ahead (same bound as the Rust QUIC ledger).
- Accepted IDs are retained as tombstones after expiry; capacity exhaustion fails closed rather than evicting.
- An optional per-principal quota (`peer_capacity` in Python, `with_peer_capacity` in Rust, default = capacity) bounds the tombstones one principal may hold. Set it on any shared ledger: without it one authenticated peer can fill the ledger and lock every other peer out permanently.
- A clock high-water mark rejects wall-clock rollback, including across restarts. Every request is checked against the maximum of the persisted mark and an in-process mark. The mark is persisted in the same transaction as every state change (submit, cancel, transition, expiry, restart recovery) and at open; read-only requests that change nothing (a `status` of a non-expired command) do not write to disk.
  - *Why this does not weaken rollback protection:* every persisted state was written together with a clock mark at least as new as the time it used, so after a restart the clock can never move behind any time that justified persisted state. A read-only answer depended only on state already covered by such a mark. Ledger state never moves backwards in time, so a command reported `accepted` at a later read is still `accepted` at any earlier time after the last write. Within one process, the in-process mark rejects any rollback below the newest request, read or write. Rejected requests advance neither mark.
- Every store opens SQLite with `PRAGMA synchronous=EXTRA` (verified after setting). In rollback-journal mode the default `FULL` does not fsync the directory after the journal delete that commits a transaction, so a power cut could roll back an acknowledged command, clock high-water mark or observation sequence. See [fault injection](../security/fault-injection.md).
- `PRAGMA integrity_check`, unreadable files, unknown persisted states, non-text identity fields, invalid UTF-8 and out-of-range numbers fail closed at startup with the same outcome in Python and Rust.
- On restart: `accepted` stays `accepted`; `running` becomes `failed` (outcome unknown, never reported as success); any non-terminal command past its deadline becomes `expired`.

## MSP stream recovery
Observations must have exactly `sensor` (1–128 UTF-8 bytes), `value` (finite number, not boolean), `unit` (1–32 bytes) and `timestamp_ms` (integer in `0..2^63`), with no duplicate keys. `ObservationStateStore` / `ObservationStore` persist each `(fingerprint, stream_id)` sequence and timestamp high-water mark (sequence stored as text to keep full `u64` range). `ObservationReceiver(grants, store=...)` restores it on start, so replayed sequences and timestamp regressions are rejected after a restart. An observation becomes "latest" only after its high-water mark is persisted.

## MSP over QUIC: batched streams
One QUIC stream may carry up to 256 back-to-back MPCC observation frames (`send_frames`). The connection still allows one open stream at a time, and the receiver validates and persists each frame in order with the same grant, sequence and timestamp rules. A rejected, truncated or over-long batch closes the connection; frames accepted before the failure stay accepted. A single-frame stream is a batch of one, so existing clients are unaffected. Lifecycle requests keep exactly one frame per stream.

## Not covered
OCSP, lease/heartbeat semantics, replicated ledgers, ledger retention/epochs, independent hardware safety supervision.
