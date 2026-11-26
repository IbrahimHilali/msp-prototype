# MRP authenticated command lifecycle v0.1 (experimental, simulation only)

Implemented by `src/physical_protocols/lifecycle_store.py` (durable state) and
`src/physical_protocols/lifecycle_server.py` (loopback mutual TLS 1.3 over TCP).
Not QUIC. Never connect to actuators.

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

Unknown ops or extra fields are rejected. The reply is an `ACTION_RESULT` frame carrying `{"command_id", "state"}` with the request's stream ID and sequence. Up to 32 requests may share one TLS session. **Any rejection closes the session without a reply**; the client reconnects to continue.

Remote peers cannot drive execution. `running`, `succeeded` and `failed` are set only by the local simulator through `CommandLedger.transition`.

## States
`accepted → running → succeeded | failed`, with `cancelled` and `expired` reachable from any non-terminal state. Terminal states never change. Transition rules come from `SimulatedCommand` in `command_lifecycle.py`.

## Durability, replay and recovery
- Replay claim and lifecycle state are one SQLite row written in one `BEGIN IMMEDIATE` transaction.
- Deadlines must be in the future and at most 300 000 ms ahead (same bound as the Rust QUIC ledger).
- Accepted IDs are retained as tombstones after expiry; capacity exhaustion fails closed rather than evicting.
- A persisted clock high-water mark rejects wall-clock rollback, including across restarts.
- `PRAGMA integrity_check`, unreadable files and unknown persisted states fail closed at startup.
- On restart: `accepted` stays `accepted`; `running` becomes `failed` (outcome unknown, never reported as success); any non-terminal command past its deadline becomes `expired`.

## MSP stream recovery
`ObservationStateStore` persists each `(fingerprint, stream_id)` sequence and timestamp high-water mark (sequence stored as text to keep full `u64` range). `ObservationReceiver(grants, store=...)` restores it on start, so replayed sequences and timestamp regressions are rejected after a restart. An observation becomes "latest" only after its high-water mark is persisted.

## Not covered
QUIC transport for this lifecycle (the Rust QUIC path still admits only), revocation and key rotation, lease/heartbeat semantics, replicated ledgers, ledger retention/epochs, independent hardware safety supervision.
