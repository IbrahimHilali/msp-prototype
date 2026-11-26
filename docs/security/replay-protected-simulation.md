# Certificate-bound simulated command admission (experimental)

## Components
- `replay_store.py`: SQLite replay ledger keyed by certificate identity and command ID; transactional insertion; bounded capacity; expired claims purged.
- `secure_commands.py`: JSON envelope validation, peer certificate fingerprint binding, exact capability authorization, deadline and replay checks.
- `secure_server.py`: optional `replay=ReplayLedger(...)` argument to `serve`; existing legacy action path remains for compatibility.

## Envelope example
```json
{"command_id":"test-123","deadline_ms":1800000000000,"action":{"name":"inspect","target":"sim-room"}}
```
The `deadline_ms` value is an example only and may already be expired. Identity is not accepted from the payload.

## Safety and failure semantics
Claims are recorded **before** returning a simulated acknowledgement. If a process crashes after claiming, retry is rejected; the caller cannot infer whether a real-world action occurred. This implementation never invokes hardware. The ledger is local SQLite, not a replicated consensus service. Clock synchronization, revocation, cancellation, policy rotation, ledger corruption handling, audit integrity and independent robot safety supervision remain unimplemented.

Do not expose to untrusted networks or connect to actuators. Use a maintained TLS/QUIC stack and independently reviewed command semantics before production deployment.

## Verification
Unit tests were committed for persistence, duplicate detection, capacity, expiry, fingerprint binding and malformed envelopes. **Their passing status has not been verified in a complete repository checkout.** Authenticated QUIC remains unimplemented.
