# Experimental Rust QUIC/TLS 1.3 transport

Source: `rust/quic` (`mpcc-quic` crate).

## Design
- Quinn QUIC transport with rustls TLS 1.3 and ALPN `mpcc/0.1`.
- Server validates client certificates against configured CA roots; client validates server chain and requested DNS hostname. No insecure certificate verifier.
- Peer identity is SHA-256 of the leaf certificate returned by the established authenticated QUIC connection.
- Exact `(certificate fingerprint, action, target)` grants; no user-supplied identity accepted.
- QUIC stream carries exactly one MPCC v0.1 frame; max 1 MiB payload, header validated before allocation, 5-second handshake and IO timeouts.
- One concurrent bidirectional stream and no unidirectional streams or datagram receive buffer; 0-RTT early data disabled.
- Experimental server bind is loopback-only.
- `handle_simulated_action` validates JSON action `{"name":"inspect","target":"sim-room"}`, verifies certificate identity and exact grant, then responds with `simulated-only` on a new stream. **No actuator integration**.

## Build
```sh
cargo test --manifest-path rust/quic/Cargo.toml --all-targets
cargo clippy --manifest-path rust/quic/Cargo.toml --all-targets -- -D warnings
```

## Current admission behavior

The replay-protected QUIC handler records the authenticated peer, command ID, authorized action and target, deadline and acceptance time before replying. The metadata and replay claim share one SQLite transaction. A failed metadata write rolls back the claim and clock update. The local `ReplayLedger::accepted_command` lookup returns the accepted record after reopening the database. Older replay-only claims continue to deny duplicates and return no action metadata. Acceptance is the only lifecycle stage recorded by this handler.

The separate Python `ObservationReceiver` accepts one observation per loopback mTLS/TCP connection. Configure its grants as `{(client_certificate_sha256, stream_id): sensor_name}`. Read the latest accepted observation with `receiver.latest(peer, stream_id)`. A receiver retains sequence and timestamp checks across reconnects. Restarting it clears observation state. This endpoint sends no application acknowledgement.

## Earlier implementation and verification notes

## Verification and limitations
**The crate has been pushed but has not yet been compiled or exercised in a real QUIC handshake in this session.** The CI job is configured but its result has not been observed. Real QUIC integration tests, negative untrusted-peer/hostname/capability tests, Rust/Python transport interoperability, and replay-safe command envelopes remain outstanding. The existing SQLite replay ledger belongs to the separate Python TLS/TCP reference and is **not wired into Rust QUIC**. No physical actuation, production deployment, revocation, key rotation, hard real-time guarantees or independent safety supervisor.

## QUIC handshake acceptance tests (added 2026-11-26)

`rust/quic/tests/handshake.rs` generates disposable OpenSSL CAs and leaf certificates, then exercises Quinn loopback connections for:

1. Authorized certificate fingerprint + exact grant -> simulated MPCC response.
2. CA-trusted client without a grant -> no application response.
3. Wrong server DNS hostname -> handshake rejection.
4. Untrusted server CA -> handshake rejection.
5. Untrusted client CA -> no application response.

The `quic` CI job now runs these tests with `--nocapture`. **Compilation and runtime results have not been observed.** Local execution is blocked by absent Cargo and no access to Rust distribution servers. This gate remains open until successful CI logs are inspected; code presence is not test evidence.

## Acceptance-gate refinement

A static review found a Rust integration-test compile blocker: a local variable named `client` shadowed the `client(...)` helper function. This was corrected in commit `a604d98`. Additional negative tests now reject payload-supplied identity fields and action/target capability escalation. These are source-level fixes only; no Cargo compilation evidence is available.

**Required gate:** the `quic` GitHub Actions job must complete successfully, including actual QUIC handshake tests and Clippy. Any failures must be repaired and rerun. The QUIC server currently handles simple simulated actions only; Python SQLite replay protection has **not** been ported or integrated.

## Durable QUIC replay admission (2026-11-26)

New Rust `rust/quic/src/replay.rs` uses a bounded SQLite ledger with `BEGIN IMMEDIATE` transactions and a `(peer certificate SHA-256, command_id)` unique key. The `handle_replay_protected_action` endpoint accepts exactly:

```json
{"command_id":"cmd-1","deadline_ms":4102444800000,"action":{"name":"inspect","target":"sim-room"}}
```

The deadline is milliseconds since the Unix epoch. Caller-supplied identity fields and unknown envelope fields are rejected. TLS identity and exact capability are verified **before** a replay claim is persisted; a successful claim is committed **before** the simulated acknowledgement. The old `handle_simulated_action` path remains available for compatibility and **does not provide replay protection**. Do not expose that legacy handler as a production command interface.

Tests: `rust/quic/src/replay.rs` includes persistence, duplicate, expiry, capacity and concurrency tests; `rust/quic/tests/replay_handshake.rs` exercises duplicate rejection across reconnects and reopening the server and ledger. **All newly committed Rust tests are unverified: Cargo is unavailable in this session.** No exactly-once action guarantee, cancellation, distributed replay ledger, wall-clock rollback defense, audit log, certificate revocation, or robot safety enforcement. SQLite durability is dependent on the filesystem and its configuration; this is a local prototype only.

## Persistent clock rollback guard

The SQLite replay ledger now records a transactional `last_seen_ms` high-water mark and denies any claim whose observed wall-clock timestamp is lower than the persisted value, including after a process restart. The update is in the same transaction as the replay claim. Rust tests cover rollback before/after reopening the database and failed-transaction behavior. **These tests remain uncompiled and unexecuted locally.** Clock rollback denial may block legitimate operations until time recovers; it is not a trusted time source, and a compromised host can alter both its clock and database. The ledger removes expired claims, so command IDs may be reused after their expiry; strict permanent command-ID uniqueness is not provided. Deployment requires a defined retention policy, trusted time and database protection.

## Replay tombstone retention change

Previously expired replay claims were deleted, permitting the same `(peer, command_id)` to be claimed again with a fresh deadline. The Rust QUIC ledger now **retains all accepted IDs as durable tombstones**. It fails closed once its configured capacity is reached; automatic eviction is deliberately disabled. A production system requires a reviewed bounded-retention/epoch design and operational recovery for a full ledger, without re-enabling command-ID reuse. Tests were adjusted and extended for restart persistence, expired-ID reuse denial and independent SQLite connections.

**Verification:** source pushed, not compiled or tested with Cargo in this session. The container has no Cargo executable and cannot resolve github.com for a checkout. No CI success asserted. Existing `handle_simulated_action` remains a non-replay-protected compatibility path; it must not be deployed as an operational command handler.

## Parallel implementation checkpoint — MSP/MRP

While Rust QUIC CI is pending, independent reference modules were added: `src/physical_protocols/sensor_stream.py` validates monotonic observation sequences and timestamps, bounds payloads and tracks gaps; `src/physical_protocols/command_lifecycle.py` models a simulation-only MRP command state machine with cancellation and deadline guards. Both have Python unittest suites. Eight MSP sensor tests passed locally against reconstructed frame/observation dependencies, **not the full repository**. MRP tests and the full CI suite remain unverified in this environment. These modules are not yet integrated into the authenticated QUIC path and do not confer hardware safety.

## Authenticated reference MRP lifecycle integration

The Python loopback-only mTLS/TCP simulation endpoint now accepts an optional in-memory `lifecycle` mapping. When durable replay admission succeeds, the server records an `ACCEPTED` (not executed) `SimulatedCommand` keyed by verified client certificate SHA-256 and command ID. The integration test `test_authenticated_lifecycle_acceptance_only` checks accepted state and duplicate denial. This is a **Python TLS/TCP** integration, **not Rust QUIC**; the mapping is not persistent and has no hardware effect. Full Python CI and Rust QUIC CI are not verified. Local reconstruction of eight sensor-stream tests passed, but does not validate the entire repository.

## Opt-in non-loopback QUIC (2026-11-26)

`listen`, `client_endpoint` and `connect` remain loopback-only. Leaving the host
now requires `mpcc_quic::network`:

- `NetworkScope::allow([cidr, ...])` is an explicit allowlist of remote networks
  (loopback is always allowed). `/0`, unspecified, multicast and host-bits-set
  networks are rejected.
- `listen_scoped` binds one concrete address (never `0.0.0.0`/`::` or multicast),
  refuses a non-loopback bind with the default loopback scope, and disables
  connection migration so an admitted peer cannot move to an unchecked address.
- `admit` refuses out-of-scope peers before any TLS work and forces a QUIC Retry
  for an unvalidated non-loopback source address, so a spoofed UDP source cannot
  pass the allowlist.
- `connect_scoped` refuses a remote outside the client's scope before sending.

The allowlist is defence in depth. Authentication and authorization still come
only from mutual TLS and certificate-bound grants.

`rust/quic/tests/network_scope.rs` runs the authenticated lifecycle over the
host's real non-loopback address (with exactly one Retry observed), shows an
out-of-scope peer refused before TLS, and checks wildcard and scope-less binds
fail closed. The tests skip when the host has no non-loopback IPv4 address.
Not covered: NAT traversal, multi-homed routing, IPv6 on real interfaces, DoS
under load, or any network beyond one host.
