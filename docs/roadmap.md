# Implementation roadmap and verification ledger — 2026-11-26

**Architecture:** [ADR-0001](adr/0001-architecture.md), [ADR-0002](adr/0002-native-security-performance.md). Research: https://github.com/IbrahimHilali/model-sensor-protocol-research

| Milestone | Implementation and verification gate | Status (2026-11-26, local gate) |
|---|---|---|
| I0 | Shared MPCC/MSP/MRP architecture | Drafted |
| I1 | Python MPCC framing + loopback demo | Implemented and verified locally |
| I2 | Rust MPCC codec, golden vectors, cross-language differential suite | Implemented; golden vectors, generated frames and seeded mutation fuzzing agree Python↔Rust |
| I3 | Python incremental decoder and MSP latest-value subscription | Implemented; queue-level tests pass |
| I4 | Secure remote QUIC/TLS 1.3, authenticated peers | Implemented (quinn/rustls, mTLS, no 0-RTT, ALPN pinned). Loopback by default; opt-in non-loopback via `network::NetworkScope` (CIDR allowlist, Retry address validation, no migration), tested on a real host address |
| I5 | Unix domain sockets, optional shared memory with isolation | Unix sockets implemented in Python and Rust: kernel peer-credential UID allowlist, `unix-uid:<uid>` identity, 0600 socket, full MRP lifecycle and MSP streams, Python↔Rust interop. Shared memory not implemented |
| I6 | Capability authorization, replay/duplicate protection, key lifecycle | Certificate-bound grants, durable revocation and zero-downtime key rotation shared Python↔Rust ([key-rotation-revocation](security/key-rotation-revocation.md)), X.509 CRL checks with hot reload in both stacks, durable tombstoned replay ledger, clock-rollback guard. OCSP not implemented |
| I7 | MSP schema/time/quality and bounded end-to-end flow control | Strict observation schema, durable per-certificate sequence/timestamp high-water over mTLS and QUIC. Quality fields and flow control not implemented |
| I8 | MRP lifecycle, idempotency, deadlines and local safety supervision | Durable submit/status/cancel over mTLS and QUIC with restart recovery, shared ledger format. Software safety supervisor (latched e-stop bypassing the ledger, envelope, watchdog, interlocks, device abstraction) tested on a simulated actuator; real-hardware validation open ([checklist](safety/hardware-safety-supervisor.md)) |
| I9 | Fuzzing, fault injection, conformance, independent validation | Coverage-guided fuzzing (7 cargo-fuzz targets, 4 atheris harnesses, Hypothesis properties), corpora replayed through Python and Rust, power-loss and process-crash injection on the durable ledger ([fault injection](security/fault-injection.md)). Independent validation not done |
| I10 | Reproducible Rust/intrinsics/assembly and middleware benchmarks | Reproducible loopback suite (`scripts/bench.sh`): Rust codec, Rust QUIC, Python mTLS, durable ledger, ROS 2 bridge. Findings: codec not a bottleneck (no SIMD justified); QUIC MSP batching (38 to 12,598 observations/s) and write-only clock persistence (status read 0.9 ms to 14 µs) applied; fsync on submit and durable observations now dominates. Middleware comparisons and ARM64 not done. See [benchmarks](benchmarks/README.md) |
| I11 | Optional ROS 2 adapter and hardware-in-loop | ROS 2 bridge: verified MSP observations to topics, topic commands to authenticated MRP lifecycle with allowlist/deadline/queue bounds. Tested with mocked `rclpy`; real ROS 2 and hardware-in-loop not done. See [ROS 2 bridge](ros2-bridge.md) |

Verification: `bash scripts/release-check.sh` (all CI gates, release builds, lockfile drift, repeated network tests, power-loss injection and a short fuzzing run when nightly + cargo-fuzz are installed). Longer fuzzing: `bash scripts/fuzz.sh SECONDS`. GitHub Actions is blocked by an account billing limit, so hosted CI has not executed these gates.

## Priority order
1. Verify Rust build, CI and Python/Rust golden vectors.
2. Threat model and authenticated transport/authorization.
3. End-to-end memory bounds, subscriptions and recovery.
4. MRP safety controls and command lifecycle.
5. Fair benchmarks and optional SIMD/assembly only for proven bottlenecks.

## Limitations
Current TCP loopback examples are **not secure** and **must not control real robots**. No performance, security certification, hard real-time guarantee, or hardware validation is claimed.

## Research alignment checkpoint — 2026-11-26

Research reference: [ADR-R002](https://github.com/IbrahimHilali/model-sensor-protocol-research/blob/main/docs/architecture-decision-2026-11-26.md), [research roadmap](https://github.com/IbrahimHilali/model-sensor-protocol-research/blob/main/docs/roadmap.md). Detailed mapping: [research traceability](research-traceability.md).

- Added simulated MRP command guard: exact capability check, deadline validation, process-local deduplication, capacity fail-closed.
- Added five command-guard unit tests; **execution not verified** in this update.
- Remaining R3 gate: real authenticated QUIC/TLS transport, identity binding, revocation, replay semantics.
- Remaining R2 gate: executed Rust/Python differential tests and CI verification.
- Remaining R5 gate: durable command lifecycle, cancellation, independent hardware safety supervision.

No secure transport, real actuator control, or comparative performance improvement is claimed.

## Transport checkpoint — 2026-11-26

- Added TLS 1.3-only mutual certificate contexts and SHA-256 certificate-fingerprint capability binding (Python reference).
- Added loopback-only TLS/TCP simulated action server and identity unit tests.
- Three MPCC golden vectors matched Python encoding in a local check; full Python suite, Rust tests, actual mTLS handshake and QUIC **not verified**.
- This is **not QUIC**, does not implement key rotation/revocation, and must not control real actuators.
- Next gate: full CI and negative TLS handshake integration tests, then maintained Rust QUIC implementation with authenticated peer identity.

## mTLS integration test checkpoint — 2026-11-26

- Added five disposable-certificate end-to-end TLS/TCP handshake/authorization scenarios in `tests/test_mtls_integration.py`.
- CI Python job explicitly checks `openssl version` before unittest discovery.
- Three MPCC golden vectors independently matched Python binary packing (3/3); **not** Rust runtime interoperability.
- New mTLS tests and full CI **not independently verified passing** in this session.
- Rust QUIC/TLS 1.3 remains **not implemented**; no secure production deployment or real robot safety claimed.

## Differential conformance checkpoint — 2026-11-26

- Added Rust `mpcc-roundtrip` executable and Python differential tests with shared valid/invalid fixtures and deterministic generated frames.
- Added dedicated Rust+Python GitHub Actions interoperability job.
- Added deterministic Python parser robustness suite (roundtrip, malformed header, truncation, trailing bytes).
- **Local evidence:** three golden vectors matched Python `struct.pack` (3/3).
- **Not verified:** Rust compilation, GitHub Actions outcome, complete Python test suite, TLS integration test pass, coverage-guided fuzzing.
- **Still missing:** authenticated Rust QUIC, replay-safe durable command lifecycle, production key lifecycle, independent hardware safety, benchmarks.

## Transport completeness checkpoint — 2026-11-26

- Unix domain socket transport ([spec](spec/mpcc-unix-socket-v0.1.md)) in Python and Rust with kernel peer-credential authentication, serving the durable MRP lifecycle (submit/status/cancel, restart recovery, replay rejection) and MSP streams (durable high-water marks).
- Python↔Rust interop over one socket path and one SQLite ledger, in both directions.
- Opt-in non-loopback QUIC ([details](security/rust-quic-experimental.md#opt-in-non-loopback-quic-2026-11-26)).
- Verified locally with `bash scripts/release-check.sh`, which now also repeats the Unix socket tests.
- Not done: shared memory, per-process identity binding, multi-host or NAT testing.

## ROS 2 bridge and benchmark checkpoint — 2026-11-26

- Added `ros2_bridge` (MSP to ROS 2 topics, ROS 2 commands to the authenticated MRP lifecycle) and `lifecycle_client` (mTLS client with session rotation). `ObservationReceiver` takes an optional post-persistence listener.
- Added `scripts/bench.sh`, Rust `mpcc-bench` and `mpcc-quic-bench`, and `benchmarks/bench_python.py`; results and findings in [benchmarks/README.md](benchmarks/README.md).
- **Verified locally:** bridge tests (real mTLS endpoints, mocked `rclpy`), benchmark smoke run, full `scripts/release-check.sh`.
- **Not verified:** a real ROS 2 distribution, SROS2, hardware.
- **Resolved from measurements:** QUIC MSP streams carry up to 256 frames (ordering and replay rules unchanged); the clock high-water mark is persisted with every state change and checked in process, so reads no longer fsync.
- **Still open:** fsync per submit and per durable observation; Python mTLS one-observation-per-connection.
