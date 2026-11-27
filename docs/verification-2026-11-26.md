# Local TLS smoke verification — 2026-11-26

## Scope
A local reconstruction of the Python MPCC/TLS reference components was exercised using Python 3.13.5, OpenSSL and disposable CA/server/client certificates. This was **not** a full checkout of the GitHub repository, and was **not** a run of the committed unittest suite.

## Observed
- Valid client certificate and matching fingerprint capability: returned `simulated-only`.
- CA-trusted client without capability: connection closed without MPCC result (`IncompleteReadError`).
- Incorrect server hostname: `SSLCertVerificationError`.
- Untrusted server CA: `SSLCertVerificationError`.
- Untrusted client certificate: connection closed without MPCC result (`IncompleteReadError`).

The smoke test exposed an uncaught handler exception for denied capabilities. `secure_server.py` was updated to catch expected authorization/protocol/connection errors and close the connection without a response. The **updated source was not rerun** in the smoke test.

## Not verified
- Rust compilation, cross-language differential CI, full Python unittest suite, committed mTLS integration suite, Rust QUIC, certificate revocation/rotation, resource exhaustion, hardware safety.
- No security certification or production-readiness claim is made.

## Next gate
Run GitHub Actions on the updated commit, fix any failures, then implement authenticated QUIC with mature Rust dependencies and explicit certificate identity binding.

## Subsequent replay gate checkpoint

- Added `tests/test_mtls_replay_integration.py` for real TLS simulated command admission, duplicate/expired/unauthorized rejection and restart persistence.
- Added explicit `cargo --version` check to the dedicated differential interoperability CI job.
- A local reconstruction of the SQLite replay ledger was exercised with Python: duplicate rejection, restart persistence, per-peer namespace, bounded capacity and expiry cleanup **passed**. This is not the full committed test suite.
- The new end-to-end integration test and Rust CI remain **unverified**. The GitHub connector workflow-run lookup for a prior commit returned no runs; that endpoint filters to pull-request-triggered runs and cannot establish the status of push-triggered CI.
- QUIC/TLS 1.3 transport remains **not implemented**.

## Full local CI gate and lifecycle checkpoint — 2026-11-26 (evening)

- **GitHub Actions has never executed this code.** Every run since run 1 shows the annotation "The job was not started because recent account payments have failed or your spending limit needs to be increased." This is an account billing block, not a test failure.
- `bash scripts/verify-ci.sh` was run in a full checkout (Python 3.13, Rust 1.97, OpenSSL). It found one real failure and two lint failures, now fixed:
  - `rust/quic/tests/replay_handshake.rs` used a 2100-01-01 deadline that the five-minute command lifetime bound rejects. It now uses a fresh in-window deadline.
  - Clippy `assertions_on_constants` (QUIC) and `manual_is_multiple_of` (core). Core Clippy is now a CI gate.
- After the fixes, all gates passed locally: 99 Python tests, Rust core, 3 differential tests, 24 QUIC tests, Clippy on both crates.
- Added the durable authenticated MRP lifecycle and MSP high-water persistence described in [mrp-lifecycle-v0.1](spec/mrp-lifecycle-v0.1.md), with 8 real-mTLS reconnect/restart tests and 20 unit tests.
- The Python replay ledger now retains expired IDs as tombstones, matching the Rust ledger.

## Release gate checkpoint — 2026-11-26 (late evening)

`bash scripts/release-check.sh 3` passed locally (Python 3.13, Rust 1.97, OpenSSL 3):
- 113 Python tests, including cross-language differential suites.
- 60 Rust tests (10 core, 50 QUIC: unit, QUIC lifecycle, QUIC MSP, negative transport, replay).
- Clippy `-D warnings` on both crates, release builds, unchanged lockfiles, QUIC and mTLS network tests repeated 3 times without failure.
- Seeded mutation fuzzing: 12 000 inputs per run across codec, envelopes and observations. A further 600 000 inputs across extra seeds also agreed between Python and Rust.

Found and fixed during this work: the QUIC test deadline regression, two Clippy failures, expired command-ID reuse in the Python ledger, a lost final reply at the QUIC request bound, and parser divergences (duplicate keys, UTF-16/BOM payloads, code-point vs byte length limits, loose observation types).

The `ssl.SSLCertVerificationError` traceback printed during the Python suite is logged by asyncio for the intentional untrusted-CA test; it is not a failure.

## Fuzzing and fault-injection checkpoint — 2026-11-26 (night)

`FUZZ_SECONDS=20 bash scripts/release-check.sh 2` passed locally (Python 3.13, Rust 1.97 stable, nightly for cargo-fuzz):
- 126 Python tests, including process-crash injection (killed before every SQL statement of three workloads, reopened by Python and Rust), Hypothesis properties, coverage-corpus differential replay and damaged-state differential tests.
- New `rust/fuzz` crate: 7 corpus-replay tests and 4 power-loss tests (every I/O cut point of the ledger workload, random workloads and cuts, replay ledger and MSP store, and a check that the simulator catches `synchronous=FULL`).
- Short cargo-fuzz (7 targets) and atheris (4 harnesses) run, no findings. Longer earlier runs: about 60 million cargo-fuzz and 100 million atheris executions.

Found and fixed: acknowledged transactions could be rolled back by a power cut in every SQLite store (now `synchronous=EXTRA`), a `UnicodeDecodeError` crash on damaged ledger files, and Python stores accepting persisted values that Rust rejects. Details: [fault injection](security/fault-injection.md).
