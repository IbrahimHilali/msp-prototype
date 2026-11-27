# MSP acceptance gates — 2026-11-26

This document records gates, not a percentage-based release claim.

## Observed repository state
- GitHub Actions run 45889904229 concluded failure; its four jobs were reported without execution steps. This does not prove a Rust compiler, Python test, or QUIC test failure.
- Recent Rust changes add codec negative tests, durable replay recovery tests, SQLite integrity checking, fail-closed capabilities and a five-minute simulated-command deadline bound.
- The newest commits have not been demonstrated passing in a complete checkout.

## Required verification
1. Confirm GitHub Actions runner availability and inspect the job failure annotation / billing / runner configuration. Do not treat jobs without steps as code-test failures.
2. Run `bash scripts/verify-ci.sh` in a full checkout with Python, Cargo, Rust Clippy and system build tools installed.
3. Confirm negative TLS and QUIC cases: invalid peer cert, wrong hostname, wrong ALPN, unauthorized action/target, malformed frames, duplicate ID, expired deadline, clock rollback, restart replay, corrupted SQLite file.
4. Validate MSP/MRP lifecycle transitions on authenticated connections, including disconnect/reconnect and state restoration.
5. Test database backups, retention capacity, recovery, and power-loss simulation. Tombstones must not be silently evicted.
6. Independently review security and establish operational safety controls before any hardware connection.

## Release policy
No hardware control, no exactly-once execution guarantee, and no production approval until the above gates are independently verified. Simulation-only behavior remains mandatory.

## Gate status after local verification (2026-11-26 evening)
| Gate | Status |
|---|---|
| 1. Runner availability | Diagnosed: account billing block on every run. Needs the account owner. |
| 2. `verify-ci.sh` in a full checkout | Passing locally, plus `release-check.sh` (release builds, lockfile drift, 3x network repeat). |
| 3. Negative TLS and QUIC cases | Covered: invalid/untrusted client cert, wrong hostname, untrusted server CA, wrong ALPN, unauthorized action/target, malformed/oversized/trailing frames, duplicate ID, expired and over-long deadlines, clock rollback, restart replay, corrupted SQLite, revocation. |
| 4. Lifecycle on authenticated connections, reconnect and restore | Covered over mTLS (Python) and QUIC (Rust), including cross-language resume of one ledger file. |
| 5. Backups, retention, power-loss simulation | Power-loss and process-crash injection done ([fault injection](security/fault-injection.md)): every I/O cut point recovers the acknowledged state; it found and fixed a lost-acknowledgement bug (`synchronous=EXTRA`). Tombstones are never evicted and capacity fails closed. Backup/retention policy not done. |
| 6. Independent security review and operational safety controls | Not done. Requires people outside this project. |
