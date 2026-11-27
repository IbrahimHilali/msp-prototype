# Fuzzing and fault injection (2026-11-26)

Simulation-only components. Nothing here makes the stack safe to connect to actuators.

## What runs where

| Layer | Tool | Location | Runs in |
|---|---|---|---|
| MPCC frame codec, MRP envelope parser, MSP observation parser | cargo-fuzz (libFuzzer, coverage-guided) | `rust/fuzz/fuzz_targets/{frame,envelope,observation}.rs` | `scripts/fuzz.sh` (nightly) |
| MSP sensor stream state machine vs. a reference model | cargo-fuzz | `sensor_stream.rs` | nightly |
| Durable MRP ledger vs. an independent spec model (restarts, clock rollback, capacity, peers) | cargo-fuzz | `ledger_ops.rs` | nightly |
| Arbitrary bytes as a ledger database file | cargo-fuzz, atheris | `ledger_file.rs`, `fuzz/python/fuzz_ledger_file.py` | nightly / atheris |
| Power loss at any I/O point, with lost, reordered and torn writes | cargo-fuzz + deterministic test | `power_loss.rs`, `rust/fuzz/tests/power_loss.rs` | nightly / **stable `cargo test`** |
| Process crash before every SQL statement, reopen with Python and Rust | unittest | `tests/test_crash_recovery.py` | **stable** |
| Python codec, envelope, observation, ledger file | atheris (coverage-guided) | `fuzz/python/fuzz_*.py` | `scripts/fuzz.sh` |
| Python properties | Hypothesis | `tests/test_python_fuzz_oracles.py` | **stable** (`pip install -e '.[test]'`) |
| Corrupted persisted values (wrong type, invalid UTF-8, non-ASCII digits, out of range) | Python/Rust differential | `tests/test_python_fuzz_oracles.py` | **stable** |
| Coverage corpora through both implementations | Python/Rust differential | `tests/test_differential_fuzz.py::test_coverage_corpus_*` | **stable** |

The oracles live in `rust/fuzz/src/lib.rs` and `fuzz/python/oracles.py`. Every corpus input and every regression in `rust/fuzz/regressions/` and `fuzz/python/regressions/` is replayed by `rust/fuzz/tests/corpus_replay.rs` and `tests/test_python_fuzz_oracles.py`, so the stable suites keep every finding fixed without nightly Rust.

## Power-loss model

`rust/fuzz/src/simvfs.rs` is an in-memory SQLite VFS that logs every write, truncate, sync and delete. A run can be cut before any logged event; the surviving image is then built as:

- Writes and truncates are durable only after a later `xSync` of the same file. Unsynced ones survive in any subset, and each can be torn at 512-byte sectors.
- Creating and deleting files are directory operations. They become durable when the file is synced or when SQLite asks for a directory sync (`syncDir`). Otherwise they survive as an in-order prefix, as on a journaling file system.

For each cut, `crashcheck.rs` checks that the image opens, that its rows and clock equal the committed state after the last acknowledged operation or after the one in flight, and that `CommandLedger::open` applies exactly the documented recovery (`running` to `failed`, overdue to `expired`, nothing else). The scripted workload is cut at every event with 8 outcomes per cut; 40 random workloads are cut at 25 random points each. `replay_ledger_and_observation_store_survive_every_cut` does the same for the QUIC replay ledger (every acknowledged command ID must still be refused) and the MSP store (the high-water mark must be the last acknowledged sequence or the one in flight).

The model assumes the storage honours fsync and does not corrupt synced data. It does not model a lying disk cache, bit rot or a file system that reorders metadata operations.

## Findings fixed

1. **A power cut could roll back an acknowledged command (Rust and Python).** All stores used SQLite's default `synchronous=FULL` in rollback-journal mode. A transaction commits by deleting the journal, and `FULL` does not fsync the directory afterwards. If power fails after the reply is sent but before the directory entry reaches disk, the journal comes back as "hot" and SQLite rolls back the acknowledged transaction. The injector reproduced it: a recovered ledger lost a `running` to `failed` recovery and moved the clock high-water mark back from 1103688 to 1079760 ms. That re-opens clock rollback, lets a consumed command ID be reused (reproduced on the QUIC replay ledger: `id-1` accepted again after a cut) and lets an accepted observation sequence be replayed. Fix: every store sets and verifies `PRAGMA synchronous=EXTRA` (`rust/quic/src/storage.rs`, `src/physical_protocols/storage.py`). `simulator_detects_unsynced_journal_delete` shows the simulator catches `FULL` and passes `EXTRA`.
2. **Damaged ledger file crashed Python with `UnicodeDecodeError` (atheris).** A corrupted file can make SQLite report an error message that is not UTF-8, which escaped as `UnicodeDecodeError` instead of `LedgerCorrupted`. Both Python stores now map it to their corruption error.
3. **Python accepted persisted values Rust rejects (differential).** The Python MSP store accepted `str.isdigit()` sequences such as Arabic-Indic digits (and crashed on `"²"`), sequences beyond `u64`, negative or non-integer timestamps and counters, and raised raw `sqlite3.OperationalError` on invalid UTF-8. The Python ledger accepted non-text `peer`/`command_id`/`action`/`target`. Both now fail closed exactly like Rust.

No crash or invariant violation was found in the frame codec, envelope parser, observation parser or sensor stream after about 60 million cargo-fuzz and 100 million atheris executions.

## Oracle strength

Mutation checks during development: allowing `accepted -> succeeded` in the Rust transition table is caught by the `ledger_ops` corpus, and reverting to `synchronous=FULL` is caught by the `power_loss` corpus and regression input.

## Running

```bash
bash scripts/fuzz.sh 300                 # 5 minutes per target, Rust + Python
bash scripts/fuzz.sh 60 power_loss       # one target
FUZZ_GROW_CORPUS=1 bash scripts/fuzz.sh 600 && (cd rust && cargo +nightly fuzz cmin --fuzz-dir fuzz envelope)
FUZZ_SECONDS=20 bash scripts/release-check.sh
```

## Not covered

Fuzzing through live TLS/QUIC sessions, multi-process concurrent writers under power loss, real hardware power cuts, and independent review.
