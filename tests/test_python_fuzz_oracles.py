"""Stable replay of fuzz findings, property-based tests, and Python/Rust
differential checks on corrupted persisted state.

* Every input in ``rust/fuzz/corpus`` (grown by coverage-guided cargo-fuzz)
  and every crash in ``fuzz/python/regressions`` (found by atheris) is
  replayed through the Python oracles in ``fuzz/python/oracles.py``.
* Hypothesis properties run when ``hypothesis`` is installed
  (``pip install -e .[test]``); they are skipped otherwise.
* Damaged SQLite values (wrong type, invalid UTF-8, non-ASCII digits,
  out-of-range numbers) must make Python and Rust fail closed identically.
"""
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fuzz/python"))
import oracles  # noqa: E402

from physical_protocols.core import Frame, decode, encode  # noqa: E402
from physical_protocols.lifecycle_store import CommandLedger, LedgerCorrupted, LifecycleRejected  # noqa: E402
from physical_protocols.observation_store import ObservationStateStore, ObservationStoreCorrupted  # noqa: E402

try:
    from hypothesis import given, settings, strategies as st
except ImportError:  # pragma: no cover - optional dependency
    given = None

TARGETS = {"frame": oracles.check_frame, "envelope": oracles.check_envelope,
           "observation": oracles.check_observation, "ledger_file": oracles.check_ledger_file}


def inputs(target):
    for base in (ROOT / "rust/fuzz/corpus", ROOT / "fuzz/python/regressions"):
        directory = base / target
        if directory.is_dir():
            for path in sorted(directory.iterdir()):
                yield path


class CorpusReplayTests(unittest.TestCase):
    def test_every_corpus_and_regression_input_satisfies_python_oracles(self):
        for target, check in TARGETS.items():
            paths = list(inputs(target))
            self.assertTrue(paths, target)
            for path in paths:
                with self.subTest(target=target, input=path.name):
                    check(path.read_bytes())


@unittest.skipIf(given is None, "hypothesis not installed")
class PropertyTests(unittest.TestCase):
    if given is not None:
        @settings(max_examples=400, deadline=None)
        @given(st.integers(1, 4), st.integers(0, 2**32 - 1), st.integers(0, 2**64 - 1), st.binary(max_size=256))
        def test_frame_roundtrip(self, kind, stream, sequence, payload):
            frame = Frame(kind, stream, sequence, payload)
            self.assertEqual(decode(encode(frame)), frame)
            oracles.check_frame(encode(frame))

        @settings(max_examples=400, deadline=None)
        @given(st.binary(max_size=64))
        def test_frame_noise(self, data):
            oracles.check_frame(b"MPCC\x01" + data)

        @settings(max_examples=300, deadline=None)
        @given(st.sampled_from(["submit", "status", "cancel", "execute"]), st.text(max_size=140),
               st.one_of(st.integers(-2, 2**64), st.floats(allow_nan=False), st.booleans()),
               st.sampled_from(["inspect", "stop", "move", ""]), st.text(max_size=300))
        def test_envelope_structure(self, op, ident, deadline, name, target):
            obj = {"op": op, "command_id": ident}
            if op == "submit":
                obj.update(deadline_ms=deadline, action={"name": name, "target": target})
            oracles.check_envelope(json.dumps(obj).encode())

        @settings(max_examples=300, deadline=None)
        @given(st.text(max_size=140), st.one_of(st.integers(-2**70, 2**70), st.floats(), st.booleans()),
               st.text(max_size=40), st.one_of(st.integers(-1, 2**64), st.floats()))
        def test_observation_structure(self, sensor, value, unit, timestamp):
            obj = {"sensor": sensor, "value": value, "unit": unit, "timestamp_ms": timestamp}
            try:
                payload = json.dumps(obj).encode()
            except ValueError:
                return
            oracles.check_observation(payload)

        @settings(max_examples=200, deadline=None)
        @given(st.one_of(st.text(max_size=25), st.integers(-2**63, 2**63 - 1), st.binary(max_size=4)),
               st.one_of(st.integers(-2**63, 2**63 - 1), st.text(max_size=3), st.floats(allow_nan=False)),
               st.one_of(st.integers(-5, 2**63 - 1), st.text(max_size=3)),
               st.one_of(st.integers(-5, 2**63 - 1), st.text(max_size=3)))
        def test_corrupted_observation_store_fails_closed(self, sequence, timestamp, accepted, gaps):
            oracles.check_observation_store_values(sequence, timestamp, accepted, gaps)


# Damaged values for one SQLite column. ``("sql", ...)`` is a raw SQL expression.
DAMAGED = [5, -1, 2**63 - 1, 1.5, -0.0, "5", "x", "", "²", "١٠",
           "18446744073709551615", "18446744073709551616", "05", b"5", b"\xff",
           ("sql", "CAST(x'ff' AS TEXT)"), ("sql", "CAST(x'c3a9' AS TEXT)")]
LEDGER_COLUMNS = ["peer", "command_id", "action", "target", "deadline_ms", "state",
                  "accepted_at_ms", "updated_at_ms"]
NOW = 1_700_000_000_000


def set_value(path, table, column, value):
    db = sqlite3.connect(path)
    if isinstance(value, tuple):
        db.execute(f"UPDATE {table} SET {column} = {value[1]}")
    else:
        db.execute(f"UPDATE {table} SET {column} = ?", (value,))
    db.commit()
    db.close()


@unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable")
class CorruptedStateDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                        str(ROOT / "rust/quic/Cargo.toml"), "--bin", "mpcc-lifecycle"],
                       check=True, timeout=600)
        cls.binary = str(ROOT / "rust/quic/target/debug/mpcc-lifecycle")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def rust(self, *args):
        return subprocess.run([self.binary, *map(str, args)], capture_output=True, text=True, timeout=30)

    def test_damaged_ledger_columns_fail_closed_identically(self):
        for column in LEDGER_COLUMNS:
            for value in DAMAGED:
                with self.subTest(column=column, value=value):
                    base = os.path.join(self.temp.name, f"l-{column}-{DAMAGED.index(value)}")
                    ledger = CommandLedger(base, now_ms=NOW)
                    ledger.submit("peer-a", "cmd", "inspect", "sim", NOW + 60_000, now_ms=NOW)
                    ledger.close()
                    set_value(base, "mrp_commands", column, value)
                    copy = base + "-rust"
                    shutil.copyfile(base, copy)
                    try:
                        python = CommandLedger(base, now_ms=NOW + 1)
                        try:
                            python_result = python.status("peer-a", "cmd", now_ms=NOW + 1).state.value
                        except LifecycleRejected:
                            python_result = "rejected"
                        python.close()
                    except LedgerCorrupted:
                        python_result = "unusable"
                    rust = self.rust("ledger", copy, NOW + 1, "status", "peer-a", "cmd")
                    rust_result = {0: lambda: json.loads(rust.stdout)["state"], 2: lambda: "rejected",
                                   3: lambda: "unusable"}[rust.returncode]()
                    self.assertEqual(python_result, rust_result, rust.stderr)

    def test_damaged_observation_store_fails_closed_identically(self):
        for column in ("last_sequence", "last_timestamp_ms", "accepted", "gaps"):
            for value in DAMAGED:
                with self.subTest(column=column, value=value):
                    base = os.path.join(self.temp.name, f"o-{column}-{DAMAGED.index(value)}")
                    ObservationStateStore(base).close()
                    db = sqlite3.connect(base)
                    db.execute("INSERT INTO msp_streams VALUES ('peer', 4, '10', 100, 1, 0)")
                    db.commit()
                    db.close()
                    set_value(base, "msp_streams", column, value)
                    try:
                        store = ObservationStateStore(base)
                        try:
                            s = store.load("peer", 4)
                            python = [s.accepted, s.gaps, s.last_sequence, s.last_timestamp_ms]
                        except ObservationStoreCorrupted:
                            python = "unusable"
                        store.close()
                    except ObservationStoreCorrupted:
                        python = "unusable"
                    rust = self.rust("msp", base, "peer", 4)
                    if rust.returncode == 3:
                        rust_result = "unusable"
                    else:
                        self.assertEqual(rust.returncode, 0, rust.stderr)
                        r = json.loads(rust.stdout)
                        rust_result = [r["accepted"], r["gaps"], r["last_sequence"], r["last_timestamp_ms"]]
                    self.assertEqual(python, rust_result)


if __name__ == "__main__":
    unittest.main()
