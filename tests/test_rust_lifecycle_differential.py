"""Python/Rust differential conformance for the MRP lifecycle.

Checks that both parsers accept and reject exactly the same envelopes, and that
both ledgers read and write one SQLite file with identical semantics: a ledger
written by one language is resumed, recovered and enforced by the other.
"""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from physical_protocols.command_lifecycle import CommandState
from physical_protocols.lifecycle_server import EnvelopeRejected, canonical, parse_envelope, reply_payload
from physical_protocols.lifecycle_store import CommandLedger, LifecycleRejected

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = json.loads((ROOT / "conformance/mrp-lifecycle-v0.1-envelopes.json").read_text())
NOW = 1_700_000_000_000
PEER = "a" * 64


@unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable")
class RustLifecycleDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                        str(ROOT / "rust/quic/Cargo.toml"), "--bin", "mpcc-lifecycle"],
                       check=True, timeout=600)
        cls.binary = str(ROOT / "rust/quic/target/debug/mpcc-lifecycle")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.temp.name, "shared.sqlite")

    def tearDown(self):
        self.temp.cleanup()

    def rust(self, *args):
        return subprocess.run([self.binary, *map(str, args)], capture_output=True, text=True, timeout=30)

    def rust_ledger(self, now, *args):
        result = self.rust("ledger", self.db, now, *args)
        if result.returncode == 0:
            return json.loads(result.stdout)
        self.assertEqual(result.returncode, 2, result.stderr)
        return None

    def python_ledger(self, now):
        return CommandLedger(self.db, capacity=10_000, now_ms=now)

    # -- envelope parsing ----------------------------------------------------
    def test_envelope_fixtures_agree(self):
        self.assertGreaterEqual(len(FIXTURES["cases"]), 45)
        for case in FIXTURES["cases"]:
            with self.subTest(case["name"]):
                payload = bytes.fromhex(case["payload_hex"])
                try:
                    python = canonical(parse_envelope(payload))
                except EnvelopeRejected:
                    python = None
                result = self.rust("parse", case["payload_hex"])
                rust = json.loads(result.stdout) if result.returncode == 0 else None
                if result.returncode not in (0, 2):
                    self.fail(result.stderr)
                self.assertEqual(python, case["expected"])
                self.assertEqual(rust, case["expected"])

    # -- shared ledger -------------------------------------------------------
    def test_python_writes_rust_resumes(self):
        ledger = self.python_ledger(NOW)
        record = ledger.submit(PEER, "py-1", "inspect", "sim-room", NOW + 60_000, now_ms=NOW)
        ledger.close()
        status = self.rust_ledger(NOW + 1, "status", PEER, "py-1")
        self.assertEqual(json.dumps(status, separators=(",", ":")).encode(), reply_payload(record))
        self.assertIsNone(self.rust_ledger(NOW + 2, "submit", PEER, "py-1", "inspect", "sim-room", NOW + 60_000))
        self.assertIsNone(self.rust_ledger(NOW + 2, "status", "b" * 64, "py-1"))
        self.assertEqual(self.rust_ledger(NOW + 3, "transition", PEER, "py-1", "running")["state"], "running")
        ledger = self.python_ledger(NOW + 4)
        self.assertEqual(ledger.status(PEER, "py-1", now_ms=NOW + 4).state, CommandState.FAILED)
        ledger.close()

    def test_rust_writes_python_resumes(self):
        self.assertEqual(self.rust_ledger(NOW, "submit", PEER, "rs-1", "stop", "arm", NOW + 60_000)["state"],
                         "accepted")
        self.assertEqual(self.rust_ledger(NOW, "submit", PEER, "rs-2", "inspect", "room", NOW + 10)["state"],
                         "accepted")
        ledger = self.python_ledger(NOW + 20)
        try:
            first = ledger.status(PEER, "rs-1", now_ms=NOW + 20)
            self.assertEqual((first.action, first.target, first.accepted_at_ms), ("stop", "arm", NOW))
            self.assertEqual(ledger.status(PEER, "rs-2", now_ms=NOW + 20).state, CommandState.EXPIRED)
            with self.assertRaises(LifecycleRejected):
                ledger.submit(PEER, "rs-1", "stop", "arm", NOW + 60_000, now_ms=NOW + 20)
            self.assertEqual(ledger.cancel(PEER, "rs-1", now_ms=NOW + 21).state, CommandState.CANCELLED)
        finally:
            ledger.close()
        self.assertEqual(self.rust_ledger(NOW + 22, "status", PEER, "rs-1")["state"], "cancelled")
        self.assertIsNone(self.rust_ledger(NOW + 22, "cancel", PEER, "rs-1"))

    def test_clock_high_water_is_shared(self):
        self.rust_ledger(NOW + 1000, "submit", PEER, "c", "inspect", "room", NOW + 60_000)
        with self.assertRaises(LifecycleRejected):
            self.python_ledger(NOW)
        ledger = self.python_ledger(NOW + 2000)
        ledger.close()
        result = self.rust("ledger", self.db, NOW + 1500, "status", PEER, "c")
        self.assertNotEqual(result.returncode, 0)

    def test_both_fail_closed_on_the_same_corruption(self):
        ledger = self.python_ledger(NOW)
        ledger.submit(PEER, "x", "inspect", "room", NOW + 60_000, now_ms=NOW)
        ledger.close()
        import sqlite3
        db = sqlite3.connect(self.db)
        db.execute("UPDATE mrp_commands SET state = 'teleporting'")
        db.commit()
        db.close()
        self.assertEqual(self.rust("ledger", self.db, NOW + 1, "status", PEER, "x").returncode, 3)
        with self.assertRaises(Exception):
            self.python_ledger(NOW + 1)

    def test_every_transition_agrees(self):
        states = [s.value for s in CommandState if s is not CommandState.PENDING]
        for start in ("accepted", "running", "cancelled"):
            for target in states:
                with self.subTest(start=start, target=target):
                    py_db = os.path.join(self.temp.name, f"py-{start}-{target}.sqlite")
                    rs_db = os.path.join(self.temp.name, f"rs-{start}-{target}.sqlite")
                    outcomes = []
                    for db, use_rust in ((py_db, False), (rs_db, True)):
                        self.db = db
                        ledger = self.python_ledger(NOW)
                        ledger.submit(PEER, "t", "inspect", "room", NOW + 60_000, now_ms=NOW)
                        if start != "accepted":
                            ledger.transition(PEER, "t", CommandState(start), now_ms=NOW)
                        # Both sides reopen the file, so both apply restart recovery first
                        # (a running command becomes failed before the transition).
                        ledger.close()
                        if use_rust:
                            reply = self.rust_ledger(NOW + 1, "transition", PEER, "t", target)
                            outcomes.append(None if reply is None else reply["state"])
                        else:
                            ledger = self.python_ledger(NOW + 1)
                            try:
                                outcomes.append(ledger.transition(PEER, "t", CommandState(target),
                                                                  now_ms=NOW + 1).state.value)
                            except LifecycleRejected:
                                outcomes.append(None)
                            ledger.close()
                    self.assertEqual(outcomes[0], outcomes[1])

    # -- shared MSP stream store --------------------------------------------
    def test_msp_high_water_is_shared_across_languages(self):
        from physical_protocols.core import OBSERVATION, Frame
        from physical_protocols.observation_store import ObservationStateStore
        from physical_protocols.profiles import Observation
        from physical_protocols.secure_observations import ObservationReceiver

        def payload(value, ts):
            return Observation("temperature", value, "Cel", ts).serialize()

        store = ObservationStateStore(self.db)
        receiver = ObservationReceiver({(PEER, 7): "temperature"}, store=store)
        receiver._accept(PEER, Frame(OBSERVATION, 7, 2**64 - 10, payload(20.0, 1000)))
        store.close()

        def rust_msp(*args):
            result = self.rust("msp", self.db, PEER, 7, *args)
            return result.returncode, (json.loads(result.stdout) if result.returncode == 0 else None)

        self.assertEqual(rust_msp()[1]["last_sequence"], 2**64 - 10)
        self.assertEqual(rust_msp(2**64 - 10, payload(21.0, 1001).hex())[0], 2)   # replay
        self.assertEqual(rust_msp(2**64 - 9, payload(21.0, 999).hex())[0], 2)     # time regression
        code, status = rust_msp(2**64 - 7, payload(21.0, 1001).hex())
        self.assertEqual((code, status["accepted"], status["gaps"]), (0, 2, 2))

        store = ObservationStateStore(self.db)
        receiver = ObservationReceiver({(PEER, 7): "temperature"}, store=store)
        self.assertEqual(receiver.status(PEER, 7).last_sequence, 2**64 - 7)
        with self.assertRaises(ValueError):
            receiver._accept(PEER, Frame(OBSERVATION, 7, 2**64 - 7, payload(1.0, 2000)))
        receiver._accept(PEER, Frame(OBSERVATION, 7, 2**64 - 1, payload(1.0, 2000)))
        store.close()
        self.assertEqual(rust_msp()[1], {"accepted": 3, "gaps": 7, "last_sequence": 2**64 - 1,
                                         "last_timestamp_ms": 2000})


if __name__ == "__main__":
    unittest.main()
