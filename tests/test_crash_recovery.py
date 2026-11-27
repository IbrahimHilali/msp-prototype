"""Process-crash fault injection for the Python MRP command ledger.

A child process runs a deterministic ledger workload and is killed with
``os._exit`` immediately before its N-th SQL statement, for every N, so the
crash lands between every pair of statements, inside every transaction and
right before every COMMIT. The surviving database is then reopened by the
Python ledger and, alternately, by the Rust ledger, and must equal the
committed state after the last acknowledged operation or after the one in
flight, transformed by the documented recovery rules (``running`` -> ``failed``,
overdue -> ``expired``). Nothing acknowledged may be lost or half-applied.

A process crash keeps every write the OS accepted. Power loss, which can also
lose or tear unsynced writes, is simulated in ``rust/fuzz/tests/power_loss.rs``.
"""
import json
import os
import pathlib
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from physical_protocols.command_lifecycle import CommandState
from physical_protocols.credential_store import CredentialStore
from physical_protocols.lifecycle_store import CommandLedger, LifecycleRejected
from physical_protocols.observation_store import ObservationStateStore
from physical_protocols.replay_store import ReplayLedger
from physical_protocols.storage import SYNCHRONOUS_EXTRA

ROOT = pathlib.Path(__file__).resolve().parents[1]
START = 1_700_000_000_000
CAPACITY = 6
TERMINAL = {"succeeded", "failed", "cancelled", "expired"}


def workload(seed: int, length: int = 16):
    rng = random.Random(seed)
    ops = []
    for _ in range(length):
        kind = rng.choice(["submit", "submit", "status", "cancel", "running", "succeeded", "failed", "restart"])
        ops.append((kind, rng.choice(["peer-a", "peer-b"]), f"cmd-{rng.randrange(5)}",
                    rng.randrange(0, 4000), rng.choice([40, 3_000, 60_000, 400_000])))
    return ops


def run(path: str, ops, on_ack=None):
    """Run ``ops``; ``on_ack(n)`` is called after operation ``n`` returns (0 = initial open)."""
    now = START
    ledger = CommandLedger(path, capacity=CAPACITY, now_ms=now)
    if on_ack:
        on_ack(0)
    for n, (kind, peer, ident, advance, lifetime) in enumerate(ops, start=1):
        now += advance
        try:
            if kind == "submit":
                ledger.submit(peer, ident, "inspect", "sim-room", now + lifetime, now_ms=now)
            elif kind == "status":
                ledger.status(peer, ident, now_ms=now)
            elif kind == "cancel":
                ledger.cancel(peer, ident, now_ms=now)
            elif kind == "restart":
                ledger.close()
                ledger = CommandLedger(path, capacity=CAPACITY, now_ms=now)
            else:
                ledger.transition(peer, ident, CommandState(kind), now_ms=now)
        except LifecycleRejected:
            pass
        if on_ack:
            on_ack(n)
    ledger.close()
    return now


def dump(path: str):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return ([], None)
    db = sqlite3.connect(path)
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        rows = [] if "mrp_commands" not in tables else [list(r) for r in db.execute(
            "SELECT peer, command_id, action, target, deadline_ms, state, accepted_at_ms, updated_at_ms"
            " FROM mrp_commands ORDER BY peer, command_id")]
        clock = None
        if "mrp_clock" in tables:
            row = db.execute("SELECT last_seen_ms FROM mrp_clock WHERE singleton = 1").fetchone()
            clock = None if row is None else row[0]
        return (rows, clock)
    finally:
        db.close()


def recovered(snapshot, now):
    rows, _ = snapshot
    out = []
    for row in rows:
        row = list(row)
        if row[5] not in TERMINAL and now >= row[4]:
            row[5], row[7] = "expired", now
        elif row[5] == "running":
            row[5], row[7] = "failed", now
        out.append(row)
    return (out, now)


CHILD = r"""
import os, sqlite3, sys
sys.path.insert(0, sys.argv[4])
import test_crash_recovery as t
path, seed, kill_at = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
real_connect = sqlite3.connect
count = [0]
def trace(_sql):
    count[0] += 1
    if count[0] == kill_at:
        os._exit(137)  # no cleanup, no rollback, no close: a crashed process
def connect(*a, **k):
    db = real_connect(*a, **k)
    db.set_trace_callback(trace)
    return db
sqlite3.connect = connect
def ack(n):
    sys.stdout.write(f"{n}\n"); sys.stdout.flush()
t.run(path, t.workload(seed), ack)
os._exit(0)
"""


class ProcessCrashRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rust = None
        if shutil.which("cargo"):
            subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                            str(ROOT / "rust/quic/Cargo.toml"), "--bin", "mpcc-lifecycle"],
                           check=True, timeout=600)
            cls.rust = str(ROOT / "rust/quic/target/debug/mpcc-lifecycle")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def snapshots(self, seed):
        path = os.path.join(self.temp.name, f"reference-{seed}.sqlite")
        snaps = [([], None)]
        final = run(path, workload(seed), lambda n: snaps.append(dump(path)))
        return snaps, final + 1

    def count_statements(self, seed):
        path = os.path.join(self.temp.name, f"count-{seed}.sqlite")
        counter = [0]
        real = sqlite3.connect

        def connect(*a, **k):
            db = real(*a, **k)
            db.set_trace_callback(lambda _s: counter.__setitem__(0, counter[0] + 1))
            return db
        sqlite3.connect = connect
        try:
            run(path, workload(seed))
        finally:
            sqlite3.connect = real
        return counter[0]

    def reopen(self, path, now, use_rust):
        if use_rust:
            result = subprocess.run([self.rust, "ledger", path, str(now), "status", "nobody", "none"],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2, result.stderr)  # opened, recovered, then "unknown"
        else:
            CommandLedger(path, capacity=CAPACITY, now_ms=now).close()

    def test_kill_before_every_statement_recovers_acknowledged_state(self):
        checked = 0
        for seed in (1, 2, 3):
            snaps, reopen_at = self.snapshots(seed)
            total = self.count_statements(seed)
            self.assertGreater(total, 60)
            for kill_at in range(1, total + 1):
                path = os.path.join(self.temp.name, f"crash-{seed}-{kill_at}.sqlite")
                child = subprocess.run(
                    [sys.executable, "-c", CHILD, path, str(seed), str(kill_at), str(ROOT / "tests")],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(child.returncode, 137, child.stderr)
                acked = len(child.stdout.split())
                allowed = snaps[acked:acked + 2]
                state = dump(path)
                self.assertIn(state, allowed, f"seed {seed}, kill before statement {kill_at}: "
                                              f"acknowledged state lost or half-applied")
                use_rust = self.rust is not None and kill_at % 2 == 0
                self.reopen(path, reopen_at, use_rust)
                self.assertEqual(dump(path), recovered(state, reopen_at),
                                 f"seed {seed}, kill {kill_at}, rust={use_rust}: recovery semantics differ")
                checked += 1
        self.assertGreater(checked, 180)


class DurabilitySettingsTests(unittest.TestCase):
    def test_every_store_commits_with_directory_fsync(self):
        with tempfile.TemporaryDirectory() as tmp:
            stores = [CommandLedger(os.path.join(tmp, "l.sqlite"), now_ms=START),
                      ReplayLedger(os.path.join(tmp, "r.sqlite")),
                      ObservationStateStore(os.path.join(tmp, "o.sqlite")),
                      CredentialStore(os.path.join(tmp, "c.sqlite"))]
            for store in stores:
                self.assertEqual(store._db.execute("PRAGMA synchronous").fetchone()[0], SYNCHRONOUS_EXTRA)
                store.close()


if __name__ == "__main__":
    unittest.main()
