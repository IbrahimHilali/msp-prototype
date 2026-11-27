import os
import sqlite3
import tempfile
import unittest

from physical_protocols.command_lifecycle import CommandState
from physical_protocols.lifecycle_store import (CommandLedger, LedgerCorrupted,
                                                LifecycleRejected, MAX_COMMAND_LIFETIME_MS)

NOW = 1_000_000


class CommandLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "lifecycle.sqlite")
        self.ledger = CommandLedger(self.path, capacity=3, now_ms=NOW)

    def tearDown(self):
        self.ledger.close()
        self.temp.cleanup()

    def reopen(self, now_ms):
        self.ledger.close()
        self.ledger = CommandLedger(self.path, capacity=3, now_ms=now_ms)

    def submit(self, ident="cmd-1", peer="peer-a", deadline=NOW + 60_000, now=NOW):
        return self.ledger.submit(peer, ident, "inspect", "sim-room", deadline, now_ms=now)

    def test_submit_records_accepted_and_rejects_duplicate(self):
        record = self.submit()
        self.assertEqual(record.state, CommandState.ACCEPTED)
        self.assertEqual((record.action, record.target), ("inspect", "sim-room"))
        with self.assertRaises(LifecycleRejected):
            self.submit()

    def test_full_simulated_success_path(self):
        self.submit()
        for state in (CommandState.RUNNING, CommandState.SUCCEEDED):
            self.assertEqual(self.ledger.transition("peer-a", "cmd-1", state, now_ms=NOW + 1).state, state)
        with self.assertRaises(LifecycleRejected):
            self.ledger.cancel("peer-a", "cmd-1", now_ms=NOW + 2)

    def test_peer_isolation(self):
        self.submit()
        for call in (self.ledger.status, self.ledger.cancel):
            with self.assertRaises(LifecycleRejected):
                call("peer-b", "cmd-1", now_ms=NOW)
        self.assertEqual(self.submit(peer="peer-b").state, CommandState.ACCEPTED)

    def test_deadline_bounds(self):
        for deadline in (NOW, NOW - 1, NOW + MAX_COMMAND_LIFETIME_MS + 1):
            with self.subTest(deadline=deadline), self.assertRaises(LifecycleRejected):
                self.submit(deadline=deadline)
        self.assertEqual(self.submit(deadline=NOW + MAX_COMMAND_LIFETIME_MS).state, CommandState.ACCEPTED)

    def test_status_expires_and_persists(self):
        self.submit(deadline=NOW + 10)
        self.assertEqual(self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 10).state, CommandState.EXPIRED)
        self.reopen(NOW + 20)
        self.assertEqual(self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 20).state, CommandState.EXPIRED)

    def test_late_cancel_rejected_but_expiry_persisted(self):
        self.submit(deadline=NOW + 10)
        with self.assertRaises(LifecycleRejected):
            self.ledger.cancel("peer-a", "cmd-1", now_ms=NOW + 11)
        row = sqlite3.connect(self.path).execute("SELECT state FROM mrp_commands").fetchone()
        self.assertEqual(row[0], "expired")

    def test_expired_id_is_tombstoned_not_reusable(self):
        self.submit(deadline=NOW + 10)
        with self.assertRaises(LifecycleRejected):
            self.submit(deadline=NOW + 60_000, now=NOW + 100)

    def test_capacity_fails_closed_without_eviction(self):
        for ident in ("1", "2", "3"):
            self.submit(ident=ident, deadline=NOW + 10)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="4", now=NOW + 1000)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="1", now=NOW + 1000)

    def test_one_principal_cannot_exhaust_the_shared_ledger(self):
        self.ledger.close()
        self.ledger = CommandLedger(self.path, capacity=4, now_ms=NOW, peer_capacity=2)
        self.submit(ident="1", deadline=NOW + 1000)
        self.submit(ident="2", deadline=NOW + 1000)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="3")
        # Expired tombstones still count, so waiting does not reset the quota.
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="4", now=NOW + 200_000, deadline=NOW + 300_000)
        self.submit(ident="1", peer="peer-b", now=NOW + 200_000, deadline=NOW + 300_000)
        for bad in (0, 5, 1.0):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                CommandLedger(self.path, capacity=4, now_ms=NOW + 200_000, peer_capacity=bad)

    def test_clock_rollback_rejected_across_restart(self):
        self.submit(now=NOW + 500, deadline=NOW + 60_000)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="cmd-2", now=NOW + 400)
        self.ledger.close()
        with self.assertRaises(LifecycleRejected):
            CommandLedger(self.path, capacity=3, now_ms=NOW + 100)
        self.ledger = CommandLedger(self.path, capacity=3, now_ms=NOW + 600)

    def persisted_clock(self):
        with sqlite3.connect(self.path) as db:
            return db.execute("SELECT last_seen_ms FROM mrp_clock").fetchone()[0]

    def test_read_only_status_does_not_write_but_still_guards_rollback(self):
        self.submit(now=NOW + 10)
        self.assertEqual(self.persisted_clock(), NOW + 10)
        self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 500)
        self.assertEqual(self.persisted_clock(), NOW + 10)  # no disk write for a plain read
        # In-process rollback below the newest read is still rejected, for reads and writes.
        with self.assertRaises(LifecycleRejected):
            self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 499)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="cmd-2", now=NOW + 499, deadline=NOW + 60_000)
        # The next state change persists the newest clock.
        self.submit(ident="cmd-3", now=NOW + 600, deadline=NOW + 60_000)
        self.assertEqual(self.persisted_clock(), NOW + 600)

    def test_expiry_discovered_by_a_read_persists_the_clock(self):
        self.submit(deadline=NOW + 100)
        self.assertEqual(self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 200).state, CommandState.EXPIRED)
        self.assertEqual(self.persisted_clock(), NOW + 200)
        self.ledger.close()
        with self.assertRaises(LifecycleRejected):
            CommandLedger(self.path, capacity=3, now_ms=NOW + 150)
        self.ledger = CommandLedger(self.path, capacity=3, now_ms=NOW + 200)

    def test_rejected_requests_do_not_advance_the_clock(self):
        self.submit(now=NOW + 10)
        with self.assertRaises(LifecycleRejected):
            self.ledger.status("peer-a", "missing", now_ms=NOW + 900)
        self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 20)

    def test_restart_keeps_accepted_and_fails_running(self):
        self.submit(ident="queued")
        self.submit(ident="active")
        self.ledger.transition("peer-a", "active", CommandState.RUNNING, now_ms=NOW + 1)
        self.reopen(NOW + 2)
        self.assertEqual(self.ledger.status("peer-a", "queued", now_ms=NOW + 2).state, CommandState.ACCEPTED)
        self.assertEqual(self.ledger.status("peer-a", "active", now_ms=NOW + 2).state, CommandState.FAILED)
        self.assertEqual(self.ledger.cancel("peer-a", "queued", now_ms=NOW + 3).state, CommandState.CANCELLED)
        with self.assertRaises(LifecycleRejected):
            self.submit(ident="active", now=NOW + 3)

    def test_restart_after_deadline_expires_pending_work(self):
        self.submit(deadline=NOW + 10)
        self.reopen(NOW + 50)
        self.assertEqual(self.ledger.status("peer-a", "cmd-1", now_ms=NOW + 50).state, CommandState.EXPIRED)

    def test_rejected_submit_consumes_nothing(self):
        with self.assertRaises(LifecycleRejected):
            self.ledger.submit("peer-a", "x", "inspect", "", NOW + 10, now_ms=NOW)
        with self.assertRaises(LifecycleRejected):
            self.ledger.submit("peer-a", "y" * 129, "inspect", "room", NOW + 10, now_ms=NOW)
        count = sqlite3.connect(self.path).execute("SELECT COUNT(*) FROM mrp_commands").fetchone()[0]
        self.assertEqual(count, 0)

    def test_unknown_persisted_state_fails_closed_on_open(self):
        self.submit()
        self.ledger.close()
        db = sqlite3.connect(self.path)
        db.execute("UPDATE mrp_commands SET state = 'teleporting'")
        db.commit()
        db.close()
        with self.assertRaises(LedgerCorrupted):
            CommandLedger(self.path, capacity=3, now_ms=NOW + 1)
        self.ledger = CommandLedger(os.path.join(self.temp.name, "fresh.sqlite"), now_ms=NOW)

    def test_non_database_file_fails_closed(self):
        bogus = os.path.join(self.temp.name, "bogus.sqlite")
        with open(bogus, "wb") as handle:
            handle.write(b"not a sqlite database" * 100)
        with self.assertRaises(LedgerCorrupted):
            CommandLedger(bogus, now_ms=NOW)


if __name__ == "__main__":
    unittest.main()
