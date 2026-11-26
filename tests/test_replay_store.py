import os
import tempfile
import unittest
from physical_protocols.replay_store import ReplayLedger, ReplayRejected

class ReplayLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "replay.sqlite")
        self.ledger = ReplayLedger(self.path, capacity=2)

    def tearDown(self):
        self.ledger.close()
        self.temp.cleanup()

    def test_duplicate_rejected(self):
        self.ledger.claim("peer-a", "cmd-1", 2000, 1000)
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "cmd-1", 2000, 1000)

    def test_peer_namespaces(self):
        self.ledger.claim("peer-a", "cmd-1", 2000, 1000)
        self.ledger.claim("peer-b", "cmd-1", 2000, 1000)

    def test_restart_retains_claim(self):
        self.ledger.claim("peer-a", "cmd-1", 2000, 1000)
        self.ledger.close()
        self.ledger = ReplayLedger(self.path, capacity=2)
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "cmd-1", 2000, 1000)

    def test_capacity_fails_closed(self):
        self.ledger.claim("peer-a", "1", 2000, 1000)
        self.ledger.claim("peer-a", "2", 2000, 1000)
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "3", 2000, 1000)

    def test_expired_claim_rejected(self):
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "cmd", 1000, 1000)

    def test_expired_entries_retained_as_tombstones(self):
        self.ledger.claim("peer-a", "old", 1100, 1000)
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "old", 3000, 1500)
        self.ledger.claim("peer-a", "new", 2000, 1500)
        with self.assertRaises(ReplayRejected):
            self.ledger.claim("peer-a", "third", 2000, 1500)
