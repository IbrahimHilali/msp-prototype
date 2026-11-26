import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import Mock
from physical_protocols.authorization import Capability, CapabilityPolicy, AuthorizationError
from physical_protocols.replay_store import ReplayLedger, ReplayRejected
from physical_protocols.secure_commands import admit_simulated_command, CommandEnvelopeError

class SecureCommandsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.replay = ReplayLedger(os.path.join(self.tmp.name, "ledger.sqlite"), capacity=2)
        self.peer = hashlib.sha256(b"cert-a").hexdigest()
        self.policy = CapabilityPolicy([Capability(self.peer, "inspect", "sim-room")])
        self.writer = Mock()
        self.writer.get_extra_info.return_value.getpeercert.return_value = b"cert-a"

    def tearDown(self):
        self.replay.close()
        self.tmp.cleanup()

    def envelope(self, ident="cmd-1", deadline=2000):
        return json.dumps({"command_id": ident, "deadline_ms": deadline,
                           "action": {"name": "inspect", "target": "sim-room"}}).encode()

    def test_accepted_then_replay_denied(self):
        self.assertEqual(admit_simulated_command(self.writer, self.envelope(),
                         self.policy, self.replay, now_ms=1000),
                         "accepted-for-simulation:cmd-1")
        with self.assertRaises(ReplayRejected):
            admit_simulated_command(self.writer, self.envelope(),
                                    self.policy, self.replay, now_ms=1000)

    def test_certificate_identity_required(self):
        self.writer.get_extra_info.return_value = None
        with self.assertRaises(PermissionError):
            admit_simulated_command(self.writer, self.envelope(),
                                    self.policy, self.replay, now_ms=1000)

    def test_wrong_certificate_denied(self):
        self.writer.get_extra_info.return_value.getpeercert.return_value = b"cert-b"
        with self.assertRaises(AuthorizationError):
            admit_simulated_command(self.writer, self.envelope(),
                                    self.policy, self.replay, now_ms=1000)

    def test_expired_command_denied(self):
        with self.assertRaises(ReplayRejected):
            admit_simulated_command(self.writer, self.envelope(deadline=1000),
                                    self.policy, self.replay, now_ms=1000)

    def test_unexpected_payload_identity_rejected(self):
        obj = json.loads(self.envelope())
        obj["subject"] = self.peer
        with self.assertRaises(CommandEnvelopeError):
            admit_simulated_command(self.writer, json.dumps(obj).encode(),
                                    self.policy, self.replay, now_ms=1000)
