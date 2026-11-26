import unittest
from physical_protocols.authorization import Capability, CapabilityPolicy, AuthorizationError
from physical_protocols.command_guard import Command, CommandGuard, CommandRejected
from physical_protocols.profiles import Action

class CommandGuardTests(unittest.TestCase):
    def setUp(self):
        policy = CapabilityPolicy([Capability("robot-agent", "inspect", "sim-room")])
        self.guard = CommandGuard(policy, max_ids=1)

    def command(self, ident="c1", subject="robot-agent", deadline=2000):
        return Command(ident, subject, Action("inspect", "sim-room"), deadline)

    def test_authorized_simulation(self):
        self.assertEqual(self.guard.validate(self.command(), now_ms=1000), "accepted-for-simulation:c1")

    def test_replay_rejected(self):
        self.guard.validate(self.command(), now_ms=1000)
        with self.assertRaises(CommandRejected):
            self.guard.validate(self.command(), now_ms=1000)

    def test_expired_rejected(self):
        with self.assertRaises(CommandRejected):
            self.guard.validate(self.command(deadline=1000), now_ms=1000)

    def test_unauthorized_does_not_consume_id(self):
        with self.assertRaises(AuthorizationError):
            self.guard.validate(self.command(subject="other"), now_ms=1000)
        self.guard.validate(self.command(), now_ms=1000)

    def test_capacity_fails_closed(self):
        self.guard.validate(self.command(), now_ms=1000)
        with self.assertRaises(CommandRejected):
            self.guard.validate(self.command(ident="c2"), now_ms=1000)

if __name__ == "__main__":
    unittest.main()
