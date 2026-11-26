import unittest
from physical_protocols.authorization import Capability, CapabilityPolicy, AuthorizationError
from physical_protocols.profiles import Action

class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.policy = CapabilityPolicy([Capability('sensor-agent', 'inspect', 'sim-room')])

    def test_allow_exact_capability(self):
        self.policy.authorize('sensor-agent', Action('inspect', 'sim-room'))

    def test_deny_wrong_identity(self):
        with self.assertRaises(AuthorizationError):
            self.policy.authorize('untrusted', Action('inspect', 'sim-room'))

    def test_deny_wrong_target(self):
        with self.assertRaises(AuthorizationError):
            self.policy.authorize('sensor-agent', Action('inspect', 'other-room'))

    def test_deny_unsupported_action(self):
        with self.assertRaises(ValueError):
            self.policy.authorize('sensor-agent', Action('move', 'sim-room'))

if __name__ == '__main__':
    unittest.main()
