import hashlib
import ssl
import unittest
from unittest.mock import Mock
from physical_protocols.authorization import Capability, CapabilityPolicy, AuthorizationError
from physical_protocols.profiles import Action
from physical_protocols.tls_transport import (
    verified_peer_fingerprint, authorize_peer_action, TransportAuthenticationError,
)

class TlsIdentityTests(unittest.TestCase):
    def writer(self, certificate):
        writer = Mock()
        if certificate is None:
            writer.get_extra_info.return_value = None
        else:
            writer.get_extra_info.return_value.getpeercert.return_value = certificate
        return writer

    def test_missing_tls_rejected(self):
        with self.assertRaises(TransportAuthenticationError):
            verified_peer_fingerprint(self.writer(None))

    def test_missing_certificate_rejected(self):
        with self.assertRaises(TransportAuthenticationError):
            verified_peer_fingerprint(self.writer(b""))

    def test_certificate_fingerprint(self):
        self.assertEqual(verified_peer_fingerprint(self.writer(b"cert")),
                         hashlib.sha256(b"cert").hexdigest())

    def test_grant_bound_to_certificate(self):
        subject = hashlib.sha256(b"trusted").hexdigest()
        policy = CapabilityPolicy([Capability(subject, "inspect", "sim-room")])
        self.assertEqual(authorize_peer_action(self.writer(b"trusted"),
                         Action("inspect", "sim-room"), policy), subject)
        with self.assertRaises(AuthorizationError):
            authorize_peer_action(self.writer(b"attacker"),
                                  Action("inspect", "sim-room"), policy)

if __name__ == "__main__":
    unittest.main()
