import unittest
from physical_protocols.core import Frame, OBSERVATION, ACTION_REQUEST, ProtocolError
from physical_protocols.profiles import Observation
from physical_protocols.sensor_stream import SensorStream


def sample(seq, timestamp=1000, *, stream=7):
    return Frame(OBSERVATION, stream, seq, Observation("simulated-temp", 22.5, "C", timestamp).serialize())


class SensorStreamTests(unittest.TestCase):
    def test_accept_and_gap_accounting(self):
        s = SensorStream(7)
        self.assertEqual(s.accept(sample(10)).value, 22.5)
        s.accept(sample(12, 1001))
        self.assertEqual((s.status.accepted, s.status.gaps, s.status.last_sequence), (2, 1, 12))

    def test_duplicate_and_out_of_order(self):
        s = SensorStream(7)
        s.accept(sample(3))
        for seq in (3, 2):
            with self.assertRaises(ProtocolError):
                s.accept(sample(seq))
        self.assertEqual(s.status.accepted, 1)

    def test_gap_limit_and_recovery(self):
        s = SensorStream(7, max_gap=1)
        s.accept(sample(1))
        with self.assertRaises(ProtocolError):
            s.accept(sample(4))
        s.accept(sample(3))
        self.assertEqual(s.status.gaps, 1)

    def test_wrong_stream_and_kind(self):
        s = SensorStream(7)
        with self.assertRaises(ProtocolError):
            s.accept(sample(1, stream=8))
        with self.assertRaises(ProtocolError):
            s.accept(Frame(ACTION_REQUEST, 7, 1, b"{}"))

    def test_timestamp_regression(self):
        s = SensorStream(7)
        s.accept(sample(1, 1000))
        with self.assertRaises(ProtocolError):
            s.accept(sample(2, 999))
        s.accept(sample(2, 1000))
        self.assertEqual(s.status.accepted, 2)

    def test_invalid_payload_does_not_advance_state(self):
        s = SensorStream(7)
        with self.assertRaises(ProtocolError):
            s.accept(Frame(OBSERVATION, 7, 1, b"{bad"))
        s.accept(sample(1))
        self.assertEqual(s.status.accepted, 1)

    def test_profile_payload_limit(self):
        s = SensorStream(7, max_payload=10)
        with self.assertRaises(ProtocolError):
            s.accept(sample(1))

    def test_timestamp_bool_rejected(self):
        s = SensorStream(7)
        with self.assertRaises(ProtocolError):
            s.accept(Frame(OBSERVATION, 7, 1, b'{"sensor":"x","value":1,"unit":"C","timestamp_ms":true}'))


if __name__ == "__main__":
    unittest.main()
