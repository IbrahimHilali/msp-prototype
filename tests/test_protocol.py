import unittest
from physical_protocols.core import Frame, ProtocolError, encode, decode, MAX_PAYLOAD, OBSERVATION
from physical_protocols.profiles import Observation, Action

class CodecTests(unittest.TestCase):
    def test_roundtrip(self):
        frame = Frame(OBSERVATION, 42, 99, b'hello')
        self.assertEqual(decode(encode(frame)), frame)

    def test_truncated(self):
        with self.assertRaises(ProtocolError):
            decode(encode(Frame(OBSERVATION, 0, 0, b'x'))[:-1])

    def test_bad_magic(self):
        raw = bytearray(encode(Frame(OBSERVATION, 0, 0, b'')))
        raw[0] = 0
        with self.assertRaises(ProtocolError):
            decode(raw)

    def test_oversized(self):
        with self.assertRaises(ProtocolError):
            encode(Frame(OBSERVATION, 0, 0, b'x' * (MAX_PAYLOAD + 1)))

    def test_unknown_type(self):
        with self.assertRaises(ProtocolError):
            encode(Frame(255, 0, 0, b''))

    def test_observation(self):
        obs = Observation('temperature', 20.2, 'Cel', 123)
        self.assertEqual(Observation.parse(obs.serialize()), obs)

    def test_invalid_action(self):
        with self.assertRaises(ValueError):
            Action('navigate', 'hall').serialize()

if __name__ == '__main__':
    unittest.main()
