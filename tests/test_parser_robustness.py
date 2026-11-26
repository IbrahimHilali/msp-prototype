"""Deterministic MPCC parser robustness tests (not a substitute for fuzzing)."""
import random
import unittest
from physical_protocols.core import Frame, ProtocolError, decode, encode

class ParserRobustnessTests(unittest.TestCase):
    def test_roundtrip_generated_frames(self):
        rng = random.Random(20261126)
        for i in range(512):
            size = rng.randrange(0, 1025)
            payload = rng.randbytes(size)
            frame = Frame(rng.randrange(1, 5), rng.randrange(2**32),
                          rng.randrange(2**64), payload)
            self.assertEqual(decode(encode(frame)), frame, f"iteration={i}")

    def test_corrupt_headers_fail_closed(self):
        good = encode(Frame(1, 1, 1, b"abc"))
        for position, bad in ((0, 0), (4, 2), (5, 255),
                              (18, 255), (19, 255), (20, 255), (21, 255)):
            changed = bytearray(good)
            changed[position] = bad
            with self.subTest(position=position):
                with self.assertRaises(ProtocolError):
                    decode(bytes(changed))

    def test_truncations_rejected(self):
        frame = encode(Frame(1, 1, 1, b"test"))
        for i in range(len(frame)):
            with self.subTest(size=i):
                with self.assertRaises(ProtocolError):
                    decode(frame[:i])

    def test_extra_bytes_rejected(self):
        frame = encode(Frame(1, 1, 1, b""))
        with self.assertRaises(ProtocolError):
            decode(frame + b"extra")
