"""Shared MPCC wire vectors: executable Python half of Rust/Python compatibility."""
import json
import pathlib
import unittest
from physical_protocols.core import Frame, encode, decode, ProtocolError

VECTORS = pathlib.Path(__file__).resolve().parents[1] / 'conformance' / 'mpcc-v0.1-vectors.json'

class InteroperabilityTests(unittest.TestCase):
    def test_shared_golden_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding='utf-8'))
        for vector in vectors['valid']:
            with self.subTest(vector=vector['name']):
                frame = Frame(vector['kind'], vector['stream_id'], vector['sequence'], bytes.fromhex(vector['payload_hex']))
                self.assertEqual(encode(frame).hex(), vector['frame_hex'])
                self.assertEqual(decode(bytes.fromhex(vector['frame_hex'])), frame)

    def test_invalid_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding='utf-8'))
        for vector in vectors['invalid']:
            with self.subTest(vector=vector['name']):
                with self.assertRaises(ProtocolError):
                    decode(bytes.fromhex(vector['frame_hex']))

if __name__ == '__main__':
    unittest.main()
