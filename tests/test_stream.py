import unittest
from physical_protocols.core import Frame, OBSERVATION, ProtocolError, encode
from physical_protocols.stream import StreamDecoder

class StreamTests(unittest.TestCase):
    def test_byte_by_byte(self):
        original = Frame(OBSERVATION, 1, 2, b'hello')
        decoder = StreamDecoder()
        output = []
        for byte in encode(original):
            output.extend(decoder.feed(bytes([byte])))
        self.assertEqual(output, [original])

    def test_multiple_frames(self):
        a = Frame(OBSERVATION, 1, 1, b'a')
        b = Frame(OBSERVATION, 1, 2, b'b')
        self.assertEqual(StreamDecoder().feed(encode(a) + encode(b)), [a, b])

    def test_reject_bad_header(self):
        with self.assertRaises(ProtocolError):
            StreamDecoder().feed(b'NOPE' + encode(Frame(OBSERVATION, 1, 1, b''))[4:])

    def test_buffer_bound(self):
        with self.assertRaises(ProtocolError):
            StreamDecoder(max_buffer=1048598).feed(b'x' * 1048599)

if __name__ == '__main__':
    unittest.main()
