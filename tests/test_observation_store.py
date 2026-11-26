import os
import sqlite3
import tempfile
import unittest

from physical_protocols.core import OBSERVATION, Frame, ProtocolError
from physical_protocols.observation_store import ObservationStateStore, ObservationStoreCorrupted
from physical_protocols.profiles import Observation
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.sensor_stream import SensorStream, StreamStatus


def frame(seq, ts, value=1.0, stream=3):
    return Frame(OBSERVATION, stream, seq, Observation("temp", value, "Cel", ts).serialize())


class ObservationStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "msp.sqlite")

    def tearDown(self):
        self.temp.cleanup()

    def test_full_u64_sequence_roundtrips(self):
        store = ObservationStateStore(self.path)
        store.save("peer", 3, StreamStatus(1, 0, 2**64 - 1, 5))
        self.assertEqual(store.load("peer", 3).last_sequence, 2**64 - 1)
        self.assertIsNone(store.load("other", 3))
        store.close()

    def test_restored_stream_rejects_old_sequences(self):
        stream = SensorStream(3)
        stream.restore(10, 500, accepted=4, gaps=1)
        with self.assertRaises(ProtocolError):
            stream.accept(frame(10, 600))
        with self.assertRaises(ProtocolError):
            stream.accept(frame(11, 499))
        stream.accept(frame(11, 500))
        self.assertEqual(stream.status, StreamStatus(5, 1, 11, 500))
        with self.assertRaises(ValueError):
            stream.restore(1, 1)

    def test_restore_rejects_invalid_values(self):
        for args in ((-1, 0), (2**64, 0), (1, -5), ("1", 0)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                SensorStream(3).restore(*args)

    def test_receiver_persists_before_publishing_latest(self):
        store = ObservationStateStore(self.path)
        receiver = ObservationReceiver({("peer", 3): "temp"}, store=store)
        receiver._accept("peer", frame(1, 100))
        store.close()
        # A failing store must not advance in-memory state or latest value.
        with self.assertRaises(sqlite3.ProgrammingError):
            receiver._accept("peer", frame(2, 101, value=9.0))
        self.assertEqual(receiver.status("peer", 3).last_sequence, 1)
        self.assertEqual(receiver.latest("peer", 3).value, 1.0)
        reopened = ObservationReceiver({("peer", 3): "temp"}, store=ObservationStateStore(self.path))
        self.assertEqual(reopened.status("peer", 3).last_sequence, 1)

    def test_corrupt_sequence_fails_closed(self):
        store = ObservationStateStore(self.path)
        store.save("peer", 3, StreamStatus(1, 0, 4, 5))
        store.close()
        db = sqlite3.connect(self.path)
        db.execute("UPDATE msp_streams SET last_sequence = '-4'")
        db.commit()
        db.close()
        with self.assertRaises(ObservationStoreCorrupted):
            ObservationReceiver({("peer", 3): "temp"}, store=ObservationStateStore(self.path))

    def test_non_database_file_fails_closed(self):
        with open(self.path, "wb") as handle:
            handle.write(b"garbage" * 200)
        with self.assertRaises(ObservationStoreCorrupted):
            ObservationStateStore(self.path)


if __name__ == "__main__":
    unittest.main()
