"""Durable MSP stream high-water marks for authenticated sensor publishers.

Each (verified certificate fingerprint, stream ID) keeps its last accepted
sequence and timestamp, so neither a reconnect nor a receiver restart lets a
captured or delayed observation be accepted again. Simulation only.
"""
import sqlite3
import threading

from .sensor_stream import StreamStatus


class ObservationStoreCorrupted(RuntimeError):
    pass


class ObservationStateStore:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        try:
            self._db.execute("PRAGMA busy_timeout=5000")
            if self._db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ObservationStoreCorrupted("store integrity check failed")
            # Sequences are unsigned 64-bit, beyond SQLite INTEGER, so store as text.
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS msp_streams ("
                "peer TEXT NOT NULL, stream_id INTEGER NOT NULL,"
                "last_sequence TEXT NOT NULL, last_timestamp_ms INTEGER NOT NULL,"
                "accepted INTEGER NOT NULL, gaps INTEGER NOT NULL,"
                "PRIMARY KEY(peer, stream_id))")
        except sqlite3.DatabaseError as exc:
            self._db.close()
            raise ObservationStoreCorrupted("store unreadable") from exc
        except BaseException:
            self._db.close()
            raise

    def load(self, peer: str, stream_id: int) -> StreamStatus | None:
        row = self._db.execute(
            "SELECT last_sequence, last_timestamp_ms, accepted, gaps FROM msp_streams"
            " WHERE peer = ? AND stream_id = ?", (peer, stream_id)).fetchone()
        if row is None:
            return None
        sequence, timestamp, accepted, gaps = row
        if not (isinstance(sequence, str) and sequence.isdigit()):
            raise ObservationStoreCorrupted("invalid persisted sequence")
        return StreamStatus(accepted, gaps, int(sequence), timestamp)

    def save(self, peer: str, stream_id: int, status: StreamStatus):
        with self._lock:
            self._db.execute(
                "INSERT INTO msp_streams(peer, stream_id, last_sequence, last_timestamp_ms,"
                " accepted, gaps) VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(peer, stream_id) DO UPDATE SET"
                " last_sequence = excluded.last_sequence,"
                " last_timestamp_ms = excluded.last_timestamp_ms,"
                " accepted = excluded.accepted, gaps = excluded.gaps",
                (peer, stream_id, str(status.last_sequence), status.last_timestamp_ms,
                 status.accepted, status.gaps))

    def close(self):
        self._db.close()
