"""SQLite-backed bounded replay ledger for *simulated* MRP commands.

Not a substitute for robot-side idempotent execution or independent safety.
"""
import sqlite3
import threading
from .storage import harden

class ReplayRejected(ValueError):
    pass

class ReplayLedger:
    def __init__(self, path: str, capacity: int = 10000):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.execute("PRAGMA busy_timeout=5000")
        harden(self._db)
        self._db.execute("CREATE TABLE IF NOT EXISTS commands ("
                         "peer TEXT NOT NULL, command_id TEXT NOT NULL,"
                         "deadline_ms INTEGER NOT NULL, PRIMARY KEY(peer, command_id))")

    def claim(self, peer: str, command_id: str, deadline_ms: int, now_ms: int):
        if not peer or not command_id or len(command_id) > 128:
            raise ReplayRejected("invalid identity or command id")
        if not isinstance(deadline_ms, int) or deadline_ms <= now_ms:
            raise ReplayRejected("expired command")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                # Retain expired IDs as tombstones (matching the Rust QUIC ledger).
                # Deleting them would let an accepted ID be reused with a fresh
                # deadline. Capacity exhaustion fails closed instead of evicting.
                if self._db.execute("SELECT 1 FROM commands WHERE peer = ? AND command_id = ?",
                                    (peer, command_id)).fetchone():
                    raise sqlite3.IntegrityError("duplicate")
                count = self._db.execute("SELECT COUNT(*) FROM commands").fetchone()[0]
                if count >= self.capacity:
                    raise ReplayRejected("replay ledger capacity exhausted")
                self._db.execute(
                    "INSERT INTO commands(peer, command_id, deadline_ms) VALUES (?, ?, ?)",
                    (peer, command_id, deadline_ms))
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise ReplayRejected("duplicate command") from exc
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def close(self):
        self._db.close()
