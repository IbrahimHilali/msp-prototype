"""Durability settings shared by every SQLite store (same as Rust ``storage``).

SQLite's default ``synchronous=FULL`` in rollback-journal mode does not fsync
the directory after deleting the journal, and that delete is what commits a
transaction. A power cut right after a commit can bring the journal back and
roll back an acknowledged transaction: a used command ID becomes reusable, the
clock high-water mark moves backwards, or an accepted observation sequence is
forgotten. ``synchronous=EXTRA`` adds the directory fsync. Found by the
power-loss fault injector in ``rust/fuzz`` (see docs/security/fault-injection.md).
"""
import sqlite3

SYNCHRONOUS_EXTRA = 3


def harden(db: sqlite3.Connection) -> None:
    """Apply and verify durability settings; raise if SQLite refuses them."""
    db.execute("PRAGMA synchronous = EXTRA")
    if db.execute("PRAGMA synchronous").fetchone()[0] != SYNCHRONOUS_EXTRA:
        raise sqlite3.DatabaseError("durability settings refused")
