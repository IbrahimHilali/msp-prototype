"""Durable, certificate-scoped MRP command lifecycle ledger (simulation only).

Replay admission and lifecycle state live in the same SQLite row, so a command
can never be admitted without a recorded state, and a state can never exist
without the replay tombstone that blocks its ID from reuse.

Recovery semantics after a restart (see docs/spec/mrp-lifecycle-v0.1.md):

* ``accepted`` commands stay ``accepted`` and may still be cancelled or expire.
* ``running`` commands become ``failed`` because their outcome is unknown; the
  ledger never claims a command completed when it cannot know that.
* Non-terminal commands whose deadline has passed become ``expired`` when read.

This is not a substitute for robot-side idempotent execution or independent
safety supervision, and it never actuates hardware.
"""
from dataclasses import dataclass
import sqlite3
import threading

from .command_lifecycle import CommandState, SimulatedCommand
from .storage import harden

MAX_COMMAND_LIFETIME_MS = 300_000
MAX_ID_LENGTH = 128  # UTF-8 bytes, like every limit below
MAX_PEER_LENGTH = 128
MAX_ACTION_LENGTH = 64
MAX_TARGET_LENGTH = 256
TERMINAL_STATES = frozenset((CommandState.SUCCEEDED, CommandState.FAILED,
                             CommandState.CANCELLED, CommandState.EXPIRED))


class LifecycleRejected(PermissionError):
    """Generic rejection; callers must not disclose the reason to peers."""


class LedgerCorrupted(RuntimeError):
    """The persisted ledger is unreadable or holds impossible values."""


@dataclass(frozen=True)
class CommandRecord:
    peer: str
    command_id: str
    action: str
    target: str
    deadline_ms: int
    state: CommandState
    accepted_at_ms: int
    updated_at_ms: int


def _valid_text(value, limit):
    """Non-empty text of at most ``limit`` UTF-8 bytes (same rule as the Rust ledger)."""
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:  # lone surrogates cannot be stored or sent
        return False


def _valid_clock(value):
    return type(value) is int and value >= 0


class CommandLedger:
    """SQLite ledger keyed by (verified certificate fingerprint, command ID).

    All accepted IDs are retained as tombstones; capacity exhaustion fails closed
    instead of silently evicting old IDs. A clock high-water mark rejects
    wall-clock rollback, including across restarts: it is checked against the
    maximum of the persisted mark and an in-process mark, and it is persisted
    in every transaction that changes ledger state (plus at open). Read-only
    requests therefore cost no disk write, while every persisted state was
    written together with a clock mark at least as new as the time it used.
    """

    def __init__(self, path: str, capacity: int = 10_000, *, now_ms: int,
                 peer_capacity: int | None = None):
        """``peer_capacity`` bounds the tombstones one principal may hold.

        Tombstones are never evicted, so without a per-principal bound one
        authenticated peer can fill the whole ledger and lock every other
        peer out permanently. ``None`` keeps the old behaviour (bound = capacity).
        """
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        peer_capacity = capacity if peer_capacity is None else peer_capacity
        if type(peer_capacity) is not int or not 1 <= peer_capacity <= capacity:
            raise ValueError("peer_capacity must be an integer in 1..capacity")
        self.peer_capacity = peer_capacity
        if not _valid_clock(now_ms):
            raise ValueError("invalid clock")
        self.capacity = capacity
        self._high_water = -1
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        try:
            self._db.execute("PRAGMA busy_timeout=5000")
            harden(self._db)
            if self._db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise LedgerCorrupted("ledger integrity check failed")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS mrp_commands ("
                "peer TEXT NOT NULL, command_id TEXT NOT NULL,"
                "action TEXT NOT NULL, target TEXT NOT NULL,"
                "deadline_ms INTEGER NOT NULL, state TEXT NOT NULL,"
                "accepted_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,"
                "PRIMARY KEY(peer, command_id))")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS mrp_clock ("
                "singleton INTEGER PRIMARY KEY CHECK (singleton = 1),"
                "last_seen_ms INTEGER NOT NULL)")
            self._recover(now_ms)
        except (sqlite3.DatabaseError, UnicodeDecodeError) as exc:
            # A damaged file can make SQLite report errors that are not valid UTF-8.
            self._db.close()
            raise LedgerCorrupted("ledger unreadable") from exc
        except BaseException:
            self._db.close()
            raise

    # -- internal helpers -------------------------------------------------
    def _check_clock(self, now_ms: int):
        """Reject rollback against the persisted and in-process marks; return the persisted one."""
        if not _valid_clock(now_ms):
            raise LifecycleRejected("invalid clock")
        row = self._db.execute("SELECT last_seen_ms FROM mrp_clock WHERE singleton = 1").fetchone()
        persisted = None if row is None else row[0]
        if now_ms < max(self._high_water, -1 if persisted is None else persisted):
            raise LifecycleRejected("clock rollback detected")
        return persisted

    def _persist_clock(self, now_ms: int, persisted):
        if persisted is None or now_ms > persisted:
            self._db.execute(
                "INSERT INTO mrp_clock(singleton, last_seen_ms) VALUES (1, ?) "
                "ON CONFLICT(singleton) DO UPDATE SET last_seen_ms = excluded.last_seen_ms",
                (now_ms,))

    @staticmethod
    def _record(row) -> CommandRecord:
        peer, ident, action, target, deadline, state, accepted, updated = row
        try:
            state = CommandState(state)
        except ValueError as exc:
            raise LedgerCorrupted("unknown persisted command state") from exc
        if not (_valid_clock(deadline) and _valid_clock(accepted) and _valid_clock(updated)):
            raise LedgerCorrupted("invalid persisted timestamps")
        if not all(isinstance(v, str) for v in (peer, ident, action, target)):
            # Same as the Rust ledger, which cannot read these columns as text.
            raise LedgerCorrupted("invalid persisted command fields")
        return CommandRecord(peer, ident, action, target, deadline, state, accepted, updated)

    def _load(self, peer: str, command_id: str):
        row = self._db.execute(
            "SELECT peer, command_id, action, target, deadline_ms, state, accepted_at_ms,"
            " updated_at_ms FROM mrp_commands WHERE peer = ? AND command_id = ?",
            (peer, command_id)).fetchone()
        return None if row is None else self._record(row)

    def _store_state(self, record: CommandRecord, state: CommandState, now_ms: int) -> CommandRecord:
        self._db.execute(
            "UPDATE mrp_commands SET state = ?, updated_at_ms = ? WHERE peer = ? AND command_id = ?",
            (state.value, now_ms, record.peer, record.command_id))
        return CommandRecord(record.peer, record.command_id, record.action, record.target,
                             record.deadline_ms, state, record.accepted_at_ms, now_ms)

    def _expire_if_due(self, record: CommandRecord, now_ms: int) -> CommandRecord:
        if record.state not in TERMINAL_STATES and now_ms >= record.deadline_ms:
            return self._store_state(record, CommandState.EXPIRED, now_ms)
        return record

    def _transaction(self, now_ms, body, *, persist_clock=False):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                persisted = self._check_clock(now_ms)
                changes = self._db.total_changes
                result = body()
                # Any state change is written together with its clock mark.
                if persist_clock or self._db.total_changes != changes:
                    self._persist_clock(now_ms, persisted)
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._high_water = max(self._high_water, now_ms)
            return result

    def _recover(self, now_ms: int):
        def body():
            for row in self._db.execute(
                    "SELECT peer, command_id, action, target, deadline_ms, state,"
                    " accepted_at_ms, updated_at_ms FROM mrp_commands"
                    " WHERE state IN (?, ?, ?)",
                    (CommandState.PENDING.value, CommandState.ACCEPTED.value,
                     CommandState.RUNNING.value)).fetchall():
                record = self._expire_if_due(self._record(row), now_ms)
                if record.state is CommandState.RUNNING:
                    # Outcome unknown after an interruption: never report success.
                    self._store_state(record, CommandState.FAILED, now_ms)
            # Validate every remaining row so corruption fails closed at startup.
            for row in self._db.execute(
                    "SELECT peer, command_id, action, target, deadline_ms, state,"
                    " accepted_at_ms, updated_at_ms FROM mrp_commands").fetchall():
                self._record(row)
        self._transaction(now_ms, body, persist_clock=True)

    # -- public API -------------------------------------------------------
    def submit(self, peer: str, command_id: str, action: str, target: str,
               deadline_ms: int, *, now_ms: int) -> CommandRecord:
        """Atomically claim the ID and record the command as ``accepted``."""
        if not (_valid_text(peer, MAX_PEER_LENGTH) and _valid_text(command_id, MAX_ID_LENGTH)
                and _valid_text(action, MAX_ACTION_LENGTH) and _valid_text(target, MAX_TARGET_LENGTH)
                and _valid_clock(deadline_ms) and _valid_clock(now_ms)
                and now_ms < deadline_ms <= now_ms + MAX_COMMAND_LIFETIME_MS):
            raise LifecycleRejected("invalid or expired command")
        # Reuse the in-memory state machine as the single source of transition rules.
        SimulatedCommand(command_id, deadline_ms).transition(CommandState.ACCEPTED, now_ms=now_ms)

        def body():
            if self._load(peer, command_id) is not None:
                raise LifecycleRejected("duplicate command")
            count = self._db.execute("SELECT COUNT(*) FROM mrp_commands").fetchone()[0]
            if count >= self.capacity:
                raise LifecycleRejected("ledger capacity exhausted")
            if self.peer_capacity < self.capacity:
                held = self._db.execute(
                    "SELECT COUNT(*) FROM mrp_commands WHERE peer = ?", (peer,)).fetchone()[0]
                if held >= self.peer_capacity:
                    raise LifecycleRejected("peer ledger quota exhausted")
            self._db.execute(
                "INSERT INTO mrp_commands(peer, command_id, action, target, deadline_ms,"
                " state, accepted_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (peer, command_id, action, target, deadline_ms,
                 CommandState.ACCEPTED.value, now_ms, now_ms))
            return self._load(peer, command_id)
        return self._transaction(now_ms, body)

    def status(self, peer: str, command_id: str, *, now_ms: int) -> CommandRecord:
        """Return the caller's own command; other peers' commands are invisible."""
        def body():
            record = self._load(peer, command_id) if _valid_text(command_id, MAX_ID_LENGTH) else None
            if record is None:
                raise LifecycleRejected("unknown command")
            return self._expire_if_due(record, now_ms)
        return self._transaction(now_ms, body)

    def transition(self, peer: str, command_id: str, next_state: CommandState,
                   *, now_ms: int) -> CommandRecord:
        """Apply one lifecycle transition using ``SimulatedCommand`` rules."""
        if not isinstance(next_state, CommandState):
            raise LifecycleRejected("unknown state")

        def body():
            record = self._load(peer, command_id) if _valid_text(command_id, MAX_ID_LENGTH) else None
            if record is None:
                raise LifecycleRejected("unknown command")
            record = self._expire_if_due(record, now_ms)
            machine = SimulatedCommand(record.command_id, record.deadline_ms, record.state)
            try:
                machine.transition(next_state, now_ms=now_ms)
            except ValueError as exc:
                raise LifecycleRejected("transition rejected") from exc
            return self._store_state(record, machine.state, now_ms)
        try:
            return self._transaction(now_ms, body)
        except LifecycleRejected:
            # An expiry discovered during a rejected transition must still persist.
            self._persist_expiry(peer, command_id, now_ms)
            raise

    def _persist_expiry(self, peer, command_id, now_ms):
        try:
            self.status(peer, command_id, now_ms=now_ms)
        except LifecycleRejected:
            pass

    def cancel(self, peer: str, command_id: str, *, now_ms: int) -> CommandRecord:
        return self.transition(peer, command_id, CommandState.CANCELLED, now_ms=now_ms)

    def close(self):
        self._db.close()
