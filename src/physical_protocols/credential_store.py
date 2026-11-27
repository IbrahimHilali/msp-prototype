"""Durable certificate revocation and zero-downtime key rotation (simulation only).

Identity on the wire is always the SHA-256 fingerprint of the verified peer
certificate. This store maps fingerprints to a stable *principal* so that a
peer can rotate its key without losing its grants or the commands it already
submitted, and it records revocations durably so they survive restarts.

Rules (identical in the Rust ``credentials`` module, same SQLite file):

* An unknown fingerprint is its own principal and is active.
* ``revoke`` is permanent: a revoked fingerprint is refused forever.
* ``rotate(old, new, grace)`` registers ``new`` under ``old``'s principal and
  retires ``old`` once ``grace`` has passed. Both are accepted during the grace
  window, which is what lets clients switch without downtime.
* A retired fingerprint is refused once the effective clock reaches its
  ``not_after_ms``. The effective clock never goes backwards: it is the larger
  of the caller's clock and the highest clock any write has recorded, so a
  rolled-back clock cannot revive a retired key.

Every check reads the database, so a revocation written by another process
(for example the operator CLI below) applies to the next request of a running
server, including on connections that are already open.

CLI::

    python -m physical_protocols.credential_store DB revoke FINGERPRINT [REASON]
    python -m physical_protocols.credential_store DB revoke-principal PRINCIPAL [REASON]
    python -m physical_protocols.credential_store DB rotate OLD NEW GRACE_MS
    python -m physical_protocols.credential_store DB resolve FINGERPRINT
    python -m physical_protocols.credential_store DB list
"""
from dataclasses import dataclass
import json
import sqlite3
import sys
import threading
import time

from .storage import harden

MAX_FINGERPRINT_LENGTH = 128  # UTF-8 bytes; same bound as ledger peers
MAX_REASON_LENGTH = 256
MAX_GRACE_MS = 30 * 24 * 3600 * 1000
SCHEMA_VERSION = 1


class CredentialRejected(PermissionError):
    """Generic refusal; never disclose the reason to the peer."""


class CredentialStoreCorrupted(RuntimeError):
    """The persisted store is unreadable or holds impossible values."""


@dataclass(frozen=True)
class CredentialRecord:
    fingerprint: str
    principal: str
    not_after_ms: int | None
    revoked_at_ms: int | None
    reason: str | None


def _now_ms() -> int:
    return int(time.time() * 1000)


def _valid_text(value, limit):
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:
        return False


def _valid_clock(value):
    return type(value) is int and 0 <= value < 2**63


class CredentialStore:
    """SQLite-backed revocation list and fingerprint -> principal map.

    ``path=":memory:"`` gives a private, non-durable store (the default of
    :class:`~physical_protocols.authorization.CapabilityPolicy`).
    """

    def __init__(self, path: str = ":memory:"):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        try:
            self._db.execute("PRAGMA busy_timeout=5000")
            # Without EXTRA a power cut can roll back an acknowledged revocation.
            harden(self._db)
            if self._db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise CredentialStoreCorrupted("credential store integrity check failed")
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS msp_credentials ("
                "fingerprint TEXT PRIMARY KEY NOT NULL, principal TEXT NOT NULL,"
                "not_after_ms INTEGER, revoked_at_ms INTEGER, reason TEXT)")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS msp_credential_meta ("
                "singleton INTEGER PRIMARY KEY CHECK (singleton = 1),"
                "schema_version INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL)")
            row = self._db.execute(
                "SELECT schema_version, last_seen_ms FROM msp_credential_meta").fetchone()
            if row is None:
                self._db.execute("INSERT INTO msp_credential_meta VALUES (1, ?, 0)", (SCHEMA_VERSION,))
            elif row[0] != SCHEMA_VERSION or not _valid_clock(row[1]):
                raise CredentialStoreCorrupted("unsupported credential store")
            self._db.execute("COMMIT")
        except sqlite3.DatabaseError as exc:
            self._db.close()
            raise CredentialStoreCorrupted("credential store unreadable") from exc
        except BaseException:
            self._db.close()
            raise

    # -- helpers ------------------------------------------------------------
    def _record(self, row) -> CredentialRecord:
        fingerprint, principal, not_after, revoked_at, reason = row
        if not (_valid_text(fingerprint, MAX_FINGERPRINT_LENGTH)
                and _valid_text(principal, MAX_FINGERPRINT_LENGTH)
                and (not_after is None or _valid_clock(not_after))
                and (revoked_at is None or _valid_clock(revoked_at))
                and (reason is None or isinstance(reason, str))):
            raise CredentialStoreCorrupted("invalid persisted credential")
        return CredentialRecord(fingerprint, principal, not_after, revoked_at, reason)

    def _load(self, fingerprint):
        row = self._db.execute(
            "SELECT fingerprint, principal, not_after_ms, revoked_at_ms, reason "
            "FROM msp_credentials WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return None if row is None else self._record(row)

    def _effective(self, now_ms):
        row = self._db.execute("SELECT last_seen_ms FROM msp_credential_meta").fetchone()
        if row is None or not _valid_clock(row[0]):
            raise CredentialStoreCorrupted("missing credential clock")
        return max(now_ms, row[0])

    def _advance(self, now_ms):
        self._db.execute("UPDATE msp_credential_meta SET last_seen_ms = MAX(last_seen_ms, ?)", (now_ms,))

    def _resolve(self, fingerprint, now_ms):
        if not _valid_text(fingerprint, MAX_FINGERPRINT_LENGTH) or not _valid_clock(now_ms):
            raise CredentialRejected("credential denied")
        record = self._load(fingerprint)
        if record is None:
            return fingerprint
        if record.revoked_at_ms is not None:
            raise CredentialRejected("credential denied")
        if record.not_after_ms is not None and self._effective(now_ms) >= record.not_after_ms:
            raise CredentialRejected("credential denied")
        return record.principal

    def _write(self, fn, now_ms):
        if not _valid_clock(now_ms):
            raise CredentialRejected("invalid clock")
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    result = fn(self._effective(now_ms))
                    self._advance(now_ms)
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise
                self._db.execute("COMMIT")
                return result
            except sqlite3.DatabaseError as exc:
                raise CredentialStoreCorrupted("credential store write failed") from exc

    # -- public API ---------------------------------------------------------
    def resolve(self, fingerprint: str, now_ms: int | None = None) -> str:
        """Return the principal for an accepted certificate or raise CredentialRejected."""
        now_ms = _now_ms() if now_ms is None else now_ms
        with self._lock:
            try:
                return self._resolve(fingerprint, now_ms)
            except sqlite3.DatabaseError as exc:
                # Fail closed: an unreadable revocation list denies everyone.
                raise CredentialStoreCorrupted("credential store unreadable") from exc

    def revoke(self, fingerprint: str, now_ms: int | None = None, reason: str | None = None) -> None:
        """Permanently revoke one certificate. Idempotent; the first revocation time is kept."""
        now_ms = _now_ms() if now_ms is None else now_ms
        if not _valid_text(fingerprint, MAX_FINGERPRINT_LENGTH):
            raise ValueError("invalid fingerprint")
        if reason is not None and not _valid_text(reason, MAX_REASON_LENGTH):
            raise ValueError("invalid reason")

        def apply(effective):
            self._db.execute(
                "INSERT INTO msp_credentials(fingerprint, principal, not_after_ms, revoked_at_ms, reason) "
                "VALUES (?1, ?1, NULL, ?2, ?3) ON CONFLICT(fingerprint) DO UPDATE SET "
                "revoked_at_ms = COALESCE(revoked_at_ms, excluded.revoked_at_ms), "
                "reason = COALESCE(reason, excluded.reason)",
                (fingerprint, effective, reason))
        self._write(apply, now_ms)

    def revoke_principal(self, principal: str, now_ms: int | None = None,
                         reason: str | None = None) -> list[str]:
        """Revoke a principal and every certificate mapped to it, in one transaction.

        ``revoke(fingerprint)`` only revokes that one certificate; after a
        rotation the principal's *current* key is a different fingerprint, so
        revoking the principal's original fingerprint alone would leave the
        identity usable. Returns the revoked fingerprints, sorted.
        """
        now_ms = _now_ms() if now_ms is None else now_ms
        if not _valid_text(principal, MAX_FINGERPRINT_LENGTH):
            raise ValueError("invalid principal")
        if reason is not None and not _valid_text(reason, MAX_REASON_LENGTH):
            raise ValueError("invalid reason")

        def apply(effective):
            own = self._load(principal)
            if own is not None and own.principal != principal:
                raise ValueError("fingerprint is a rotated key; revoke its principal instead")
            rows = self._db.execute(
                "SELECT fingerprint FROM msp_credentials WHERE principal = ? OR fingerprint = ?",
                (principal, principal)).fetchall()
            fingerprints = sorted({principal, *(row[0] for row in rows)})
            for fingerprint in fingerprints:
                self._db.execute(
                    "INSERT INTO msp_credentials(fingerprint, principal, not_after_ms, revoked_at_ms, reason) "
                    "VALUES (?1, ?2, NULL, ?3, ?4) ON CONFLICT(fingerprint) DO UPDATE SET "
                    "revoked_at_ms = COALESCE(revoked_at_ms, excluded.revoked_at_ms), "
                    "reason = COALESCE(reason, excluded.reason)",
                    (fingerprint, principal, effective, reason))
            return fingerprints
        return self._write(apply, now_ms)

    def rotate(self, old: str, new: str, grace_ms: int, now_ms: int | None = None) -> str:
        """Register ``new`` under ``old``'s principal; retire ``old`` after ``grace_ms``.

        ``old`` must currently be accepted and ``new`` must be unknown, so a
        rotation can never resurrect or steal a revoked or foreign certificate.
        Returns the principal.
        """
        now_ms = _now_ms() if now_ms is None else now_ms
        if not (_valid_text(old, MAX_FINGERPRINT_LENGTH) and _valid_text(new, MAX_FINGERPRINT_LENGTH)) or old == new:
            raise ValueError("invalid fingerprints")
        if type(grace_ms) is not int or not 0 <= grace_ms <= MAX_GRACE_MS:
            raise ValueError("invalid grace period")

        def apply(effective):
            principal = self._resolve(old, effective)
            if self._load(new) is not None:
                raise CredentialRejected("credential denied")
            self._db.execute(
                "INSERT INTO msp_credentials(fingerprint, principal) VALUES (?, ?)", (new, principal))
            retire = effective + grace_ms
            self._db.execute(
                "INSERT INTO msp_credentials(fingerprint, principal, not_after_ms) VALUES (?1, ?2, ?3) "
                "ON CONFLICT(fingerprint) DO UPDATE SET not_after_ms = "
                "MIN(COALESCE(not_after_ms, excluded.not_after_ms), excluded.not_after_ms)",
                (old, principal, retire))
            return principal
        return self._write(apply, now_ms)

    def records(self) -> list[CredentialRecord]:
        with self._lock:
            rows = self._db.execute(
                "SELECT fingerprint, principal, not_after_ms, revoked_at_ms, reason "
                "FROM msp_credentials ORDER BY fingerprint").fetchall()
            return [self._record(row) for row in rows]

    def close(self):
        with self._lock:
            self._db.close()

    def __del__(self):
        # Default in-memory stores are owned by a policy and never closed explicitly.
        db = getattr(self, "_db", None)
        if db is not None:
            db.close()


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 2:
        print(__doc__.split("CLI::", 1)[1], file=sys.stderr)
        return 64
    store = CredentialStore(args[0])
    try:
        command, rest = args[1], args[2:]
        if command == "rotate" and len(rest) == 3 and not rest[2].isdigit():
            print("integer grace required", file=sys.stderr)
            return 64
        if command == "revoke" and len(rest) in (1, 2):
            store.revoke(rest[0], reason=rest[1] if len(rest) == 2 else None)
        elif command == "revoke-principal" and len(rest) in (1, 2):
            revoked = store.revoke_principal(rest[0], reason=rest[1] if len(rest) == 2 else None)
            print(json.dumps({"revoked": revoked}))
        elif command == "rotate" and len(rest) == 3:
            print(json.dumps({"principal": store.rotate(rest[0], rest[1], int(rest[2]))}))
        elif command == "resolve" and len(rest) == 1:
            print(json.dumps({"principal": store.resolve(rest[0])}))
        elif command == "list" and not rest:
            for r in store.records():
                print(json.dumps(r.__dict__, sort_keys=True))
        else:
            print("unknown command", file=sys.stderr)
            return 64
        return 0
    except CredentialRejected:
        print("denied", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 64
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
