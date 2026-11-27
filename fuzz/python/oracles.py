"""Invariant oracles for the Python reference, shared by the atheris harnesses
(``fuzz_*.py``, coverage-guided) and the stable regression suite
(``tests/test_python_fuzz_oracles.py``). Each raises AssertionError, or lets an
unexpected exception escape, when the implementation misbehaves."""
import json
import os
import sqlite3
import tempfile

from physical_protocols.core import Frame, ProtocolError, decode, encode, MAX_PAYLOAD
from physical_protocols.lifecycle_server import EnvelopeRejected, canonical, parse_envelope
from physical_protocols.lifecycle_store import (CommandLedger, LedgerCorrupted, LifecycleRejected)
from physical_protocols.observation_store import ObservationStateStore, ObservationStoreCorrupted
from physical_protocols.profiles import Observation
from physical_protocols.sensor_stream import SensorStream


def check_frame(data: bytes):
    try:
        frame = decode(data)
    except ProtocolError:
        return
    assert 1 <= frame.kind <= 4 and len(frame.payload) <= MAX_PAYLOAD
    assert encode(frame) == data, "accepted frame does not re-encode to the same bytes"


def check_envelope(data: bytes):
    try:
        envelope = parse_envelope(data)
    except EnvelopeRejected:
        return  # the only permitted failure
    form = canonical(envelope)
    if form[0] == "submit":
        obj = {"op": "submit", "command_id": form[1], "deadline_ms": form[2],
               "action": {"name": form[3], "target": form[4]}}
    else:
        obj = {"op": form[0], "command_id": form[1]}
    again = json.dumps(obj, ensure_ascii=False).encode()
    if len(again) <= 8192:
        assert canonical(parse_envelope(again)) == form, "envelope parse is not stable"


def check_observation(data: bytes):
    # SensorStream is the only consumer; it must convert every failure into ProtocolError.
    stream = SensorStream(1)
    try:
        obs = stream.accept(Frame(1, 1, 5, data))
    except ProtocolError:
        return
    assert type(obs.timestamp_ms) is int and obs.timestamp_ms >= 0
    again = Observation.parse(obs.serialize())
    assert again == obs, "observation parse is not stable"
    assert stream.status.accepted == 1


def _fresh_ledger_bytes():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "l.sqlite")
        ledger = CommandLedger(path, now_ms=1000)
        ledger.submit("peer-a", "cmd-0", "inspect", "sim", 60_000, now_ms=1000)
        ledger.close()
        with open(path, "rb") as f:
            return f.read()


def check_ledger_file(data: bytes):
    """Arbitrary bytes as a ledger: fail closed with LedgerCorrupted, or behave."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "l.sqlite")
        with open(path, "wb") as f:
            f.write(data)
        try:
            ledger = CommandLedger(path, capacity=4, now_ms=2**40)
        except LedgerCorrupted:
            return
        try:
            for ident in ("cmd-0", "a"):
                try:
                    record = ledger.status("peer-a", ident, now_ms=2**40 + 1)
                except LifecycleRejected:
                    continue
                for text in (record.peer, record.command_id, record.action, record.target):
                    assert isinstance(text, str), f"non-text field survived recovery: {text!r}"
                assert min(record.deadline_ms, record.accepted_at_ms, record.updated_at_ms) >= 0
            try:
                ledger.submit("peer-a", "fresh", "inspect", "sim", 2**40 + 1000, now_ms=2**40 + 2)
            except (LifecycleRejected, LedgerCorrupted, sqlite3.DatabaseError):
                pass
        finally:
            ledger.close()


def check_observation_store_values(sequence, timestamp, accepted, gaps):
    """A corrupted high-water mark must fail closed, never yield an impossible state."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "o.sqlite")
        ObservationStateStore(path).close()
        db = sqlite3.connect(path)
        db.execute("INSERT INTO msp_streams VALUES ('p', 1, ?, ?, ?, ?)", (sequence, timestamp, accepted, gaps))
        db.commit()
        db.close()
        store = ObservationStateStore(path)
        try:
            try:
                status = store.load("p", 1)
            except ObservationStoreCorrupted:
                return None
            assert type(status.last_sequence) is int and 0 <= status.last_sequence < 2**64
            assert type(status.last_timestamp_ms) is int and 0 <= status.last_timestamp_ms < 2**63
            assert type(status.accepted) is int and status.accepted >= 0
            assert type(status.gaps) is int and status.gaps >= 0
            return status
        finally:
            store.close()
