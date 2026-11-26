"""Authenticated MRP command lifecycle over loopback mutual TLS (simulation only).

Each TLS session may carry up to ``MAX_REQUESTS_PER_SESSION`` request frames.
Requests are JSON envelopes with an ``op`` field:

* ``submit``: ``{"op","command_id","deadline_ms","action":{"name","target"}}``
* ``status``: ``{"op","command_id"}``
* ``cancel``: ``{"op","command_id"}``

The reply is an ``ACTION_RESULT`` frame holding ``{"command_id","state"}``. Any
rejection closes the session without a reply so that policy, ownership and
replay details are never disclosed. Identity always comes from the verified
peer certificate; a peer can only observe or cancel its own commands.
Execution (``running``/``succeeded``/``failed``) is driven only by the local
simulator through :class:`CommandLedger`, never by a remote peer.

This is TLS/TCP, not QUIC. Never connect this endpoint to actuators.
"""
import asyncio
import json
import time

from .authorization import AuthorizationError, CapabilityPolicy
from .core import ACTION_REQUEST, ACTION_RESULT, Frame, ProtocolError, encode, read_frame
from .lifecycle_store import CommandLedger, CommandRecord, LifecycleRejected
from .profiles import Action
from .tls_transport import TransportAuthenticationError, server_context, verified_peer_fingerprint

MAX_ENVELOPE_BYTES = 8192
MAX_REQUESTS_PER_SESSION = 32
REQUEST_TIMEOUT_S = 5

_FIELDS = {
    "submit": {"op", "command_id", "deadline_ms", "action"},
    "status": {"op", "command_id"},
    "cancel": {"op", "command_id"},
}


class EnvelopeRejected(ValueError):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


def parse_envelope(payload: bytes) -> dict:
    if len(payload) > MAX_ENVELOPE_BYTES:
        raise EnvelopeRejected("envelope too large")
    try:
        obj = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EnvelopeRejected("malformed envelope") from exc
    if not isinstance(obj, dict) or obj.get("op") not in _FIELDS or set(obj) != _FIELDS[obj["op"]]:
        raise EnvelopeRejected("invalid envelope fields")
    if not isinstance(obj["command_id"], str):
        raise EnvelopeRejected("invalid command id")
    if obj["op"] == "submit":
        action = obj["action"]
        deadline = obj["deadline_ms"]
        if not isinstance(action, dict) or set(action) != {"name", "target"}:
            raise EnvelopeRejected("invalid action fields")
        if type(deadline) is not int:
            raise EnvelopeRejected("integer deadline required")
        try:
            obj["action"] = Action(**action)
            obj["action"].serialize()
        except (TypeError, ValueError) as exc:
            raise EnvelopeRejected("unsupported action") from exc
    return obj


def reply_payload(record: CommandRecord) -> bytes:
    return json.dumps({"command_id": record.command_id, "state": record.state.value},
                      separators=(",", ":")).encode()


class LifecycleServer:
    def __init__(self, policy: CapabilityPolicy, ledger: CommandLedger, clock=_now_ms):
        self.policy = policy
        self.ledger = ledger
        self.clock = clock

    def dispatch(self, peer: str, envelope: dict) -> CommandRecord:
        now_ms = self.clock()
        op = envelope["op"]
        if op == "submit":
            action = envelope["action"]
            self.policy.authorize(peer, action)
            return self.ledger.submit(peer, envelope["command_id"], action.name, action.target,
                                      envelope["deadline_ms"], now_ms=now_ms)
        if op == "status":
            return self.ledger.status(peer, envelope["command_id"], now_ms=now_ms)
        return self.ledger.cancel(peer, envelope["command_id"], now_ms=now_ms)

    async def handle(self, reader, writer):
        try:
            peer = verified_peer_fingerprint(writer)
            for _ in range(MAX_REQUESTS_PER_SESSION):
                try:
                    frame = await asyncio.wait_for(read_frame(reader), timeout=REQUEST_TIMEOUT_S)
                except asyncio.IncompleteReadError:
                    return  # clean disconnect between requests
                if frame.kind != ACTION_REQUEST:
                    raise ProtocolError("action request required")
                record = self.dispatch(peer, parse_envelope(frame.payload))
                writer.write(encode(Frame(ACTION_RESULT, frame.stream_id, frame.sequence,
                                          reply_payload(record))))
                await asyncio.wait_for(writer.drain(), timeout=REQUEST_TIMEOUT_S)
        except (AuthorizationError, TransportAuthenticationError, LifecycleRejected,
                ValueError, asyncio.TimeoutError, OSError):
            # Close without an application response; never disclose the reason.
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=REQUEST_TIMEOUT_S)
            except (OSError, asyncio.TimeoutError):
                pass

    async def serve(self, host: str, port: int, certfile: str, keyfile: str, cafile: str):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("experimental server restricted to loopback")
        return await asyncio.start_server(
            self.handle, host, port, ssl=server_context(certfile, keyfile, cafile),
            ssl_handshake_timeout=5, limit=64 * 1024)
