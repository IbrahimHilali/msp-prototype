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

The same lifecycle is served over a local Unix domain socket by
:meth:`LifecycleServer.serve_unix`, where identity is the kernel-reported peer
UID (``unix-uid:<uid>``) instead of a certificate fingerprint.

This is TLS/TCP or a Unix socket, not QUIC. Never connect this endpoint to actuators.
"""
import asyncio
import json
import time

from .authorization import AuthorizationError, CapabilityPolicy
from .core import ACTION_REQUEST, ACTION_RESULT, Frame, ProtocolError, encode, read_frame
from .lifecycle_store import (CommandLedger, CommandRecord, LifecycleRejected,
                              MAX_ID_LENGTH, MAX_TARGET_LENGTH, _valid_text)
from .profiles import Action
from .tls_transport import TransportAuthenticationError, server_context, verified_peer_fingerprint
from .unix_transport import UnixPeerPolicy, start_unix_server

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


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise EnvelopeRejected("duplicate key")
        obj[key] = value
    return obj


def _reject_constant(_token):
    raise EnvelopeRejected("non-finite number")


def parse_envelope(payload: bytes) -> dict:
    if len(payload) > MAX_ENVELOPE_BYTES:
        raise EnvelopeRejected("envelope too large")
    try:
        # Duplicate keys are rejected so no two parsers can read one payload differently.
        # Strict UTF-8 only: json.loads(bytes) would also accept UTF-16/32 and a BOM.
        obj = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_keys,
                         parse_constant=_reject_constant)
    except EnvelopeRejected:
        raise
    except (ValueError, RecursionError) as exc:  # includes decode and JSON errors
        raise EnvelopeRejected("malformed envelope") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("op"), str) or obj["op"] not in _FIELDS or set(obj) != _FIELDS[obj["op"]]:
        raise EnvelopeRejected("invalid envelope fields")
    if not _valid_text(obj["command_id"], MAX_ID_LENGTH):
        raise EnvelopeRejected("invalid command id")
    if obj["op"] == "submit":
        action = obj["action"]
        deadline = obj["deadline_ms"]
        if not isinstance(action, dict) or set(action) != {"name", "target"}:
            raise EnvelopeRejected("invalid action fields")
        if type(deadline) is not int or not 0 <= deadline < 2**63:
            raise EnvelopeRejected("integer deadline required")
        if action["name"] not in ("inspect", "stop") or not _valid_text(action["target"], MAX_TARGET_LENGTH):
            raise EnvelopeRejected("unsupported action")
        obj["action"] = Action(action["name"], action["target"])
    return obj


def canonical(envelope: dict) -> list:
    """Canonical form shared with the Rust parser for differential conformance."""
    if envelope["op"] == "submit":
        action = envelope["action"]
        return ["submit", envelope["command_id"], envelope["deadline_ms"], action.name, action.target]
    return [envelope["op"], envelope["command_id"]]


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
        # A revoked or retired certificate may not submit, observe or cancel
        # anything. Commands belong to the principal, so they stay visible to
        # the peer across a key rotation.
        owner = self.policy.principal(peer)
        op = envelope["op"]
        if op == "submit":
            action = envelope["action"]
            self.policy.authorize(peer, action)
            return self.ledger.submit(owner, envelope["command_id"], action.name, action.target,
                                      envelope["deadline_ms"], now_ms=now_ms)
        if op == "status":
            return self.ledger.status(owner, envelope["command_id"], now_ms=now_ms)
        return self.ledger.cancel(owner, envelope["command_id"], now_ms=now_ms)

    async def handle(self, reader, writer):
        """Serve one mutual-TLS session; identity is the client certificate fingerprint."""
        await self._session(reader, writer, verified_peer_fingerprint)

    async def handle_unix(self, reader, writer, peers):
        """Serve one Unix socket session; identity comes from kernel peer credentials."""
        await self._session(reader, writer, peers.identify)

    async def _session(self, reader, writer, identify):
        try:
            peer = identify(writer)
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

    async def serve(self, host: str, port: int, certfile: str = None, keyfile: str = None,
                    cafile: str = None, *, tls=None):
        """Serve on loopback. ``tls`` (for example a ``ReloadableServerContext``'s
        ``context``) replaces the certfile/keyfile/cafile triple."""
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("experimental server restricted to loopback")
        return await asyncio.start_server(
            self.handle, host, port, ssl=tls or server_context(certfile, keyfile, cafile),
            ssl_handshake_timeout=5, limit=64 * 1024)

    async def serve_unix(self, path: str, allowed_uids):
        """Serve the same lifecycle on a local Unix socket (mode 0600).

        Only processes whose kernel-reported UID is in ``allowed_uids`` may
        connect; grants and ledger rows use the ``unix-uid:<uid>`` identity.
        """
        peers = UnixPeerPolicy(allowed_uids)
        return await start_unix_server(lambda r, w: self.handle_unix(r, w, peers), path)
