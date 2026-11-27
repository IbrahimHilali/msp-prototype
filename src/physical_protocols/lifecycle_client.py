"""Client for the authenticated MRP lifecycle server over loopback mTLS (simulation only).

One TLS session carries at most ``MAX_REQUESTS_PER_SESSION`` requests; the
client reconnects transparently when that bound is reached. The server closes
a session without a reply on any rejection, so a rejection surfaces here as
:class:`LifecycleRequestRejected` with no reason. The client then drops the
session and the next request opens a fresh one.
"""
import asyncio
import json

from .core import ACTION_REQUEST, ACTION_RESULT, Frame, ProtocolError, encode, read_frame
from .lifecycle_server import MAX_REQUESTS_PER_SESSION, REQUEST_TIMEOUT_S
from .tls_transport import client_context

LOOPBACK = ("127.0.0.1", "::1", "localhost")


class LifecycleRequestRejected(ConnectionError):
    """The server closed the session instead of answering (reason never disclosed)."""


class MtlsLifecycleClient:
    """Sequential request/reply client. Not safe for concurrent ``request`` calls."""

    def __init__(self, host: str, port: int, certfile, keyfile, cafile, *,
                 server_hostname: str = "localhost", timeout_s: float = REQUEST_TIMEOUT_S):
        if host not in LOOPBACK:
            raise ValueError("experimental client restricted to loopback")
        self._address = (host, port)
        self._context = client_context(certfile, keyfile, cafile)
        self._server_hostname = server_hostname
        self._timeout = timeout_s
        self._reader = self._writer = None
        self._sent = 0
        self._lock = asyncio.Lock()
        self.sessions = 0

    async def _connect(self):
        self._reader, self._writer = await asyncio.wait_for(asyncio.open_connection(
            *self._address, ssl=self._context, server_hostname=self._server_hostname),
            timeout=self._timeout)
        self._sent = 0
        self.sessions += 1

    async def close(self):
        writer, self._reader, self._writer = self._writer, None, None
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=self._timeout)
            except (OSError, asyncio.TimeoutError):
                pass

    async def request(self, envelope) -> dict:
        """Send one envelope (dict or raw JSON bytes) and return the decoded reply."""
        payload = envelope if isinstance(envelope, bytes) else json.dumps(
            envelope, separators=(",", ":"), allow_nan=False).encode()
        async with self._lock:
            if self._writer is None or self._sent >= MAX_REQUESTS_PER_SESSION:
                await self.close()
                await self._connect()
            self._sent += 1
            sequence = self._sent
            try:
                self._writer.write(encode(Frame(ACTION_REQUEST, 1, sequence, payload)))
                await asyncio.wait_for(self._writer.drain(), timeout=self._timeout)
                frame = await asyncio.wait_for(read_frame(self._reader), timeout=self._timeout)
            except (asyncio.IncompleteReadError, ConnectionError, ProtocolError) as exc:
                await self.close()
                raise LifecycleRequestRejected("request rejected") from exc
            except BaseException:
                await self.close()
                raise
            if frame.kind != ACTION_RESULT or frame.sequence != sequence:
                await self.close()
                raise LifecycleRequestRejected("unexpected reply")
            try:
                reply = json.loads(frame.payload.decode("utf-8"))
            except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
                reply = None
            if not isinstance(reply, dict) or set(reply) != {"command_id", "state"}:
                await self.close()
                raise LifecycleRequestRejected("malformed reply")
            return reply
