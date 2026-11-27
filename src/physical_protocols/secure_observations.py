"""Receive simulation observations over loopback mTLS/TCP or a local Unix socket.

mTLS carries one observation per connection; a Unix socket session carries up
to ``MAX_OBSERVATIONS_PER_SESSION`` frames from one kernel-identified publisher.
"""
import asyncio
from collections.abc import Mapping

from .authorization import AuthorizationError
from .credential_store import CredentialRejected, CredentialStore, CredentialStoreCorrupted
from .core import Frame, read_frame
from .profiles import Observation
from .observation_store import ObservationStateStore
from .sensor_stream import SensorStream
from .tls_transport import server_context, verified_peer_fingerprint
from .unix_transport import UnixPeerPolicy, start_unix_server

MAX_OBSERVATIONS_PER_SESSION = 1024


class ObservationReceiver:
    """Each configured (certificate SHA-256, stream ID) may publish one named sensor.

    Sequence state and the latest accepted sample survive reconnects to this
    receiver. Without a ``store`` a new receiver resets sequence state; with an
    ``ObservationStateStore`` the sequence/timestamp high-water mark survives
    restarts, and an observation becomes latest only after it is persisted.
    The latest sample itself is not persisted. Use on one asyncio loop.

    Grants name the publisher's principal (its first certificate fingerprint).
    ``credentials`` maps rotated certificates to it and holds revocations; pass
    a file-backed :class:`CredentialStore` to make them durable.

    An optional ``listener(peer, stream_id, sequence, observation)`` is called
    after each accepted (and, with a store, persisted) observation, for example
    the ROS 2 bridge. A listener failure never un-accepts the observation; it is
    counted in ``listener_errors``.
    """

    def __init__(self, grants: Mapping[tuple[str, int], str],
                 store: ObservationStateStore | None = None,
                 credentials: CredentialStore | None = None, *, listener=None):
        self._listener = listener
        self.listener_errors = 0
        self._streams = {}
        self._latest = {}
        self._store = store
        self.credentials = credentials if credentials is not None else CredentialStore()
        for (peer, stream_id), sensor in grants.items():
            if not isinstance(sensor, str) or not sensor:
                raise ValueError("sensor name required")
            stream = SensorStream(stream_id)
            saved = store.load(peer, stream_id) if store is not None else None
            if saved is not None:
                stream.restore(saved.last_sequence, saved.last_timestamp_ms,
                               saved.accepted, saved.gaps)
            self._streams[(peer, stream_id)] = (sensor, stream)

    def status(self, peer: str, stream_id: int):
        grant = self._streams.get((peer, stream_id))
        return None if grant is None else grant[1].status

    def revoke(self, peer: str) -> None:
        """Revoke a publisher certificate; takes effect on its next frame."""
        self.credentials.revoke(peer)

    def latest(self, peer: str, stream_id: int) -> Observation | None:
        return self._latest.get((peer, stream_id))

    def _accept(self, peer: str, frame: Frame):
        try:
            peer = self.credentials.resolve(peer)  # stream state belongs to the principal
        except (CredentialRejected, CredentialStoreCorrupted) as exc:
            raise AuthorizationError("certificate revoked") from exc
        key = (peer, frame.stream_id)
        grant = self._streams.get(key)
        if grant is None:
            raise AuthorizationError("no sensor grant")
        sensor, stream = grant
        before = stream.status
        observation = stream.accept(frame, expected_sensor=sensor)
        if self._store is not None:
            try:
                self._store.save(peer, frame.stream_id, stream.status)
            except BaseException:
                # Persisting failed: undo the in-memory advance and reject.
                stream.revert(before)
                raise
        self._latest[key] = observation
        if self._listener is not None:
            try:
                self._listener(peer, frame.stream_id, frame.sequence, observation)
            except Exception:  # the observation stays accepted; the bridge is best-effort
                self.listener_errors += 1

    async def _handle(self, reader, writer):
        try:
            peer = verified_peer_fingerprint(writer)
            frame = await asyncio.wait_for(read_frame(reader), timeout=5)
            self._accept(peer, frame)
        except (PermissionError, ValueError, asyncio.IncompleteReadError,
                asyncio.TimeoutError, OSError):
            pass
        finally:
            await _close(writer)

    async def _handle_unix(self, reader, writer, peers):
        """Accept up to MAX_OBSERVATIONS_PER_SESSION frames from one local publisher.

        Identity is the kernel-reported UID. The first rejected frame ends the
        session silently; earlier accepted frames stay accepted.
        """
        try:
            peer = peers.identify(writer)
            for _ in range(MAX_OBSERVATIONS_PER_SESSION):
                try:
                    frame = await asyncio.wait_for(read_frame(reader), timeout=5)
                except asyncio.IncompleteReadError:
                    return  # clean disconnect between frames
                self._accept(peer, frame)
        except (PermissionError, ValueError, asyncio.TimeoutError, OSError):
            pass
        finally:
            await _close(writer)

    async def serve(self, host: str, port: int, certfile: str = None, keyfile: str = None,
                    cafile: str = None, *, tls=None):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("experimental server restricted to loopback")
        return await asyncio.start_server(
            self._handle, host, port, ssl=tls or server_context(certfile, keyfile, cafile),
            ssl_handshake_timeout=5, limit=64 * 1024,
        )

    async def serve_unix(self, path: str, allowed_uids):
        """Receive observations on a local Unix socket (mode 0600).

        Grants use the ``unix-uid:<uid>`` identity of the publishing process.
        """
        peers = UnixPeerPolicy(allowed_uids)
        return await start_unix_server(lambda r, w: self._handle_unix(r, w, peers), path)


async def _close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=5)
    except (OSError, asyncio.TimeoutError):
        pass
