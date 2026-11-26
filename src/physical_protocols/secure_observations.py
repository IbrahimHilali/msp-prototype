"""Receive one simulation observation per loopback mTLS/TCP connection."""
import asyncio
from collections.abc import Mapping

from .authorization import AuthorizationError
from .core import Frame, read_frame
from .profiles import Observation
from .sensor_stream import SensorStream
from .tls_transport import server_context, verified_peer_fingerprint


class ObservationReceiver:
    """Each configured (certificate SHA-256, stream ID) may publish one named sensor.

    Sequence state and the latest accepted sample survive reconnects to this
    receiver. Starting a new receiver resets both. Use on one asyncio loop.
    """

    def __init__(self, grants: Mapping[tuple[str, int], str]):
        self._streams = {}
        self._latest = {}
        for (peer, stream_id), sensor in grants.items():
            if not isinstance(sensor, str) or not sensor:
                raise ValueError("sensor name required")
            self._streams[(peer, stream_id)] = (sensor, SensorStream(stream_id))

    def latest(self, peer: str, stream_id: int) -> Observation | None:
        return self._latest.get((peer, stream_id))

    def _accept(self, peer: str, frame: Frame):
        key = (peer, frame.stream_id)
        grant = self._streams.get(key)
        if grant is None:
            raise AuthorizationError("no sensor grant")
        sensor, stream = grant
        self._latest[key] = stream.accept(frame, expected_sensor=sensor)

    async def _handle(self, reader, writer):
        try:
            peer = verified_peer_fingerprint(writer)
            frame = await asyncio.wait_for(read_frame(reader), timeout=5)
            self._accept(peer, frame)
        except (PermissionError, ValueError, asyncio.IncompleteReadError,
                asyncio.TimeoutError, OSError):
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=5)
            except (OSError, asyncio.TimeoutError):
                pass

    async def serve(self, host: str, port: int, certfile: str, keyfile: str, cafile: str):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("experimental server restricted to loopback")
        return await asyncio.start_server(
            self._handle, host, port, ssl=server_context(certfile, keyfile, cafile),
            ssl_handshake_timeout=5, limit=64 * 1024,
        )
