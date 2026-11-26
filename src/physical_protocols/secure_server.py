"""Reference mutually authenticated TLS/TCP MPCC action endpoint.

NOT QUIC, NOT hard real-time, and NOT safe for physical actuation.
"""
import asyncio
from .core import ACTION_REQUEST, ACTION_RESULT, ERROR, Frame, encode, read_frame
from .profiles import Action
from .authorization import CapabilityPolicy
from .tls_transport import server_context, authorize_peer_action

async def handle_simulated_action(reader, writer, policy: CapabilityPolicy):
    try:
        frame = await asyncio.wait_for(read_frame(reader), timeout=5)
        if frame.kind != ACTION_REQUEST:
            raise ValueError("action request required")
        action = Action.parse(frame.payload)
        authorize_peer_action(writer, action, policy)
        result = Frame(ACTION_RESULT, frame.stream_id, frame.sequence, b"simulated-only")
        writer.write(encode(result))
        await asyncio.wait_for(writer.drain(), timeout=5)
    except (Exception, asyncio.CancelledError):
        # Fail closed. Do not reflect policy or certificate details to the peer.
        raise
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=5)
        except (OSError, ConnectionError, asyncio.TimeoutError):
            pass

async def serve(host: str, port: int, certfile: str, keyfile: str,
                cafile: str, policy: CapabilityPolicy):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("experimental server restricted to loopback")
    tls = server_context(certfile, keyfile, cafile)
    return await asyncio.start_server(
        lambda r, w: handle_simulated_action(r, w, policy),
        host, port, ssl=tls, ssl_handshake_timeout=5,
        limit=64 * 1024,
    )
