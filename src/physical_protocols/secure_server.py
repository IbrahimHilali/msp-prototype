"""Loopback-only experimental mutual-TLS MPCC simulated action endpoint.

This is TLS/TCP, not QUIC; never connect this endpoint to actuators.
"""
import asyncio
from .core import ACTION_REQUEST, ACTION_RESULT, Frame, encode, read_frame
from .profiles import Action
from .authorization import AuthorizationError, CapabilityPolicy
from .tls_transport import TransportAuthenticationError, server_context, authorize_peer_action
from .secure_commands import admit_simulated_command, CommandEnvelopeError
from .replay_store import ReplayLedger, ReplayRejected

async def handle_simulated_action(reader, writer, policy: CapabilityPolicy,
                                  replay: ReplayLedger = None):
    try:
        frame = await asyncio.wait_for(read_frame(reader), timeout=5)
        if frame.kind != ACTION_REQUEST:
            raise ValueError("action request required")
        if replay is None:
            action = Action.parse(frame.payload)
            authorize_peer_action(writer, action, policy)
            result = b"simulated-only"
        else:
            result = admit_simulated_command(writer, frame.payload, policy, replay).encode()
        writer.write(encode(Frame(ACTION_RESULT, frame.stream_id,
                                  frame.sequence, result)))
        await asyncio.wait_for(writer.drain(), timeout=5)
    except (AuthorizationError, TransportAuthenticationError, ReplayRejected,
            CommandEnvelopeError, ValueError,
            asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
        # Close without an application response; never disclose policy details.
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=5)
        except (OSError, ConnectionError, asyncio.TimeoutError):
            pass

async def serve(host: str, port: int, certfile: str, keyfile: str,
                cafile: str, policy: CapabilityPolicy, replay: ReplayLedger = None):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("experimental server restricted to loopback")
    tls = server_context(certfile, keyfile, cafile)
    return await asyncio.start_server(
        lambda r, w: handle_simulated_action(r, w, policy, replay),
        host, port, ssl=tls, ssl_handshake_timeout=5,
        limit=64 * 1024,
    )
