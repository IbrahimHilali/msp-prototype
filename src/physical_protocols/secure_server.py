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
from .command_lifecycle import SimulatedCommand, CommandState
from .tls_transport import verified_peer_fingerprint

async def handle_simulated_action(reader, writer, policy: CapabilityPolicy,
                                  replay: ReplayLedger = None, lifecycle: dict = None):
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
            if lifecycle is not None:
                # Only accepted-for-simulation; no execution or hardware side effects.
                import json
                import time
                data = json.loads(frame.payload)
                cmd = SimulatedCommand(data["command_id"], data["deadline_ms"])
                cmd.transition(CommandState.ACCEPTED, now_ms=int(time.time() * 1000))
                lifecycle[(verified_peer_fingerprint(writer), cmd.command_id)] = cmd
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
                cafile: str, policy: CapabilityPolicy, replay: ReplayLedger = None,
                lifecycle: dict = None):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("experimental server restricted to loopback")
    tls = server_context(certfile, keyfile, cafile)
    return await asyncio.start_server(
        lambda r, w: handle_simulated_action(r, w, policy, replay, lifecycle),
        host, port, ssl=tls, ssl_handshake_timeout=5,
        limit=64 * 1024,
    )
