"""Real TLS integration for certificate-bound, durable simulated command admission."""
import asyncio
import hashlib
import json
import pathlib
import ssl
import tempfile
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.core import ACTION_REQUEST, ACTION_RESULT, Frame, encode, read_frame
from physical_protocols.replay_store import ReplayLedger
from physical_protocols.secure_server import serve
from physical_protocols.tls_transport import client_context
from test_mtls_integration import make_ca, make_cert

class ReplayTlsIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.root = root
        make_ca(root, "ca")
        make_cert(root, "server", "ca", "DNS:localhost")
        make_cert(root, "client", "ca")
        make_cert(root, "outsider", "ca")
        peer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(
            (root / "client.pem").read_text())).hexdigest()
        self.policy = CapabilityPolicy([Capability(peer, "inspect", "sim-room")])
        self.ledger_path = str(root / "ledger.sqlite")
        self.ledger = ReplayLedger(self.ledger_path)
        self.server = await serve("127.0.0.1", 0, str(root / "server.pem"),
                                  str(root / "server.key"), str(root / "ca.pem"),
                                  self.policy, replay=self.ledger)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.ledger.close()
        self.tmp.cleanup()

    async def request(self, client, command_id, deadline_ms):
        root = self.root
        tls = client_context(str(root / f"{client}.pem"),
                             str(root / f"{client}.key"), str(root / "ca.pem"))
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.port, ssl=tls, server_hostname="localhost")
        payload = json.dumps({"command_id": command_id, "deadline_ms": deadline_ms,
                              "action": {"name": "inspect", "target": "sim-room"}}).encode()
        writer.write(encode(Frame(ACTION_REQUEST, 1, 1, payload)))
        await writer.drain()
        try:
            result = await asyncio.wait_for(read_frame(reader), timeout=3)
            return result.kind, result.payload
        except (OSError, asyncio.IncompleteReadError, ConnectionError):
            return None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def test_authorized_then_duplicate_and_expired_rejected(self):
        future = 4102444800000  # 2100-01-01 UTC
        self.assertEqual(await self.request("client", "cmd-1", future),
                         (ACTION_RESULT, b"accepted-for-simulation:cmd-1"))
        self.assertIsNone(await self.request("client", "cmd-1", future))
        self.assertIsNone(await self.request("client", "expired", 1))

    async def test_ca_trusted_unauthorized_peer_rejected(self):
        self.assertIsNone(await self.request("outsider", "cmd-2", 4102444800000))

    async def test_restart_retains_replay_claim(self):
        future = 4102444800000
        self.assertEqual((await self.request("client", "cmd-3", future))[0], ACTION_RESULT)
        self.server.close()
        await self.server.wait_closed()
        self.ledger.close()
        self.ledger = ReplayLedger(self.ledger_path)
        self.server = await serve("127.0.0.1", 0, str(self.root / "server.pem"),
                                  str(self.root / "server.key"), str(self.root / "ca.pem"),
                                  self.policy, replay=self.ledger)
        self.port = self.server.sockets[0].getsockname()[1]
        self.assertIsNone(await self.request("client", "cmd-3", future))

    async def test_authenticated_lifecycle_acceptance_only(self):
        from physical_protocols.command_lifecycle import CommandState
        self.server.close()
        await self.server.wait_closed()
        lifecycle = {}
        self.server = await serve("127.0.0.1", 0, str(self.root / "server.pem"),
                                  str(self.root / "server.key"), str(self.root / "ca.pem"),
                                  self.policy, replay=self.ledger, lifecycle=lifecycle)
        self.port = self.server.sockets[0].getsockname()[1]
        result = await self.request("client", "lifecycle-1", 4102444800000)
        self.assertEqual(result[0], ACTION_RESULT)
        self.assertEqual(len(lifecycle), 1)
        command = next(iter(lifecycle.values()))
        self.assertEqual(command.state, CommandState.ACCEPTED)
        self.assertIsNone(await self.request("client", "lifecycle-1", 4102444800000))
        self.assertEqual(len(lifecycle), 1)
