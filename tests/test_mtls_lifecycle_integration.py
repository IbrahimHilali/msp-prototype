"""Authenticated MSP/MRP lifecycle over real mTLS: reconnect, restart and recovery.

Disposable OpenSSL certificates; loopback only; no hardware is ever actuated.
"""
import asyncio
import hashlib
import json
import pathlib
import shutil
import ssl
import tempfile
import time
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.command_lifecycle import CommandState
from physical_protocols.core import ACTION_REQUEST, ACTION_RESULT, OBSERVATION, Frame, encode, read_frame
from physical_protocols.lifecycle_server import LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.observation_store import ObservationStateStore
from physical_protocols.profiles import Observation
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.tls_transport import client_context
from test_mtls_integration import make_ca, make_cert


def now_ms():
    return int(time.time() * 1000)


def fingerprint(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class AuthenticatedLifecycleTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = pathlib.Path(tmp.name)
        make_ca(cls.root, "ca")
        make_cert(cls.root, "server", "ca", "DNS:localhost")
        for name in ("client", "outsider", "sensor"):
            make_cert(cls.root, name, "ca")
        cls.peer = fingerprint(cls.root / "client.pem")
        cls.sensor_peer = fingerprint(cls.root / "sensor.pem")

    async def asyncSetUp(self):
        self.state = tempfile.TemporaryDirectory()
        self.ledger_path = str(pathlib.Path(self.state.name) / "lifecycle.sqlite")
        self.policy = CapabilityPolicy([Capability(self.peer, "inspect", "sim-room")])
        self.ledger = None
        self.server = None
        await self.start()

    async def asyncTearDown(self):
        await self.stop()
        self.state.cleanup()

    async def start(self):
        self.ledger = CommandLedger(self.ledger_path, now_ms=now_ms())
        self.app = LifecycleServer(self.policy, self.ledger)
        self.server = await self.app.serve("127.0.0.1", 0, self.root / "server.pem",
                                           self.root / "server.key", self.root / "ca.pem")
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        if self.ledger is not None:
            self.ledger.close()

    async def restart(self):
        await self.stop()
        await self.start()

    async def session(self, *envelopes, name="client"):
        """Send envelopes on one TLS session; return decoded replies until the server closes."""
        context = client_context(self.root / f"{name}.pem", self.root / f"{name}.key",
                                 self.root / "ca.pem")
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.port, ssl=context, server_hostname="localhost")
        replies = []
        try:
            for seq, envelope in enumerate(envelopes, 1):
                writer.write(encode(Frame(ACTION_REQUEST, 1, seq, json.dumps(envelope).encode())))
                await writer.drain()
                try:
                    frame = await asyncio.wait_for(read_frame(reader), timeout=5)
                except (asyncio.IncompleteReadError, ConnectionError, OSError):
                    replies.append(None)
                    break
                self.assertEqual((frame.kind, frame.sequence), (ACTION_RESULT, seq))
                replies.append(json.loads(frame.payload))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass
        return replies

    @staticmethod
    def submit(ident, deadline_ms=None, name="inspect", target="sim-room"):
        return {"op": "submit", "command_id": ident,
                "deadline_ms": deadline_ms if deadline_ms is not None else now_ms() + 60_000,
                "action": {"name": name, "target": target}}

    @staticmethod
    def op(kind, ident):
        return {"op": kind, "command_id": ident}

    async def test_submit_status_cancel_on_one_session(self):
        replies = await self.session(self.submit("a"), self.op("status", "a"), self.op("cancel", "a"),
                                     self.op("status", "a"))
        self.assertEqual([r["state"] for r in replies], ["accepted", "accepted", "cancelled", "cancelled"])

    async def test_state_survives_reconnect(self):
        self.assertEqual((await self.session(self.submit("b")))[0]["state"], "accepted")
        self.ledger.transition(self.peer, "b", CommandState.RUNNING, now_ms=now_ms())
        self.assertEqual(await self.session(self.op("status", "b")), [{"command_id": "b", "state": "running"}])
        self.ledger.transition(self.peer, "b", CommandState.SUCCEEDED, now_ms=now_ms())
        self.assertEqual((await self.session(self.op("status", "b")))[0]["state"], "succeeded")
        # Reconnect with a replayed submit is rejected; status still answers afterwards.
        self.assertEqual(await self.session(self.submit("b")), [None])
        self.assertEqual((await self.session(self.op("status", "b")))[0]["state"], "succeeded")

    async def test_state_restored_after_server_restart(self):
        await self.session(self.submit("queued"), self.submit("active"))
        self.ledger.transition(self.peer, "active", CommandState.RUNNING, now_ms=now_ms())
        await self.restart()
        replies = await self.session(self.op("status", "queued"), self.op("status", "active"))
        self.assertEqual([r["state"] for r in replies], ["accepted", "failed"])
        self.assertEqual(await self.session(self.submit("queued")), [None])
        self.assertEqual((await self.session(self.op("cancel", "queued")))[0]["state"], "cancelled")

    async def test_other_certificate_cannot_observe_or_cancel(self):
        await self.session(self.submit("mine"))
        for envelope in (self.op("status", "mine"), self.op("cancel", "mine"), self.submit("theirs")):
            with self.subTest(envelope=envelope["op"]):
                self.assertEqual(await self.session(envelope, name="outsider"), [None])
        self.assertEqual((await self.session(self.op("status", "mine")))[0]["state"], "accepted")

    async def test_rejections_close_session_without_reply(self):
        cases = [
            self.submit("x", name="stop"),                      # not granted
            self.submit("x", target="other-room"),              # not granted
            self.submit("x", deadline_ms=now_ms() - 1),         # expired
            self.submit("x", deadline_ms=now_ms() + 3_600_000), # beyond lifetime bound
            {"op": "execute", "command_id": "x"},               # remote peers cannot drive execution
            {"op": "status", "command_id": "x", "extra": 1},    # unexpected field
            self.op("status", "never-submitted"),
        ]
        for envelope in cases:
            with self.subTest(envelope=envelope):
                self.assertEqual(await self.session(envelope), [None])
        # None of those consumed the ID.
        self.assertEqual((await self.session(self.submit("x")))[0]["state"], "accepted")

    async def test_rejection_ends_session_but_reconnect_recovers(self):
        replies = await self.session(self.submit("r"), self.submit("r"), self.op("status", "r"))
        self.assertEqual(replies, [{"command_id": "r", "state": "accepted"}, None])
        self.assertEqual((await self.session(self.op("status", "r")))[0]["state"], "accepted")

    async def test_revocation_blocks_every_operation(self):
        await self.session(self.submit("rev"))
        self.policy.revoke(self.peer)
        for envelope in (self.op("status", "rev"), self.op("cancel", "rev"), self.submit("rev2")):
            with self.subTest(op=envelope["op"]):
                self.assertEqual(await self.session(envelope), [None])
        self.assertEqual(self.ledger.status(self.peer, "rev", now_ms=now_ms()).state, CommandState.ACCEPTED)

    async def test_revoked_sensor_is_refused(self):
        from physical_protocols.core import Frame as F
        receiver = ObservationReceiver({(self.sensor_peer, 7): "temperature"})
        sample = lambda seq: F(OBSERVATION, 7, seq, Observation("temperature", 1.0, "Cel", seq).serialize())
        receiver._accept(self.sensor_peer, sample(1))
        receiver.revoke(self.sensor_peer)
        with self.assertRaises(PermissionError):
            receiver._accept(self.sensor_peer, sample(2))
        self.assertEqual(receiver.status(self.sensor_peer, 7).last_sequence, 1)

    async def test_request_bound_per_session(self):
        from physical_protocols.lifecycle_server import MAX_REQUESTS_PER_SESSION
        envelopes = [self.submit("bound")] + [self.op("status", "bound")] * MAX_REQUESTS_PER_SESSION
        replies = await self.session(*envelopes)
        self.assertEqual(len(replies), MAX_REQUESTS_PER_SESSION + 1)
        self.assertTrue(all(r is not None for r in replies[:MAX_REQUESTS_PER_SESSION]))
        self.assertIsNone(replies[-1])

    async def test_framing_abuse_closes_without_reply(self):
        context = client_context(self.root / "client.pem", self.root / "client.key", self.root / "ca.pem")
        good = encode(Frame(ACTION_REQUEST, 1, 1, json.dumps(self.submit("abuse")).encode()))
        oversized = bytearray(encode(Frame(ACTION_REQUEST, 1, 1, b"")))
        oversized[18:22] = (2**32 - 1).to_bytes(4, "big")
        wrong_kind = bytearray(good)
        wrong_kind[5] = OBSERVATION
        for raw in (bytes(oversized), b"XPCC" + good[4:], bytes(wrong_kind), good[:-1]):
            with self.subTest(raw=raw[:8]):
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", self.port, ssl=context, server_hostname="localhost")
                writer.write(raw)
                await writer.drain()
                if raw == good[:-1]:
                    writer.write_eof() if writer.can_write_eof() else None
                self.assertEqual(await asyncio.wait_for(reader.read(), timeout=10), b"")
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, ConnectionError):
                    pass
        self.assertEqual(await self.session(self.op("status", "abuse")), [None])

    async def test_expiry_observed_after_reconnect(self):
        await self.session(self.submit("short", deadline_ms=now_ms() + 300))
        await asyncio.sleep(0.4)
        self.assertEqual((await self.session(self.op("status", "short")))[0]["state"], "expired")
        self.assertEqual(await self.session(self.op("cancel", "short")), [None])

    async def test_msp_sequence_high_water_survives_receiver_restart(self):
        store_path = str(pathlib.Path(self.state.name) / "msp.sqlite")
        grants = {(self.sensor_peer, 7): "temperature"}

        async def run_receiver():
            store = ObservationStateStore(store_path)
            receiver = ObservationReceiver(grants, store=store)
            server = await receiver.serve("127.0.0.1", 0, self.root / "server.pem",
                                          self.root / "server.key", self.root / "ca.pem")
            return store, receiver, server

        async def publish(port, sequence, value, timestamp):
            context = client_context(self.root / "sensor.pem", self.root / "sensor.key",
                                     self.root / "ca.pem")
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port, ssl=context, server_hostname="localhost")
            writer.write(encode(Frame(OBSERVATION, 7, sequence,
                                      Observation("temperature", value, "Cel", timestamp).serialize())))
            await writer.drain()
            await asyncio.wait_for(reader.read(1), timeout=5)
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass

        store, receiver, server = await run_receiver()
        port = server.sockets[0].getsockname()[1]
        await publish(port, 5, 20.0, 1000)
        await publish(port, 6, 21.0, 1001)
        self.assertEqual(receiver.latest(self.sensor_peer, 7).value, 21.0)
        server.close()
        await server.wait_closed()
        store.close()

        store, receiver, server = await run_receiver()
        port = server.sockets[0].getsockname()[1]
        try:
            self.assertEqual(receiver.status(self.sensor_peer, 7).last_sequence, 6)
            await publish(port, 6, 99.0, 1002)  # replayed sequence after restart
            await publish(port, 7, 99.0, 900)   # timestamp regression after restart
            self.assertIsNone(receiver.latest(self.sensor_peer, 7))
            await publish(port, 9, 22.0, 1003)
            self.assertEqual(receiver.latest(self.sensor_peer, 7).value, 22.0)
            status = receiver.status(self.sensor_peer, 7)
            self.assertEqual((status.accepted, status.gaps, status.last_sequence), (3, 2, 9))
        finally:
            server.close()
            await server.wait_closed()
            store.close()


if __name__ == "__main__":
    unittest.main()
