import asyncio
import hashlib
import pathlib
import shutil
import ssl
import tempfile
import unittest

from physical_protocols.core import ACTION_REQUEST, OBSERVATION, Frame, encode
from physical_protocols.profiles import Observation
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.tls_transport import client_context
from test_mtls_integration import make_ca, make_cert


@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class ObservationTlsTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = pathlib.Path(tmp.name)
        make_ca(cls.root, "ca")
        make_cert(cls.root, "server", "ca", "DNS:localhost")
        for name in ("sensor", "other"):
            make_cert(cls.root, name, "ca")
        cls.peer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(
            (cls.root / "sensor.pem").read_text())).hexdigest()

    async def asyncSetUp(self):
        self.receiver = ObservationReceiver({(self.peer, 7): "temperature"})
        self.server = await self.receiver.serve(
            "127.0.0.1", 0, self.root / "server.pem", self.root / "server.key",
            self.root / "ca.pem")
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    async def send(self, sequence, value, *, name="sensor", sensor="temperature",
                   stream=7, kind=OBSERVATION):
        context = client_context(self.root / f"{name}.pem", self.root / f"{name}.key",
                                 self.root / "ca.pem")
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.port, ssl=context, server_hostname="localhost")
        try:
            sample = Observation(sensor, value, "Cel", 100)
            writer.write(encode(Frame(kind, stream, sequence, sample.serialize())))
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(1), timeout=5), b"")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_grant_and_sequence_survive_reconnect(self):
        await self.send(1, 10)
        await self.send(1, 20)
        self.assertEqual(self.receiver.latest(self.peer, 7).value, 10)
        await self.send(2, 30)
        self.assertEqual(self.receiver.latest(self.peer, 7).value, 30)

    async def test_denials_leave_stream_unchanged(self):
        for kwargs in ({"name": "other"}, {"sensor": "pressure"},
                       {"stream": 8}, {"kind": ACTION_REQUEST}):
            with self.subTest(**kwargs):
                await self.send(4, 50, **kwargs)
                self.assertIsNone(self.receiver.latest(self.peer, 7))
        await self.send(1, 10)
        self.assertEqual(self.receiver.latest(self.peer, 7).value, 10)
