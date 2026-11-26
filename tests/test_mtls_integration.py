"""End-to-end mTLS/TCP integration tests with disposable OpenSSL test certificates.

Requires the openssl executable. Certificates are generated at test time and
never committed. These tests do not exercise QUIC or real robot hardware.
"""
import asyncio
import hashlib
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.core import ACTION_REQUEST, ACTION_RESULT, Frame, encode, read_frame
from physical_protocols.profiles import Action
from physical_protocols.secure_server import serve
from physical_protocols.tls_transport import client_context

def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)

def make_ca(root, name):
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={name}", "-keyout", f"{name}.key",
            "-out", f"{name}.pem", cwd=root)

def make_cert(root, name, ca, san=None):
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
            "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=root)
    if san:
        (root / f"{name}.ext").write_text(f"subjectAltName={san}\n")
    args = ["x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem",
            "-CAkey", f"{ca}.key", "-CAcreateserial", "-days", "1",
            "-out", f"{name}.pem"]
    if san:
        args += ["-extfile", f"{name}.ext"]
    openssl(*args, cwd=root)

@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class MutualTlsIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        make_ca(self.root, "ca")
        make_ca(self.root, "rogue")
        make_cert(self.root, "server", "ca", "DNS:localhost")
        make_cert(self.root, "client", "ca")
        make_cert(self.root, "outsider", "ca")
        make_cert(self.root, "rogueclient", "rogue")
        cert_der = __import__("ssl").PEM_cert_to_DER_cert(
            (self.root / "client.pem").read_text())
        self.subject = hashlib.sha256(cert_der).hexdigest()
        self.policy = CapabilityPolicy([Capability(self.subject, "inspect", "sim-room")])
        self.server = await serve("127.0.0.1", 0, str(self.root / "server.pem"),
                                  str(self.root / "server.key"),
                                  str(self.root / "ca.pem"), self.policy)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.tmp.cleanup()

    def context(self, name, ca="ca"):
        return client_context(str(self.root / f"{name}.pem"),
                              str(self.root / f"{name}.key"),
                              str(self.root / f"{ca}.pem"))

    async def connect(self, context, hostname="localhost"):
        return await asyncio.wait_for(asyncio.open_connection(
            "127.0.0.1", self.port, ssl=context, server_hostname=hostname), timeout=5)

    async def test_valid_client_authorized(self):
        reader, writer = await self.connect(self.context("client"))
        writer.write(encode(Frame(ACTION_REQUEST, 7, 1, Action("inspect", "sim-room").serialize())))
        await writer.drain()
        result = await asyncio.wait_for(read_frame(reader), timeout=5)
        self.assertEqual(result.kind, ACTION_RESULT)
        self.assertEqual(result.payload, b"simulated-only")
        writer.close()
        await writer.wait_closed()

    async def test_wrong_server_hostname_rejected(self):
        with self.assertRaises((OSError, __import__("ssl").SSLError)):
            await self.connect(self.context("client"), hostname="not-localhost")

    async def test_untrusted_server_ca_rejected(self):
        with self.assertRaises((OSError, __import__("ssl").SSLError)):
            await self.connect(self.context("client", ca="rogue"))

    async def test_untrusted_client_rejected(self):
        # TLS may report handshake success to the client before the server
        # finishes rejecting its certificate; assert no application response.
        try:
            reader, writer = await self.connect(self.context("rogueclient", ca="ca"))
            writer.write(encode(Frame(ACTION_REQUEST, 1, 1, Action("inspect", "sim-room").serialize())))
            await writer.drain()
            with self.assertRaises((OSError, asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError)):
                await asyncio.wait_for(read_frame(reader), timeout=5)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        except (OSError, __import__("ssl").SSLError):
            pass

    async def test_trusted_but_unauthorized_client_rejected(self):
        reader, writer = await self.connect(self.context("outsider"))
        writer.write(encode(Frame(ACTION_REQUEST, 1, 1, Action("inspect", "sim-room").serialize())))
        await writer.drain()
        with self.assertRaises((OSError, asyncio.IncompleteReadError, ConnectionError)):
            await asyncio.wait_for(read_frame(reader), timeout=5)
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

if __name__ == "__main__":
    unittest.main()
