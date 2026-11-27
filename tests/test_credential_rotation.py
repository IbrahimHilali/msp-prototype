"""Durable revocation, X.509 CRLs and zero-downtime key rotation over real mTLS.

Disposable OpenSSL PKI; loopback only; no hardware is ever actuated.
"""
import asyncio
from contextlib import closing
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.core import ACTION_REQUEST, OBSERVATION, Frame, encode, read_frame
from physical_protocols.credential_store import (CredentialRejected, CredentialStore,
                                                 CredentialStoreCorrupted, MAX_GRACE_MS)
from physical_protocols.lifecycle_server import LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.observation_store import ObservationStateStore
from physical_protocols.profiles import Observation
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.tls_rotation import ReloadableServerContext
from physical_protocols.tls_transport import client_context
import pki_rotation
from pki_rotation import fingerprint, publish_crl

ROOT = pathlib.Path(__file__).resolve().parents[1]


def now_ms():
    return int(time.time() * 1000)


class CredentialStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(pathlib.Path(self.tmp.name) / "credentials.sqlite")

    def tearDown(self):
        self.tmp.cleanup()

    def test_revocation_is_durable_and_permanent(self):
        store = CredentialStore(self.path)
        self.assertEqual(store.resolve("a", 10), "a")
        store.revoke("a", 10, "compromised")
        store.revoke("a", 20, "again")
        with self.assertRaises(CredentialRejected):
            store.resolve("a", 11)
        with self.assertRaises(CredentialRejected):
            store.rotate("a", "b", 0, 12)  # a revoked key cannot hand over its principal
        store.close()
        store = CredentialStore(self.path)
        with self.assertRaises(CredentialRejected):
            store.resolve("a", 30)
        record = store.records()[0]
        self.assertEqual((record.revoked_at_ms, record.reason), (10, "compromised"))
        store.close()

    def test_rotation_overlaps_then_retires_and_resists_rollback(self):
        s = CredentialStore()
        self.assertEqual(s.rotate("a", "b", 100, 1_000), "a")
        self.assertEqual((s.resolve("a", 1_099), s.resolve("b", 1_099)), ("a", "a"))
        with self.assertRaises(CredentialRejected):
            s.resolve("a", 1_100)
        self.assertEqual(s.rotate("b", "c", 0, 2_000), "a")
        self.assertEqual(s.resolve("c", 2_000), "a")
        for fp, clock in (("b", 2_000), ("a", 0), ("b", 1_500)):
            with self.subTest(fp=fp, clock=clock), self.assertRaises(CredentialRejected):
                s.resolve(fp, clock)
        with self.assertRaises(CredentialRejected):
            s.rotate("x", "c", 0, 2_001)
        for bad in (("c", "c", 0), ("c", "d", MAX_GRACE_MS + 1), ("c", "d", -1), ("c", "", 0), ("c", "d", 1.0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.rotate(*bad, 2_001)
        s.revoke("c", 2_002)
        for fp in ("a", "c"):
            with self.assertRaises(CredentialRejected):
                s.resolve(fp, 2_003)

    def test_corrupted_store_fails_closed(self):
        CredentialStore(self.path).close()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO msp_credentials VALUES ('a', '', NULL, NULL, NULL)")
        store = CredentialStore(self.path)
        with self.assertRaises(CredentialStoreCorrupted):
            store.resolve("a", 1)
        policy = CapabilityPolicy([Capability("a", "inspect", "sim")], store)
        with self.assertRaises(PermissionError):
            policy.check_not_revoked("a")
        store.close()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE msp_credential_meta SET schema_version = 99")
        with self.assertRaises(CredentialStoreCorrupted):
            CredentialStore(self.path)

    def test_store_is_opened_with_synchronous_extra(self):
        # A power cut must not roll back an acknowledged revocation.
        store = CredentialStore(self.path)
        self.assertEqual(store._db.execute("PRAGMA synchronous").fetchone()[0], 3)
        store.close()

    def test_revoking_a_principal_revokes_its_rotated_keys(self):
        s = CredentialStore(self.path)
        s.rotate("a", "b", 100, 1_000)
        s.rotate("b", "c", 100, 1_001)
        s.revoke("a", 1_002)  # only the original certificate
        self.assertEqual(s.resolve("c", 1_003), "a")
        with self.assertRaises(ValueError):
            s.revoke_principal("b", 1_003)  # a rotated key, not a principal
        self.assertEqual(s.revoke_principal("a", 1_004, "lost device"), ["a", "b", "c"])
        s.close()
        s = CredentialStore(self.path)
        for fp in "abc":
            with self.subTest(fp=fp), self.assertRaises(CredentialRejected):
                s.resolve(fp, 1_005)
        self.assertEqual(s.revoke_principal("z", 1_006), ["z"])
        with self.assertRaises(CredentialRejected):
            s.rotate("z", "y", 0, 1_007)
        s.close()
        result = subprocess.run([sys.executable, "-m", "physical_protocols.credential_store",
                                 self.path, "revoke-principal", "q"], capture_output=True, text=True, timeout=30)
        self.assertEqual((result.returncode, json.loads(result.stdout)), (0, {"revoked": ["q"]}))

    def test_cli_revokes_for_a_running_policy(self):
        store = CredentialStore(self.path)
        policy = CapabilityPolicy([Capability("a" * 64, "inspect", "sim")], store)
        policy.check_not_revoked("a" * 64)
        result = subprocess.run([sys.executable, "-m", "physical_protocols.credential_store",
                                 self.path, "revoke", "a" * 64, "lost laptop"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.assertRaises(PermissionError):
            policy.check_not_revoked("a" * 64)
        result = subprocess.run([sys.executable, "-m", "physical_protocols.credential_store",
                                 self.path, "resolve", "a" * 64], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        store.close()


@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class RotationOverMutualTlsTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.pki_root = pathlib.Path(tmp.name)
        pki_rotation.build(cls.pki_root)

    async def asyncSetUp(self):
        # Each test gets its own copy because CRL tests mutate the CA database.
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name) / "pki"
        shutil.copytree(self.pki_root, self.root)
        self.store_path = str(self.root / "credentials.sqlite")
        self.old_fp = fingerprint(self.root / "client.pem")
        self.new_fp = fingerprint(self.root / "client2.pem")
        self.ledger = CommandLedger(str(self.root / "lifecycle.sqlite"), now_ms=now_ms())
        self.servers = []

    async def asyncTearDown(self):
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.ledger.close()
        self.tmp.cleanup()

    async def start(self, store, tls):
        policy = CapabilityPolicy([Capability(self.old_fp, "inspect", "sim-room"),
                                   Capability(fingerprint(self.root / "outsider.pem"), "inspect", "sim-room")], store)
        server = await LifecycleServer(policy, self.ledger).serve("127.0.0.1", 0, tls=tls.context)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    def tls(self, server="server", ca="ca.pem", crl="ca.crl"):
        return ReloadableServerContext(self.root / f"{server}.pem", self.root / f"{server}.key",
                                       self.root / ca, crl and self.root / crl)

    async def open(self, port, who="client", trust="ca.pem"):
        ctx = client_context(self.root / f"{who}.pem", self.root / f"{who}.key", self.root / trust)
        return await asyncio.wait_for(asyncio.open_connection(
            "127.0.0.1", port, ssl=ctx, server_hostname="localhost"), 5)

    @staticmethod
    async def call(conn, envelope, seq=1):
        reader, writer = conn
        try:
            writer.write(encode(Frame(ACTION_REQUEST, 1, seq, json.dumps(envelope).encode())))
            await writer.drain()
            return json.loads((await asyncio.wait_for(read_frame(reader), 5)).payload)["state"]
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError):
            return None

    async def once(self, port, envelope, who="client", trust="ca.pem"):
        try:
            conn = await self.open(port, who, trust)
        except OSError:
            return None
        try:
            return await self.call(conn, envelope)
        finally:
            conn[1].close()

    @staticmethod
    def submit(command_id):
        return {"op": "submit", "command_id": command_id, "deadline_ms": now_ms() + 60_000,
                "action": {"name": "inspect", "target": "sim-room"}}

    @staticmethod
    def status(command_id):
        return {"op": "status", "command_id": command_id}

    @staticmethod
    def server_fp(conn):
        import hashlib
        return hashlib.sha256(conn[1].get_extra_info("ssl_object").getpeercert(binary_form=True)).hexdigest()

    async def test_crl_reload_refuses_revoked_client_without_restart(self):
        tls = self.tls()
        port = await self.start(CredentialStore(), tls)
        conn = await self.open(port)
        self.assertEqual(await self.call(conn, self.submit("before")), "accepted")
        publish_crl(self.root, "client")
        tls.reload()  # same paths, re-read: picks up the new CRL
        self.assertIsNone(await self.once(port, self.status("before")))
        self.assertEqual(await self.once(port, self.submit("o"), who="outsider"), "accepted")
        # The open session predates the reload and keeps working at the TLS
        # layer; durable revocation is what closes it (next test).
        self.assertEqual(await self.call(conn, self.status("before"), 2), "accepted")
        conn[1].close()

    async def test_bad_reload_keeps_previous_credentials(self):
        tls = self.tls()
        port = await self.start(CredentialStore(), tls)
        (self.root / "bad.crl").write_text("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n")
        for kwargs in ({"crlfile": self.root / "bad.crl"}, {"crlfile": self.root / "missing.crl"},
                       {"certfile": self.root / "server2.pem"}):  # key does not match the cert
            with self.subTest(kwargs=kwargs), self.assertRaises((ssl_error(), OSError)):
                tls.reload(**kwargs)
        self.assertEqual(tls.generation, 1)
        conn = await self.open(port)
        self.assertEqual(self.server_fp(conn), fingerprint(self.root / "server.pem"))
        conn[1].close()

    async def test_crl_file_cannot_add_trust_anchors(self):
        # OpenSSL would trust a certificate appended to the CRL file.
        mixed = self.root / "mixed.crl"
        mixed.write_bytes((self.root / "ca.crl").read_bytes() + (self.root / "ca2.pem").read_bytes())
        with self.assertRaises(ValueError):
            self.tls(crl="mixed.crl")
        tls = self.tls()
        with self.assertRaises(ValueError):
            tls.reload(crlfile=mixed)
        self.assertEqual(tls.generation, 1)

    async def test_unknown_revocation_status_is_refused(self):
        # ca2 is trusted but no CRL for it is loaded: OpenSSL cannot get a CRL and refuses.
        tls = self.tls(ca="both.pem")
        port = await self.start(CredentialStore(), tls)
        self.assertIsNone(await self.once(port, self.status("x"), who="client_ca2"))
        tls.reload(crlfile=None)
        self.assertIsNotNone(await self.once(port, self.submit("x"), who="outsider"))

    async def test_server_certificate_rotates_without_dropping_connections(self):
        tls = self.tls()
        port = await self.start(CredentialStore(), tls)
        old = await self.open(port, trust="both.pem")
        self.assertEqual(self.server_fp(old), fingerprint(self.root / "server.pem"))
        self.assertEqual(await self.call(old, self.submit("x")), "accepted")
        tls.reload(certfile=self.root / "server2.pem", keyfile=self.root / "server2.key")
        self.assertEqual(await self.call(old, self.status("x"), 2), "accepted")
        fresh = await self.open(port, trust="both.pem")
        self.assertEqual(self.server_fp(fresh), fingerprint(self.root / "server2.pem"))
        fresh[1].close()
        with self.assertRaises(OSError):  # ssl.SSLCertVerificationError is an OSError
            await self.open(port, trust="ca.pem")
        old[1].close()

    async def test_client_key_rotation_keeps_commands_and_survives_restart(self):
        port = await self.start(CredentialStore(self.store_path), self.tls())
        self.assertEqual(await self.once(port, self.submit("c1")), "accepted")
        self.assertIsNone(await self.once(port, self.status("c1"), who="client2"))
        operator = CredentialStore(self.store_path)  # another handle on the same file
        operator.rotate(self.old_fp, self.new_fp, 400)
        self.assertEqual(await self.once(port, self.status("c1"), who="client2"), "accepted")
        self.assertEqual(await self.once(port, self.submit("c2")), "accepted")
        self.assertIsNone(await self.once(port, self.submit("c2"), who="client2"))  # same principal
        await asyncio.sleep(0.45)
        self.assertIsNone(await self.once(port, self.status("c1")))
        # Restart with a fresh view of the store.
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.servers.clear()
        port = await self.start(CredentialStore(self.store_path), self.tls())
        self.assertIsNone(await self.once(port, self.status("c1")))
        conn = await self.open(port, who="client2")
        self.assertEqual(await self.call(conn, self.status("c2")), "accepted")
        operator.revoke(self.new_fp, reason="lost")
        self.assertIsNone(await self.call(conn, self.status("c2"), 2))  # open session refused
        conn[1].close()
        operator.close()

    async def test_sensor_rotation_keeps_stream_state(self):
        sensor_store = ObservationStateStore(str(self.root / "msp.sqlite"))
        credentials = CredentialStore(self.store_path)
        receiver = ObservationReceiver({(self.old_fp, 7): "temperature"}, sensor_store, credentials)
        sample = lambda seq: Frame(OBSERVATION, 7, seq, Observation("temperature", 1.0, "Cel", seq).serialize())
        receiver._accept(self.old_fp, sample(1))
        with self.assertRaises(PermissionError):
            receiver._accept(self.new_fp, sample(2))
        credentials.rotate(self.old_fp, self.new_fp, 0)
        receiver._accept(self.new_fp, sample(2))
        with self.assertRaises(PermissionError):
            receiver._accept(self.old_fp, sample(3))
        with self.assertRaises(ValueError):  # replayed sequence from the rotated key
            receiver._accept(self.new_fp, sample(2))
        self.assertEqual(receiver.status(self.old_fp, 7).last_sequence, 2)
        receiver.revoke(self.new_fp)
        with self.assertRaises(PermissionError):
            receiver._accept(self.new_fp, sample(3))
        sensor_store.close()
        credentials.close()


def ssl_error():
    import ssl
    return ssl.SSLError


if __name__ == "__main__":
    unittest.main()
