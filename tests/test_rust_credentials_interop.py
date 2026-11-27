"""Python/Rust interoperability for durable revocation, rotation and CRLs.

* One SQLite credential store is written by either language and enforced by
  the other with identical results, including a randomized differential run.
* One OpenSSL-issued CRL is enforced identically by the Python mTLS server
  (OpenSSL) and the Rust QUIC server's verifier (rustls/webpki).
"""
import asyncio
import json
import os
import pathlib
import random
import shutil
import subprocess
import tempfile
import unittest

from physical_protocols.credential_store import CredentialRejected, CredentialStore
import pki_rotation

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOW = 1_700_000_000_000


@unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable")
class RustCredentialInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                        str(ROOT / "rust/quic/Cargo.toml"), "--bin", "mpcc-credentials"],
                       check=True, timeout=600)
        cls.binary = str(ROOT / "rust/quic/target/debug/mpcc-credentials")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.temp.name, "credentials.sqlite")

    def tearDown(self):
        self.temp.cleanup()

    def rust(self, *args):
        return subprocess.run([self.binary, *map(str, args)], capture_output=True, text=True, timeout=30)

    def rust_store(self, now, *args):
        """Rust result: parsed JSON (or True for silent success), None when refused."""
        result = self.rust("store", self.db, now, *args)
        if result.returncode == 0:
            return json.loads(result.stdout) if result.stdout.strip() else True
        self.assertIn(result.returncode, (2, 64), result.stderr)
        return None

    def python_store(self, now, op, *args):
        store = CredentialStore(self.db)
        try:
            if op == "resolve":
                return {"principal": store.resolve(args[0], now)}
            if op == "revoke":
                store.revoke(args[0], now, *args[1:])
                return True
            if op == "revoke-principal":
                return {"revoked": store.revoke_principal(args[0], now, *args[1:])}
            return {"principal": store.rotate(args[0], args[1], int(args[2]), now)}
        except (CredentialRejected, ValueError):
            return None
        finally:
            store.close()

    def test_python_writes_rust_enforces(self):
        self.python_store(NOW, "rotate", "a", "b", 1_000)
        self.python_store(NOW, "revoke", "x", "compromised")
        self.assertEqual(self.rust_store(NOW + 1, "resolve", "b"), {"principal": "a"})
        self.assertEqual(self.rust_store(NOW + 999, "resolve", "a"), {"principal": "a"})
        self.assertIsNone(self.rust_store(NOW + 1_000, "resolve", "a"))
        self.assertIsNone(self.rust_store(NOW + 1, "resolve", "x"))
        self.assertIsNone(self.rust_store(NOW + 1, "rotate", "x", "y", 0))
        self.assertEqual(self.rust_store(NOW + 1, "resolve", "unknown"), {"principal": "unknown"})

    def test_principal_revocation_is_identical(self):
        for writer, reader in ((self.python_store, self.rust_store), (self.rust_store, self.python_store)):
            if os.path.exists(self.db):
                os.unlink(self.db)
            self.assertEqual(writer(NOW, "rotate", "a", "b", 1_000), {"principal": "a"})
            self.assertEqual(writer(NOW + 1, "rotate", "b", "c", 1_000), {"principal": "a"})
            self.assertIsNone(writer(NOW + 2, "revoke-principal", "c"))  # a rotated key, not a principal
            self.assertEqual(writer(NOW + 2, "revoke-principal", "a", "lost"), {"revoked": ["a", "b", "c"]})
            for fingerprint in "abc":
                self.assertIsNone(reader(NOW + 3, "resolve", fingerprint))
            self.assertEqual(reader(NOW + 3, "resolve", "d"), {"principal": "d"})

    def test_rust_writes_python_enforces(self):
        self.assertEqual(self.rust_store(NOW, "rotate", "a", "b", 1_000), {"principal": "a"})
        self.assertTrue(self.rust_store(NOW, "revoke", "b", "lost"))
        self.assertIsNone(self.python_store(NOW + 1, "resolve", "b"))
        self.assertEqual(self.python_store(NOW + 1, "resolve", "a"), {"principal": "a"})
        self.assertIsNone(self.python_store(NOW + 5_000, "resolve", "a"))
        # A Rust write at a later clock moves the shared high-water mark past the
        # retirement, so Python refuses the retired key even with a rolled-back clock.
        self.assertEqual(self.python_store(NOW - 10_000, "resolve", "a"), {"principal": "a"})
        self.assertTrue(self.rust_store(NOW + 2_000, "revoke", "z"))
        self.assertIsNone(self.python_store(NOW - 10_000, "resolve", "a"))
        listed = [json.loads(line) for line in self.rust("store", self.db, "list").stdout.splitlines()]
        python = [r.__dict__ for r in CredentialStore(self.db).records()]
        self.assertEqual(listed, python)

    def test_randomized_differential_agreement(self):
        rng = random.Random(20261126)
        keys = [f"k{i}" for i in range(8)]
        now = NOW
        for step in range(150):
            now += rng.choice([0, 1, 10, 100, 1_000])
            clock = now - rng.choice([0, 0, 0, 5_000])  # occasional clock rollback
            op = rng.choice(["rotate", "rotate", "revoke", "resolve"])
            args = {"rotate": lambda: (rng.choice(keys), rng.choice(keys), rng.choice([0, 50, 500, 5_000])),
                    "revoke": lambda: (rng.choice(keys),),
                    "resolve": lambda: (rng.choice(keys),)}[op]()
            writer = rng.choice(["python", "rust"])
            if writer == "python":
                self.python_store(clock, op, *args)
            else:
                self.rust_store(clock, op, *args)
            for key in keys:
                with self.subTest(step=step, key=key):
                    self.assertEqual(self.python_store(now, "resolve", key),
                                     self.rust_store(now, "resolve", key))

    # -- one CRL, two TLS stacks ----------------------------------------------
    @unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
    def test_same_crl_same_decisions(self):
        root = pathlib.Path(self.temp.name) / "pki"
        root.mkdir()
        pki_rotation.build(root)
        cases = []
        for revoked in ((), ("client",)):
            pki_rotation.publish_crl(root, *revoked)
            for ca, crl, who in (("ca.pem", "ca.crl", "client"), ("ca.pem", "ca.crl", "outsider"),
                                 ("ca.pem", None, "client"), ("both.pem", "ca.crl", "client_ca2"),
                                 ("both.pem", None, "client_ca2"), ("ca.pem", "ca.crl", "client_ca2")):
                python = asyncio.run(pki_rotation.python_accepts(root, ca, crl, who))
                result = self.rust("verify-chain", root / ca, root / crl if crl else "-", root / f"{who}.pem")
                self.assertIn(result.returncode, (0, 2), result.stderr)
                cases.append(((revoked, ca, crl, who), python, result.returncode == 0))
        for case, python, rust in cases:
            with self.subTest(case=case):
                self.assertEqual(python, rust)
        decisions = {case: python for case, python, _ in cases}
        self.assertTrue(decisions[((), "ca.pem", "ca.crl", "client")])
        self.assertFalse(decisions[(("client",), "ca.pem", "ca.crl", "client")])
        self.assertTrue(decisions[(("client",), "ca.pem", "ca.crl", "outsider")])
        self.assertTrue(decisions[(("client",), "ca.pem", None, "client")])
        self.assertFalse(decisions[((), "both.pem", "ca.crl", "client_ca2")])  # unknown status
        self.assertFalse(decisions[((), "ca.pem", "ca.crl", "client_ca2")])    # untrusted CA

        # An expired CRL refuses even unrevoked clients in both stacks.
        pki_rotation.openssl("ca", "-config", "ca.cnf", "-keyfile", "ca.key", "-cert", "ca.pem",
                             "-gencrl", "-crlsec", "1", "-out", "ca.crl", cwd=root)
        import time
        time.sleep(2.1)
        self.assertFalse(asyncio.run(pki_rotation.python_accepts(root, "ca.pem", "ca.crl", "outsider")))
        self.assertEqual(self.rust("verify-chain", root / "ca.pem", root / "ca.crl", root / "outsider.pem").returncode, 2)


if __name__ == "__main__":
    unittest.main()
