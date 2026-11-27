"""Python/Rust interoperability for the MRP lifecycle over Unix domain sockets.

A Python client drives the Rust server, then a Rust client drives the Python
server on the same socket path and the same SQLite ledger, so both
implementations agree on framing, peer-credential identity and replay state.
"""
import asyncio
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.command_lifecycle import CommandState
from physical_protocols.lifecycle_server import LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.unix_transport import unix_identity
from test_unix_transport import session, submit, op

ROOT = pathlib.Path(__file__).resolve().parents[1]
UID = os.geteuid()
ME = unix_identity(UID)


def now_ms():
    return int(time.time() * 1000)


@unittest.skipUnless(shutil.which("cargo") and hasattr(socket, "SO_PEERCRED"), "Cargo and Linux required")
class RustUnixInteropTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                        str(ROOT / "rust/quic/Cargo.toml"), "--bin", "mpcc-lifecycle"],
                       check=True, timeout=600)
        cls.binary = str(ROOT / "rust/quic/target/debug/mpcc-lifecycle")

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sock = str(pathlib.Path(self.tmp.name) / "mrp.sock")
        self.db = str(pathlib.Path(self.tmp.name) / "lifecycle.sqlite")

    async def asyncTearDown(self):
        self.tmp.cleanup()

    def start_rust(self):
        proc = subprocess.Popen([self.binary, "serve-unix", self.sock, self.db], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        def cleanup():
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for pipe in (proc.stdin, proc.stdout):
                pipe.close()
        self.addCleanup(cleanup)
        self.assertEqual(proc.stdout.readline().strip(), "ready")
        return proc

    def stop_rust(self, proc):
        proc.stdin.close()
        self.assertEqual(proc.wait(timeout=30), 0)
        proc.stdout.close()

    def rust_client(self, *envelopes):
        args = [json.dumps(e).encode().hex() for e in envelopes]
        result = subprocess.run([self.binary, "client-unix", self.sock, *args],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    async def test_python_client_rust_server_then_rust_client_python_server(self):
        proc = self.start_rust()
        replies = await session(self.sock, submit("shared"), op("status", "shared"), submit("gone"),
                                op("cancel", "gone"))
        self.assertEqual([r["state"] for r in replies], ["accepted", "accepted", "accepted", "cancelled"])
        self.assertEqual(await session(self.sock, submit("shared")), [None])  # replay
        self.assertEqual(await session(self.sock, submit("x", name="stop")), [None])  # not granted
        self.stop_rust(proc)
        self.assertFalse(os.path.lexists(self.sock), "Rust server removed its socket")

        ledger = CommandLedger(self.db, now_ms=now_ms())
        try:
            self.assertEqual(ledger.status(ME, "shared", now_ms=now_ms()).state, CommandState.ACCEPTED)
            app = LifecycleServer(CapabilityPolicy([Capability(ME, "inspect", "sim-room")]), ledger)
            async with await app.serve_unix(self.sock, [UID]):
                replies = await asyncio.to_thread(
                    self.rust_client, op("status", "shared"), op("status", "gone"), submit("py"), op("cancel", "py"))
                self.assertEqual([r and r["state"] for r in replies], ["accepted", "cancelled", "accepted", "cancelled"])
                self.assertEqual(await asyncio.to_thread(self.rust_client, submit("shared"), op("status", "shared")),
                                 [None])
        finally:
            ledger.close()

        # And back to Rust: the Python-written rows are enforced there too.
        proc = self.start_rust()
        replies = await session(self.sock, op("status", "py"), submit("py"))
        self.assertEqual(replies, [{"command_id": "py", "state": "cancelled"}, None])
        self.stop_rust(proc)


if __name__ == "__main__":
    unittest.main()
