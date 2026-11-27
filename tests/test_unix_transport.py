"""MSP/MRP lifecycle over Unix domain sockets with kernel peer-credential authentication.

Linux only (``SO_PEERCRED``). Tests that switch to another UID need root and
are skipped otherwise. No hardware is ever actuated.
"""
import asyncio
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.command_lifecycle import CommandState
from physical_protocols.core import ACTION_REQUEST, ACTION_RESULT, OBSERVATION, Frame, encode, read_frame
from physical_protocols.lifecycle_server import MAX_REQUESTS_PER_SESSION, LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.observation_store import ObservationStateStore
from physical_protocols.profiles import Observation
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.unix_transport import (MAX_SOCKET_PATH_BYTES, UnixPeerPolicy, bind_unix_socket,
                                               unix_identity)

UID = os.geteuid()
ME = unix_identity(UID)
OTHER_UID = 65534  # "nobody"
LINUX = hasattr(socket, "SO_PEERCRED")


def now_ms():
    return int(time.time() * 1000)


def submit(ident, deadline_ms=None, name="inspect", target="sim-room"):
    return {"op": "submit", "command_id": ident,
            "deadline_ms": deadline_ms if deadline_ms is not None else now_ms() + 60_000,
            "action": {"name": name, "target": target}}


def op(kind, ident):
    return {"op": kind, "command_id": ident}


async def session(path, *envelopes):
    """Send envelopes on one connection; return decoded replies (None once the server closes)."""
    reader, writer = await asyncio.open_unix_connection(path)
    replies = []
    try:
        for seq, envelope in enumerate(envelopes, 1):
            try:
                writer.write(encode(Frame(ACTION_REQUEST, 1, seq, json.dumps(envelope).encode())))
                await writer.drain()
                frame = await asyncio.wait_for(read_frame(reader), timeout=5)
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                replies.append(None)
                break
            assert (frame.kind, frame.sequence) == (ACTION_RESULT, seq)
            replies.append(json.loads(frame.payload))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ConnectionError):
            pass
    return replies


# A dependency-free client run as another UID in a subprocess.
FOREIGN_CLIENT = r"""
import json, socket, struct, sys
path = sys.argv[1]
payload = json.dumps({"op": "status", "command_id": "x"}).encode()
frame = struct.pack("!4sBBIQI", b"MPCC", 1, 2, 1, 1, len(payload)) + payload
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
try:
    s.connect(path)
except PermissionError:
    print("EACCES"); sys.exit(0)
s.sendall(frame)
try:
    print("REPLY" if s.recv(1) else "CLOSED")
except ConnectionResetError:
    print("CLOSED")
"""


def run_as_other_uid(path):
    return subprocess.run([sys.executable, "-I", "-c", FOREIGN_CLIENT, str(path)], user=OTHER_UID,
                          group=OTHER_UID, cwd="/", capture_output=True, text=True, timeout=30)


@unittest.skipUnless(LINUX, "SO_PEERCRED (Linux) required")
class UnixLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.path = str(self.dir / "mrp.sock")
        self.ledger_path = str(self.dir / "lifecycle.sqlite")
        self.policy = CapabilityPolicy([Capability(ME, "inspect", "sim-room")])
        self.ledger = None
        self.server = None
        await self.start()

    async def asyncTearDown(self):
        await self.stop()
        self.tmp.cleanup()

    async def start(self, allowed=(UID,)):
        self.ledger = CommandLedger(self.ledger_path, now_ms=now_ms())
        self.app = LifecycleServer(self.policy, self.ledger)
        self.server = await self.app.serve_unix(self.path, allowed)

    async def stop(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        if self.ledger is not None:
            self.ledger.close()
            self.ledger = None

    async def restart(self, allowed=(UID,)):
        await self.stop()
        await self.start(allowed)

    async def test_submit_status_cancel_on_one_session(self):
        replies = await session(self.path, submit("a"), op("status", "a"), op("cancel", "a"), op("status", "a"))
        self.assertEqual([r["state"] for r in replies], ["accepted", "accepted", "cancelled", "cancelled"])

    async def test_identity_is_kernel_uid_not_payload(self):
        await session(self.path, submit("who"))
        record = self.ledger.status(ME, "who", now_ms=now_ms())
        self.assertEqual((record.peer, record.state), (ME, CommandState.ACCEPTED))
        # A certificate-fingerprint identity does not own the UID's command.
        with self.assertRaises(PermissionError):
            self.ledger.status("a" * 64, "who", now_ms=now_ms())

    async def test_state_survives_reconnect_and_restart(self):
        await session(self.path, submit("queued"), submit("active"))
        self.ledger.transition(ME, "active", CommandState.RUNNING, now_ms=now_ms())
        self.assertEqual((await session(self.path, op("status", "active")))[0]["state"], "running")
        await self.restart()
        replies = await session(self.path, op("status", "queued"), op("status", "active"))
        self.assertEqual([r["state"] for r in replies], ["accepted", "failed"])

    async def test_replayed_submit_rejected_across_restart(self):
        self.assertEqual((await session(self.path, submit("once")))[0]["state"], "accepted")
        self.assertEqual(await session(self.path, submit("once")), [None])
        await self.restart()
        self.assertEqual(await session(self.path, submit("once")), [None])
        self.assertEqual((await session(self.path, op("status", "once")))[0]["state"], "accepted")

    async def test_uid_not_in_allowlist_is_refused(self):
        await session(self.path, submit("mine"))
        await self.restart(allowed=(UID + 1,))
        for envelope in (op("status", "mine"), op("cancel", "mine"), submit("new")):
            with self.subTest(op=envelope["op"]):
                self.assertEqual(await session(self.path, envelope), [None])
        self.assertEqual(self.ledger.status(ME, "mine", now_ms=now_ms()).state, CommandState.ACCEPTED)

    async def test_rejections_close_session_without_reply(self):
        cases = [
            submit("x", name="stop"),
            submit("x", target="other-room"),
            submit("x", deadline_ms=now_ms() - 1),
            submit("x", deadline_ms=now_ms() + 3_600_000),
            {"op": "execute", "command_id": "x"},
            {"op": "status", "command_id": "x", "extra": 1},
            op("status", "never-submitted"),
        ]
        for envelope in cases:
            with self.subTest(envelope=envelope):
                self.assertEqual(await session(self.path, envelope), [None])
        self.assertEqual((await session(self.path, submit("x")))[0]["state"], "accepted")

    async def test_revocation_blocks_every_operation(self):
        await session(self.path, submit("rev"))
        self.policy.revoke(ME)
        for envelope in (op("status", "rev"), op("cancel", "rev"), submit("rev2")):
            with self.subTest(op=envelope["op"]):
                self.assertEqual(await session(self.path, envelope), [None])

    async def test_request_bound_per_session(self):
        envelopes = [submit("bound")] + [op("status", "bound")] * MAX_REQUESTS_PER_SESSION
        replies = await session(self.path, *envelopes)
        self.assertEqual(len(replies), MAX_REQUESTS_PER_SESSION + 1)
        self.assertTrue(all(r is not None for r in replies[:MAX_REQUESTS_PER_SESSION]))
        self.assertIsNone(replies[-1])

    async def test_framing_abuse_closes_without_reply(self):
        good = encode(Frame(ACTION_REQUEST, 1, 1, json.dumps(submit("abuse")).encode()))
        oversized = bytearray(encode(Frame(ACTION_REQUEST, 1, 1, b"")))
        oversized[18:22] = (2**32 - 1).to_bytes(4, "big")
        wrong_kind = bytearray(good)
        wrong_kind[5] = OBSERVATION
        for raw in (bytes(oversized), b"XPCC" + good[4:], bytes(wrong_kind), good[:-1]):
            with self.subTest(raw=raw[:8]):
                reader, writer = await asyncio.open_unix_connection(self.path)
                try:
                    writer.write(raw)
                    await writer.drain()
                    writer.write_eof()
                    self.assertEqual(await asyncio.wait_for(reader.read(), timeout=10), b"")
                except ConnectionResetError:
                    pass  # closed without a reply, with unread bytes pending
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except ConnectionError:
                        pass
        self.assertEqual(await session(self.path, op("status", "abuse")), [None])

    async def test_socket_file_is_owner_only_and_removed_on_close(self):
        info = os.lstat(self.path)
        self.assertTrue(stat.S_ISSOCK(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        await self.stop()
        self.assertFalse(os.path.lexists(self.path))

    @unittest.skipUnless(UID == 0, "root required to connect as another UID")
    async def test_other_user_blocked_by_file_mode(self):
        os.chmod(self.dir, 0o711)  # traversable, so only the socket mode stops the peer
        result = await asyncio.to_thread(run_as_other_uid, self.path)
        self.assertEqual(result.stdout.strip(), "EACCES", result.stderr)

    @unittest.skipUnless(UID == 0, "root required to connect as another UID")
    async def test_other_user_refused_by_peer_credentials(self):
        os.chmod(self.dir, 0o711)
        os.chmod(self.path, 0o666)  # defeat the file-mode layer; credentials must still refuse
        result = await asyncio.to_thread(run_as_other_uid, self.path)
        self.assertEqual(result.stdout.strip(), "CLOSED", result.stderr)


@unittest.skipUnless(LINUX, "SO_PEERCRED (Linux) required")
class UnixObservationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(pathlib.Path(self.tmp.name) / "msp.sock")
        self.store_path = str(pathlib.Path(self.tmp.name) / "msp.sqlite")

    async def asyncTearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def sample(seq, value, timestamp, sensor="temperature", stream=7):
        return encode(Frame(OBSERVATION, stream, seq, Observation(sensor, value, "Cel", timestamp).serialize()))

    async def publish(self, *frames):
        reader, writer = await asyncio.open_unix_connection(self.path)
        try:
            for raw in frames:
                writer.write(raw)
            await writer.drain()
            writer.write_eof()
            # The server sends nothing and closes when done (or resets on rejection).
            self.assertEqual(await asyncio.wait_for(reader.read(), timeout=5), b"")
        except ConnectionResetError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    async def run_receiver(self, allowed=(UID,)):
        store = ObservationStateStore(self.store_path)
        receiver = ObservationReceiver({(ME, 7): "temperature"}, store=store)
        server = await receiver.serve_unix(self.path, allowed)
        return store, receiver, server

    async def test_stream_on_one_session_then_replay_rejected_after_restart(self):
        store, receiver, server = await self.run_receiver()
        async with server:
            await self.publish(self.sample(1, 20.0, 1000), self.sample(2, 21.0, 1001), self.sample(4, 22.0, 1002))
            status = receiver.status(ME, 7)
            self.assertEqual((status.accepted, status.gaps, status.last_sequence), (3, 1, 4))
            self.assertEqual(receiver.latest(ME, 7).value, 22.0)
            # Replay on a new session: the duplicate ends the session, later frames are dropped.
            await self.publish(self.sample(4, 99.0, 1003), self.sample(5, 23.0, 1004))
            self.assertEqual(receiver.status(ME, 7).last_sequence, 4)
        store.close()

        store, receiver, server = await self.run_receiver()
        async with server:
            self.assertEqual(receiver.status(ME, 7).last_sequence, 4)
            await self.publish(self.sample(4, 99.0, 1005))  # replay after restart
            await self.publish(self.sample(5, 99.0, 900))   # timestamp regression
            self.assertIsNone(receiver.latest(ME, 7))
            await self.publish(self.sample(5, 24.0, 1006))
            self.assertEqual(receiver.latest(ME, 7).value, 24.0)
        store.close()

    async def test_ungranted_stream_sensor_and_uid_refused(self):
        store, receiver, server = await self.run_receiver()
        async with server:
            await self.publish(self.sample(1, 1.0, 1, stream=8))
            await self.publish(self.sample(1, 1.0, 1, sensor="humidity"))
            self.assertIsNone(receiver.status(ME, 7).last_sequence)
        store.close()
        store, receiver, server = await self.run_receiver(allowed=(UID + 1,))
        async with server:
            await self.publish(self.sample(1, 1.0, 1))
            self.assertIsNone(receiver.latest(ME, 7))
        store.close()

    async def test_revoked_publisher_refused(self):
        store, receiver, server = await self.run_receiver()
        async with server:
            await self.publish(self.sample(1, 1.0, 1))
            receiver.revoke(ME)
            await self.publish(self.sample(2, 2.0, 2))
            self.assertEqual(receiver.status(ME, 7).last_sequence, 1)
        store.close()


class UnixSocketPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_stale_socket_is_replaced(self):
        path = str(self.dir / "s.sock")
        bind_unix_socket(path).close()  # leaves a stale socket file behind
        self.assertTrue(stat.S_ISSOCK(os.lstat(path).st_mode))
        bind_unix_socket(path).close()

    def test_regular_file_and_symlink_are_never_replaced(self):
        regular = self.dir / "file.sock"
        regular.write_text("keep")
        link = self.dir / "link.sock"
        link.symlink_to(regular)
        for path in (regular, link):
            with self.subTest(path=path.name), self.assertRaises(FileExistsError):
                bind_unix_socket(str(path))
        self.assertEqual(regular.read_text(), "keep")

    def test_unsafe_directory_refused(self):
        os.chmod(self.dir, 0o777)
        with self.assertRaises(ValueError):
            bind_unix_socket(str(self.dir / "s.sock"))
        os.chmod(self.dir, 0o700)

    def test_bad_paths_refused(self):
        too_long = str(self.dir / ("x" * MAX_SOCKET_PATH_BYTES))
        for path in ("", "\0abstract", too_long, str(self.dir / "nul\0.sock")):
            with self.subTest(path=path[:20]), self.assertRaises(ValueError):
                bind_unix_socket(path)

    def test_peer_policy_requires_valid_uids(self):
        for uids in ((), (-1,), (2**32,), ("0",)):
            with self.subTest(uids=uids), self.assertRaises(ValueError):
                UnixPeerPolicy(uids)
        self.assertEqual(unix_identity(1000), "unix-uid:1000")


if __name__ == "__main__":
    unittest.main()
