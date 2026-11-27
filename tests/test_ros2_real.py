"""ROS 2 bridge against a real ROS 2 installation (rclpy + std_msgs + DDS).

Skipped unless ``rclpy`` is importable, i.e. a ROS 2 environment is sourced.
Run them with ``bash scripts/ros2-integration.sh`` (uses the ``ros:jazzy`` or
``ros:humble`` Docker image) or directly inside a sourced ROS 2 shell::

    PYTHONPATH=src:tests python3 -m unittest tests/test_ros2_real.py -v

Every test runs on a random ``ROS_DOMAIN_ID`` with discovery limited to
localhost, so parallel runs on one machine do not see each other. The TLS
endpoints, ledger and receiver are the real implementation; messages cross a
real RMW/DDS layer (FastDDS by default on Humble and Jazzy).
"""
import asyncio
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

try:
    import rclpy
    from rclpy.context import Context
    from rclpy.executors import SingleThreadedExecutor
    from std_msgs.msg import String
except ImportError:  # pragma: no cover - depends on the environment
    rclpy = None

from physical_protocols import ros2_bridge
from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.command_lifecycle import CommandState
from physical_protocols.core import OBSERVATION, Frame, encode
from physical_protocols.lifecycle_client import MtlsLifecycleClient
from physical_protocols.lifecycle_server import LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.profiles import Observation
from physical_protocols.ros2_bridge import MspToRos, RclpyGraph, RosToMrp
from physical_protocols.tls_transport import client_context
from test_mtls_integration import make_ca, make_cert
from test_mtls_lifecycle_integration import fingerprint

ROOT = pathlib.Path(__file__).resolve().parents[1]
WAIT_S = 15.0


def now_ms():
    return int(time.time() * 1000)


def submit(command_id, name="inspect", target="sim-room"):
    return json.dumps({"op": "submit", "command_id": command_id, "deadline_ms": now_ms() + 60_000,
                       "action": {"name": name, "target": target}})


def isolated_ros_env():
    """Localhost-only discovery: ROS_LOCALHOST_ONLY on Humble, the discovery range from Jazzy on."""
    if os.environ.get("ROS_DISTRO") in ("humble", "iron"):
        return {"ROS_LOCALHOST_ONLY": "1"}
    return {"ROS_AUTOMATIC_DISCOVERY_RANGE": "LOCALHOST"}


def setUpModule():
    if rclpy is not None:  # read by rmw when each context initialises
        os.environ.update(isolated_ros_env())


class Peer:
    """A separate ROS 2 node (own context and executor thread) acting as the robot side."""

    def __init__(self, domain_id: int, name: str = "peer"):
        self.context = Context()
        rclpy.init(context=self.context, domain_id=domain_id)
        self.node = rclpy.create_node(name, context=self.context)
        self.executor = SingleThreadedExecutor(context=self.context)
        self.executor.add_node(self.node)
        self.received = {}
        self._lock = threading.Lock()
        self._publishers = {}
        self._subscriptions = {}
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._stop = threading.Event()
        self._thread.start()

    def _spin(self):
        while not self._stop.is_set() and self.context.ok():
            self.executor.spin_once(timeout_sec=0.05)

    def listen(self, topic):
        def callback(msg, topic=topic):
            with self._lock:
                self.received.setdefault(topic, []).append(json.loads(msg.data))
        self._subscriptions[topic] = self.node.create_subscription(String, topic, callback, 10)

    def publisher(self, topic):
        if topic not in self._publishers:
            self._publishers[topic] = self.node.create_publisher(String, topic, 10)
        return self._publishers[topic]

    def publish(self, topic, data):
        self.publisher(topic).publish(String(data=data))

    def clear(self, topic):
        with self._lock:
            self.received.pop(topic, None)

    def messages(self, topic):
        with self._lock:
            return list(self.received.get(topic, ()))

    def wait_matched(self, topic, *, publishers=0, subscriptions=0, timeout=WAIT_S):
        """Wait until *our* endpoint on ``topic`` matched the remote one.

        Matching is per side and not simultaneous: samples sent with volatile QoS
        before both writer and reader matched each other are never delivered.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            subs = self.publisher(topic).get_subscription_count() if subscriptions else 0
            pubs = self._matched_publishers(topic) if publishers else 0
            if subs >= subscriptions and pubs >= publishers:
                return
            time.sleep(0.05)
        raise AssertionError(f"no DDS match on {topic}")

    def _matched_publishers(self, topic):
        subscription = self._subscriptions[topic]
        if hasattr(subscription, "get_publisher_count"):  # Iron and later
            return subscription.get_publisher_count()
        # Humble: only the graph view exists; give the reader a moment to match too.
        if self.node.count_publishers(topic):
            time.sleep(0.2)
            return self.node.count_publishers(topic)
        return 0

    def close(self):
        self._stop.set()
        self._thread.join(timeout=5)
        self.executor.shutdown()
        self.node.destroy_node()
        self.context.try_shutdown()


async def reader_closed(writer):
    """Close our side after the receiver handled the single frame of this session."""
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 5)
    except (OSError, asyncio.TimeoutError):
        pass


async def both_matched(graph, peer, topic):
    """Both the bridge writer and the peer reader on ``topic`` matched each other."""
    await wait_for(lambda: graph.matched_subscribers(topic) >= 1)
    peer.wait_matched(topic, publishers=1)


async def probe(send, received, attempts=40, interval=0.25):
    """Send until something is received; absorbs the DDS matching window."""
    for _ in range(attempts):
        result = send()
        if asyncio.isfuture(result):
            await result
        deadline = time.monotonic() + interval
        while time.monotonic() < deadline:
            if received():
                return
            await asyncio.sleep(0.02)
    raise AssertionError("no DDS match after probing")


async def wait_for(predicate, timeout=WAIT_S):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out waiting for ROS 2 messages")


@unittest.skipUnless(rclpy is not None, "ROS 2 (rclpy) not available; source a ROS 2 environment")
@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class RealRos2BridgeTests(unittest.IsolatedAsyncioTestCase):
    """Bridge node and peer node in one process, separate contexts, talking over DDS."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = pathlib.Path(tmp.name)
        make_ca(cls.root, "ca")
        make_cert(cls.root, "server", "ca", "DNS:localhost")
        for name in ("bridge", "sensor"):
            make_cert(cls.root, name, "ca")
        cls.bridge_peer = fingerprint(cls.root / "bridge.pem")
        cls.sensor_peer = fingerprint(cls.root / "sensor.pem")

    async def asyncSetUp(self):
        self.domain = random.randint(1, 100)
        self.state = tempfile.TemporaryDirectory()
        self.ledger = CommandLedger(str(pathlib.Path(self.state.name) / "l.sqlite"), now_ms=now_ms())
        policy = CapabilityPolicy([Capability(self.bridge_peer, "inspect", "sim-room")])
        self.server = await LifecycleServer(policy, self.ledger).serve(
            "127.0.0.1", 0, self.root / "server.pem", self.root / "server.key", self.root / "ca.pem")
        self.port = self.server.sockets[0].getsockname()[1]
        self.bridge_context = Context()
        rclpy.init(context=self.bridge_context, domain_id=self.domain)
        self.bridge_node = rclpy.create_node("msp_bridge_test", context=self.bridge_context)
        self.bridge_executor = SingleThreadedExecutor(context=self.bridge_context)
        self.bridge_executor.add_node(self.bridge_node)
        self.bridge_stop = threading.Event()
        self.bridge_thread = threading.Thread(target=self._spin_bridge, daemon=True)
        self.bridge_thread.start()
        self.peer = Peer(self.domain)

    def _spin_bridge(self):
        while not self.bridge_stop.is_set() and self.bridge_context.ok():
            self.bridge_executor.spin_once(timeout_sec=0.05)

    async def asyncTearDown(self):
        self.peer.close()
        self.bridge_stop.set()
        self.bridge_thread.join(timeout=5)
        self.bridge_executor.shutdown()
        self.bridge_node.destroy_node()
        self.bridge_context.try_shutdown()
        self.server.close()
        await self.server.wait_closed()
        self.ledger.close()
        self.state.cleanup()

    def client(self):
        r = self.root
        return MtlsLifecycleClient("127.0.0.1", self.port, r / "bridge.pem", r / "bridge.key", r / "ca.pem")

    async def test_command_lifecycle_over_dds(self):
        client = self.client()
        graph = RclpyGraph(self.bridge_node)
        bridge = RosToMrp(graph, client, allowed=[("inspect", "sim-room"), ("stop", "sim-room")])
        self.peer.listen("mrp/status")
        self.peer.wait_matched("mrp/command", subscriptions=1)
        await wait_for(lambda: graph.matched_publishers("mrp/command") >= 1)
        await both_matched(graph, self.peer, "mrp/status")
        stop = asyncio.Event()
        runner = asyncio.ensure_future(bridge.run(stop, poll_interval_s=0.05))
        try:
            self.peer.publish("mrp/command", submit("r1"))
            await wait_for(lambda: len(self.peer.messages("mrp/status")) >= 1)
            self.ledger.transition(self.bridge_peer, "r1", CommandState.RUNNING, now_ms=now_ms())
            await wait_for(lambda: len(self.peer.messages("mrp/status")) >= 2)
            self.ledger.transition(self.bridge_peer, "r1", CommandState.SUCCEEDED, now_ms=now_ms())
            await wait_for(lambda: len(self.peer.messages("mrp/status")) >= 3)
            # bridge allows "stop" but the server does not grant it; "fly" is not allowed at all
            self.peer.publish("mrp/command", submit("r2", name="stop"))
            self.peer.publish("mrp/command", submit("r3", target="other-room"))
            self.peer.publish("mrp/command", '{"op":"submit","op":"cancel"}')
            await wait_for(lambda: len(self.peer.messages("mrp/status")) >= 6)
        finally:
            stop.set()
            await asyncio.wait_for(runner, 5)
            await client.close()
        got = [(m["command_id"], m["state"], m["reason"]) for m in self.peer.messages("mrp/status")]
        self.assertEqual(got[:3], [("r1", "accepted", None), ("r1", "running", None),
                                   ("r1", "succeeded", None)])
        self.assertCountEqual(got[3:], [("r2", "rejected", "server"), ("r3", "rejected", "not_allowed"),
                                        (None, "rejected", "malformed")])
        self.assertEqual(bridge.tracked, 0)

    async def test_verified_observations_reach_ros_subscribers(self):
        r = self.root
        config = {"msp": {"cert": r / "server.pem", "key": r / "server.key", "ca": r / "ca.pem",
                          "store": str(pathlib.Path(self.state.name) / "msp.sqlite"),
                          "grants": [{"peer_sha256": self.sensor_peer, "stream_id": 7,
                                      "sensor": "temperature", "topic": "msp/temperature"}]}}
        self.peer.listen("msp/temperature")
        stop, ready, parts = asyncio.Event(), asyncio.Event(), {}
        graph = RclpyGraph(self.bridge_node)
        task = asyncio.ensure_future(ros2_bridge.run_bridge(
            graph, config, stop, on_ready=lambda p: (parts.update(p), ready.set())))
        try:
            await asyncio.wait_for(ready.wait(), WAIT_S)
            await both_matched(graph, self.peer, "msp/temperature")
            context = client_context(r / "sensor.pem", r / "sensor.key", r / "ca.pem")
            # The receiver takes one observation per mTLS connection.
            for seq, value in ((1, 20.0), (2, 20.5), (2, 99.0), (3, 21.0), (1, 5.0)):  # replays
                _, writer = await asyncio.open_connection("127.0.0.1", parts["msp_port"], ssl=context,
                                                          server_hostname="localhost")
                writer.write(encode(Frame(OBSERVATION, 7, seq,
                                          Observation("temperature", value, "Cel", seq).serialize())))
                await writer.drain()
                await reader_closed(writer)
            await wait_for(lambda: len(self.peer.messages("msp/temperature")) >= 3)
            await asyncio.sleep(0.3)  # anything wrongly forwarded would arrive by now
        finally:
            stop.set()
            await asyncio.wait_for(task, 5)
        got = self.peer.messages("msp/temperature")
        self.assertEqual([(m["sequence"], m["value"]) for m in got], [(1, 20.0), (2, 20.5), (3, 21.0)])
        self.assertEqual(parts["receiver"].status(self.sensor_peer, 7).accepted, 3)
        self.assertEqual(got[0]["source_sha256"], self.sensor_peer)


@unittest.skipUnless(rclpy is not None, "ROS 2 (rclpy) not available; source a ROS 2 environment")
@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class BridgeProcessTests(unittest.IsolatedAsyncioTestCase):
    """``python -m physical_protocols.ros2_bridge`` as its own process, driven from a peer node."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = pathlib.Path(tmp.name)
        make_ca(cls.root, "ca")
        make_cert(cls.root, "server", "ca", "DNS:localhost")
        for name in ("bridge", "sensor"):
            make_cert(cls.root, name, "ca")
        cls.bridge_peer = fingerprint(cls.root / "bridge.pem")
        cls.sensor_peer = fingerprint(cls.root / "sensor.pem")

    async def asyncSetUp(self):
        self.domain = random.randint(1, 100)
        self.state = pathlib.Path(tempfile.mkdtemp())
        self.ledger = CommandLedger(str(self.state / "l.sqlite"), now_ms=now_ms())
        policy = CapabilityPolicy([Capability(self.bridge_peer, "inspect", "sim-room")])
        self.server = await LifecycleServer(policy, self.ledger).serve(
            "127.0.0.1", 0, self.root / "server.pem", self.root / "server.key", self.root / "ca.pem")
        self.mrp_port = self.server.sockets[0].getsockname()[1]
        self.peer = Peer(self.domain)
        self.process = None

    async def asyncTearDown(self):
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)
        self.peer.close()
        self.server.close()
        await self.server.wait_closed()
        self.ledger.close()
        shutil.rmtree(self.state, ignore_errors=True)

    def start_bridge(self, msp_port):
        r = self.root
        config = {
            "msp": {"port": msp_port, "cert": str(r / "server.pem"), "key": str(r / "server.key"),
                    "ca": str(r / "ca.pem"), "store": str(self.state / "msp.sqlite"),
                    "grants": [{"peer_sha256": self.sensor_peer, "stream_id": 7,
                                "sensor": "temperature", "topic": "msp/temperature"}]},
            "mrp": {"port": self.mrp_port, "cert": str(r / "bridge.pem"), "key": str(r / "bridge.key"),
                    "ca": str(r / "ca.pem"), "allowed": [["inspect", "sim-room"]],
                    "poll_interval_s": 0.05},
        }
        path = self.state / "bridge.json"
        path.write_text(json.dumps(config))
        env = dict(os.environ, **dict(isolated_ros_env(), ROS_DOMAIN_ID=str(self.domain)),
                   PYTHONPATH=os.pathsep.join(filter(None, [str(ROOT / "src"),
                                                            os.environ.get("PYTHONPATH")])))
        self.log = (self.state / "bridge.log").open("w+")
        self.addCleanup(self.log.close)
        self.process = subprocess.Popen(
            [sys.executable, "-m", "physical_protocols.ros2_bridge", str(path), "--node-name", "msp_bridge"],
            env=env, stdout=self.log, stderr=subprocess.STDOUT)

    def bridge_output(self):
        self.log.flush()
        self.log.seek(0)
        return self.log.read()

    async def wait_port(self, port):
        deadline = time.monotonic() + WAIT_S
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.fail(f"bridge exited early:\n{self.bridge_output()}")
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                return
            except OSError:
                await asyncio.sleep(0.05)
        self.fail(f"bridge did not listen:\n{self.bridge_output()}")

    async def stop_bridge(self, sig):
        self.process.send_signal(sig)
        for _ in range(200):
            if self.process.poll() is not None:
                break
            await asyncio.sleep(0.05)
        else:
            self.fail(f"bridge ignored {sig!r}:\n{self.bridge_output()}")
        return self.process.returncode

    async def run_round_trip(self):
        with socket_reserved() as msp_port:
            pass
        self.start_bridge(msp_port)
        await self.wait_port(msp_port)
        self.peer.listen("mrp/status")
        self.peer.listen("msp/temperature")
        self.peer.wait_matched("mrp/command", subscriptions=1)
        # The bridge's publishers may not have matched our subscriptions yet even
        # though we see them. Probe until a sample arrives, then start counting.
        await probe(lambda: self.peer.publish("mrp/command", "probe"),
                    lambda: self.peer.messages("mrp/status"))
        self.peer.clear("mrp/status")

        r = self.root
        context = client_context(r / "sensor.pem", r / "sensor.key", r / "ca.pem")
        sequence = 0

        async def observe(value):
            nonlocal sequence
            sequence += 1
            _, writer = await asyncio.open_connection("127.0.0.1", msp_port, ssl=context,
                                                      server_hostname="localhost")
            writer.write(encode(Frame(OBSERVATION, 7, sequence,
                                      Observation("temperature", value, "Cel", sequence).serialize())))
            await writer.drain()
            await reader_closed(writer)

        await probe(lambda: asyncio.ensure_future(observe(0.0)),
                    lambda: self.peer.messages("msp/temperature"))
        await asyncio.sleep(0.2)  # let in-flight probes land before clearing
        self.peer.clear("msp/temperature")

        self.peer.publish("mrp/command", submit("p1"))
        await wait_for(lambda: self.peer.messages("mrp/status"))
        self.ledger.transition(self.bridge_peer, "p1", CommandState.RUNNING, now_ms=now_ms())
        self.ledger.transition(self.bridge_peer, "p1", CommandState.SUCCEEDED, now_ms=now_ms())
        await wait_for(lambda: len(self.peer.messages("mrp/status")) >= 2)
        await observe(19.5)
        await wait_for(lambda: self.peer.messages("msp/temperature"))
        states = [m["state"] for m in self.peer.messages("mrp/status")]
        self.assertEqual(states, ["accepted", "succeeded"])
        self.assertEqual([m["value"] for m in self.peer.messages("msp/temperature")], [19.5])

    async def test_bridge_process_round_trip_and_sigint_shutdown(self):
        await self.run_round_trip()
        self.assertEqual(await self.stop_bridge(signal.SIGINT), 0, self.bridge_output())
        self.assertNotIn("Traceback", self.bridge_output())

    async def test_bridge_process_sigterm_shutdown(self):
        await self.run_round_trip()
        self.assertEqual(await self.stop_bridge(signal.SIGTERM), 0, self.bridge_output())
        self.assertNotIn("Traceback", self.bridge_output())


class socket_reserved:
    """Pick a free loopback TCP port (closed again before the bridge binds it)."""

    def __enter__(self):
        import socket
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        return self._sock.getsockname()[1]

    def __exit__(self, *exc):
        self._sock.close()


if __name__ == "__main__":
    unittest.main()
