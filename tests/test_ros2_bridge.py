"""ROS 2 bridge tests: graph logic, real mTLS MRP/MSP endpoints, and a mocked rclpy.

These run without ROS 2: ``rclpy`` and ``std_msgs`` are replaced by small fakes
that mimic the API surface the bridge uses. Everything else (TLS, ledger,
receiver) is the real implementation. The same bridge against a real ROS 2
installation is covered by ``test_ros2_real.py``.
"""
import asyncio
import json
import pathlib
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from physical_protocols import ros2_bridge
from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.command_lifecycle import CommandState
from physical_protocols.core import OBSERVATION, Frame, encode
from physical_protocols.lifecycle_client import LifecycleRequestRejected, MtlsLifecycleClient
from physical_protocols.lifecycle_server import LifecycleServer
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.profiles import Observation
from physical_protocols.ros2_bridge import (InMemoryGraph, MspToRos, RclpyGraph, RosToMrp,
                                            valid_topic)
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.tls_transport import client_context
from test_mtls_integration import make_ca, make_cert
from test_mtls_lifecycle_integration import fingerprint


def now_ms():
    return int(time.time() * 1000)


def submit(command_id, name="inspect", target="sim-room", deadline=None):
    return json.dumps({"op": "submit", "command_id": command_id,
                       "deadline_ms": deadline if deadline is not None else now_ms() + 60_000,
                       "action": {"name": name, "target": target}})


def op(kind, command_id):
    return json.dumps({"op": kind, "command_id": command_id})


def statuses(graph, topic="mrp/status"):
    return [json.loads(item) for item in graph.history(topic)]


class FakeClient:
    def __init__(self):
        self.sent = []
        self.states = {}
        self.fail = None

    async def request(self, payload):
        self.sent.append(json.loads(payload))
        if self.fail is not None:
            raise self.fail
        envelope = self.sent[-1]
        cid = envelope["command_id"]
        if envelope["op"] == "submit":
            self.states[cid] = "accepted"
        elif envelope["op"] == "cancel":
            self.states[cid] = "cancelled"
        return {"command_id": cid, "state": self.states.get(cid, "expired")}


class TopicNameTests(unittest.TestCase):
    def test_accepts_conservative_names_and_rejects_the_rest(self):
        for good in ("msp/temperature", "/msp/t1", "mrp/command", "a"):
            self.assertTrue(valid_topic(good), good)
        for bad in ("", "1abc", "msp//x", "msp/", "msp/temp-1", "a__b", "msp/ x", "~/x",
                    "a" * 257, None, 5, "msp/é"):
            self.assertFalse(valid_topic(bad), bad)

    def test_graph_rejects_invalid_topics(self):
        graph = InMemoryGraph()
        with self.assertRaises(ValueError):
            graph.publisher("bad-topic")
        with self.assertRaises(ValueError):
            graph.subscribe("1bad", print)


class MspToRosTests(unittest.TestCase):
    def setUp(self):
        self.graph = InMemoryGraph()
        self.bridge = MspToRos(self.graph, {"temperature": "msp/temperature"})
        self.receiver = ObservationReceiver({("peer", 7): "temperature", ("peer", 8): "humidity"},
                                            listener=self.bridge)

    def frame(self, seq, sensor="temperature", stream=7, ts=100):
        return Frame(OBSERVATION, stream, seq, Observation(sensor, 21.5, "Cel", ts).serialize())

    def test_verified_observation_is_published_with_provenance(self):
        self.receiver._accept("peer", self.frame(1))
        [message] = self.graph.history("msp/temperature")
        self.assertEqual(json.loads(message), {
            "sensor": "temperature", "value": 21.5, "unit": "Cel", "timestamp_ms": 100,
            "stream_id": 7, "sequence": 1, "source_sha256": "peer"})

    def test_rejected_observations_never_reach_ros(self):
        self.receiver._accept("peer", self.frame(2))
        for bad in (lambda: self.receiver._accept("peer", self.frame(2)),          # replay
                    lambda: self.receiver._accept("peer", self.frame(3, ts=50)),   # time regression
                    lambda: self.receiver._accept("other", self.frame(9)),         # no grant
                    lambda: self.receiver._accept("peer", self.frame(4, "humidity"))):  # wrong sensor
            with self.assertRaises((PermissionError, ValueError)):
                bad()
        self.assertEqual(len(self.graph.history("msp/temperature")), 1)

    def test_unmapped_sensor_is_dropped_not_published(self):
        self.receiver._accept("peer", self.frame(1, "humidity", stream=8))
        self.assertEqual(self.bridge.dropped, 1)
        self.assertEqual(self.bridge.published, 0)

    def test_listener_failure_does_not_unaccept(self):
        receiver = ObservationReceiver({("peer", 7): "temperature"},
                                       listener=mock.Mock(side_effect=RuntimeError("ros down")))
        receiver._accept("peer", self.frame(1))
        self.assertEqual(receiver.listener_errors, 1)
        self.assertEqual(receiver.status("peer", 7).last_sequence, 1)

    def test_requires_topics(self):
        with self.assertRaises(ValueError):
            MspToRos(self.graph, {})
        with self.assertRaises(ValueError):
            MspToRos(self.graph, {"t": "bad topic"})


class RosToMrpTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.graph = InMemoryGraph()
        self.client = FakeClient()
        self.bridge = RosToMrp(self.graph, self.client, allowed=[("inspect", "sim-room")],
                               max_pending=2, max_tracked=3)
        self.command = self.graph.publisher("mrp/command")

    async def test_submit_and_cancel_are_forwarded_and_reported(self):
        self.command(submit("c1"))
        self.command(op("cancel", "c1"))
        self.assertEqual(await self.bridge.pump(), 2)
        self.assertEqual([(s["command_id"], s["op"], s["state"]) for s in statuses(self.graph)],
                         [("c1", "submit", "accepted"), ("c1", "cancel", "cancelled")])
        self.assertEqual(self.bridge.tracked, 0)

    async def test_bridge_local_rejections(self):
        cases = [
            ("not json", "malformed"),
            ('{"op":"status","command_id":"a","command_id":"b"}', "malformed"),
            (json.dumps({"op": "status", "command_id": "x", "extra": 1}), "malformed"),
            (submit("c2", name="stop"), "not_allowed"),
            (submit("c3", target="sim-kitchen"), "not_allowed"),
            (submit("c4", deadline=now_ms() - 1), "deadline"),
            (submit("c5", deadline=now_ms() + 301_000), "deadline"),
            (submit("c6", name="move"), "malformed"),
        ]
        for data, _ in cases:
            self.command(data)
        self.bridge.on_command(b"bytes are not a ROS string")
        self.bridge.on_command("\ud800")
        reasons = [s["reason"] for s in statuses(self.graph)]
        self.assertEqual(reasons, [r for _, r in cases] + ["malformed", "malformed"])
        self.assertEqual(await self.bridge.pump(), 0)
        self.assertEqual(self.client.sent, [])

    async def test_queue_bound_rejects_as_busy(self):
        for i in range(3):
            self.command(submit(f"s{i}"))
        self.assertEqual(statuses(self.graph)[-1]["reason"], "busy")
        self.assertEqual(await self.bridge.pump(), 2)
        self.command(op("status", "s2"))  # rejected as busy, so never owned
        self.assertEqual(statuses(self.graph)[-1]["reason"], "unknown")

    async def test_tracking_bound_rejects_new_submits(self):
        for i in range(3):
            self.command(submit(f"t{i}"))
            await self.bridge.pump()
        self.command(submit("t3"))
        self.assertEqual(statuses(self.graph)[-1], {"command_id": "t3", "op": "submit",
                                                    "state": "rejected", "reason": "busy"})

    async def test_forwarded_envelope_is_reserialized(self):
        self.command(submit("c9"))
        self.command('{ "command_id" : "c9", "op" : "status" }')
        await self.bridge.pump()
        self.assertEqual(self.client.sent[-1], {"op": "status", "command_id": "c9"})

    async def test_server_rejection_and_unavailability(self):
        self.command(submit("x"))
        self.command(submit("y"))
        await self.bridge.pump()
        self.client.fail = LifecycleRequestRejected("closed")
        self.command(op("status", "x"))
        await self.bridge.pump()
        self.client.fail = ConnectionRefusedError()
        self.command(op("status", "y"))
        await self.bridge.pump()
        self.assertEqual([s.get("reason") for s in statuses(self.graph)][2:], ["server", "unavailable"])
        # A server rejection forgets the command; an unavailable status keeps it.
        self.client.fail = None
        self.command(op("status", "x"))
        self.command(op("status", "y"))
        await self.bridge.pump()
        self.assertEqual([s.get("reason") for s in statuses(self.graph)][4:], ["unknown", None])

    async def test_status_and_cancel_only_for_commands_this_bridge_submitted(self):
        # Another client of the same bridge certificate (or a guessed ID) must
        # not be observable or cancellable from the unauthenticated ROS graph.
        self.client.states["foreign"] = "accepted"
        self.command(op("status", "foreign"))
        self.command(op("cancel", "foreign"))
        self.assertEqual([s["reason"] for s in statuses(self.graph)], ["unknown", "unknown"])
        self.assertEqual(await self.bridge.pump(), 0)
        self.assertEqual(self.client.sent, [])

    async def test_duplicate_submit_is_rejected_locally(self):
        self.command(submit("d1"))
        self.command(submit("d1"))
        self.assertEqual(statuses(self.graph)[-1]["reason"], "duplicate")
        self.assertEqual(await self.bridge.pump(), 1)
        self.assertEqual(self.bridge.tracked, 1)  # the original is still tracked

    async def test_stop_is_not_cancellable_from_ros_by_default(self):
        graph, client = InMemoryGraph(), FakeClient()
        RosToMrp(graph, client, allowed=[("inspect", "sim-room"), ("stop", "sim-room")])
        command = graph.publisher("mrp/command")
        command(submit("s1", name="stop"))
        command(op("cancel", "s1"))
        self.assertEqual(statuses(graph)[-1], {"command_id": "s1", "op": "cancel",
                                               "state": "rejected", "reason": "not_allowed"})
        graph2, client2 = InMemoryGraph(), FakeClient()
        bridge = RosToMrp(graph2, client2, allowed=[("stop", "sim-room")], cancellable=["stop"])
        graph2.publisher("mrp/command")(submit("s1", name="stop"))
        graph2.publisher("mrp/command")(op("cancel", "s1"))
        self.assertEqual(await bridge.pump(), 2)
        self.assertEqual(statuses(graph2)[-1]["state"], "cancelled")

    async def test_poll_publishes_only_changes_and_untracks_terminal(self):
        self.command(submit("p1"))
        await self.bridge.pump()
        self.assertEqual(await self.bridge.poll(), 0)
        self.client.states["p1"] = "running"
        self.assertEqual(await self.bridge.poll(), 1)
        self.client.states["p1"] = "succeeded"
        self.assertEqual(await self.bridge.poll(), 1)
        self.assertEqual(self.bridge.tracked, 0)
        self.assertEqual([s["state"] for s in statuses(self.graph)],
                         ["accepted", "running", "succeeded"])

    async def test_run_loop_wakes_from_another_thread(self):
        stop = asyncio.Event()
        task = asyncio.ensure_future(self.bridge.run(stop, poll_interval_s=60))
        await asyncio.sleep(0.01)
        await asyncio.to_thread(self.command, submit("th1"))
        for _ in range(100):
            if statuses(self.graph):
                break
            await asyncio.sleep(0.01)
        stop.set()
        await asyncio.wait_for(task, 2)
        self.assertEqual(statuses(self.graph)[0]["state"], "accepted")

    def test_configuration_is_validated(self):
        for kwargs in ({"allowed": []}, {"allowed": [("move", "x")]}, {"allowed": [("stop", "")]},
                       {"allowed": [("stop", "x")], "max_pending": 0},
                       {"allowed": [("stop", "x")], "max_lifetime_ms": 300_001},
                       {"allowed": [("inspect", "x")], "cancellable": ["stop"]}):
            with self.assertRaises(ValueError):
                RosToMrp(InMemoryGraph(), FakeClient(), **kwargs)


@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class BridgeOverMtlsTests(unittest.IsolatedAsyncioTestCase):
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
        self.state = tempfile.TemporaryDirectory()
        self.ledger = CommandLedger(str(pathlib.Path(self.state.name) / "l.sqlite"), now_ms=now_ms())
        # The server grants only inspect; the bridge allowlist is wider on purpose.
        policy = CapabilityPolicy([Capability(self.bridge_peer, "inspect", "sim-room")])
        self.server = await LifecycleServer(policy, self.ledger).serve(
            "127.0.0.1", 0, self.root / "server.pem", self.root / "server.key", self.root / "ca.pem")
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.ledger.close()
        self.state.cleanup()

    def client(self):
        r = self.root
        return MtlsLifecycleClient("127.0.0.1", self.port, r / "bridge.pem", r / "bridge.key", r / "ca.pem")

    async def test_lifecycle_through_bridge(self):
        graph, client = InMemoryGraph(), self.client()
        bridge = RosToMrp(graph, client, allowed=[("inspect", "sim-room"), ("stop", "sim-room")])
        command = graph.publisher("mrp/command")
        command(submit("m1"))
        command(submit("m2", name="stop"))  # bridge allows, server denies
        command(op("status", "m1"))         # new session after the rejection
        await bridge.pump()
        self.ledger.transition(self.bridge_peer, "m1", CommandState.RUNNING, now_ms=now_ms())
        await bridge.poll()
        self.ledger.transition(self.bridge_peer, "m1", CommandState.SUCCEEDED, now_ms=now_ms())
        await bridge.poll()
        await client.close()
        self.assertEqual([(s["command_id"], s["state"], s["reason"]) for s in statuses(graph)], [
            ("m1", "accepted", None), ("m2", "rejected", "server"), ("m1", "accepted", None),
            ("m1", "running", None), ("m1", "succeeded", None)])
        self.assertEqual(client.sessions, 2)

    async def test_client_reconnects_after_session_request_limit(self):
        client = self.client()
        reply = await client.request({"op": "submit", "command_id": "k", "deadline_ms": now_ms() + 60_000,
                                      "action": {"name": "inspect", "target": "sim-room"}})
        self.assertEqual(reply, {"command_id": "k", "state": "accepted"})
        for _ in range(40):
            self.assertEqual((await client.request({"op": "status", "command_id": "k"}))["state"], "accepted")
        await client.close()
        self.assertEqual(client.sessions, 2)

    def test_client_is_loopback_only(self):
        r = self.root
        with self.assertRaises(ValueError):
            MtlsLifecycleClient("192.0.2.1", 1, r / "bridge.pem", r / "bridge.key", r / "ca.pem")

    async def test_run_bridge_both_directions(self):
        r = self.root
        config = {
            "msp": {"cert": r / "server.pem", "key": r / "server.key", "ca": r / "ca.pem",
                    "store": str(pathlib.Path(self.state.name) / "msp.sqlite"),
                    "grants": [{"peer_sha256": self.sensor_peer, "stream_id": 7,
                                "sensor": "temperature", "topic": "msp/temperature"}]},
            "mrp": {"port": self.port, "cert": r / "bridge.pem", "key": r / "bridge.key",
                    "ca": r / "ca.pem", "allowed": [["inspect", "sim-room"]], "poll_interval_s": 0.05},
        }
        graph, stop, ready = InMemoryGraph(), asyncio.Event(), asyncio.Event()
        parts = {}
        task = asyncio.ensure_future(ros2_bridge.run_bridge(
            graph, config, stop, on_ready=lambda p: (parts.update(p), ready.set())))
        await asyncio.wait_for(ready.wait(), 5)

        context = client_context(r / "sensor.pem", r / "sensor.key", r / "ca.pem")
        _, writer = await asyncio.open_connection("127.0.0.1", parts["msp_port"], ssl=context,
                                                  server_hostname="localhost")
        writer.write(encode(Frame(OBSERVATION, 7, 1, Observation("temperature", 20.0, "Cel", 5).serialize())))
        await writer.drain()
        writer.close()
        await writer.wait_closed()

        graph.publisher("mrp/command")(submit("rb1"))
        for _ in range(200):
            if graph.history("msp/temperature") and statuses(graph):
                break
            await asyncio.sleep(0.02)
        stop.set()
        await asyncio.wait_for(task, 5)
        self.assertEqual(json.loads(graph.history("msp/temperature")[0])["value"], 20.0)
        self.assertEqual(statuses(graph)[0]["state"], "accepted")


class FakeString:
    def __init__(self, data=""):
        self.data = data


class FakeNode:
    def __init__(self, name):
        self.name = name
        self.publishers = {}
        self.callbacks = {}
        self.destroyed = False

    def create_publisher(self, msg_type, topic, qos):
        assert msg_type is FakeString and qos == 10
        sent = self.publishers.setdefault(topic, [])
        return types.SimpleNamespace(publish=lambda msg: sent.append(msg.data))

    def create_subscription(self, msg_type, topic, callback, qos):
        assert msg_type is FakeString
        self.callbacks[topic] = callback
        return object()

    def destroy_node(self):
        self.destroyed = True


def fake_ros_modules():
    calls = []
    rclpy = types.ModuleType("rclpy")
    rclpy.init = lambda **kwargs: calls.append(("init", kwargs.get("signal_handler_options")))
    rclpy.shutdown = lambda: calls.append("shutdown")
    rclpy.ok = lambda: True
    rclpy.spin_once = lambda node, timeout_sec: time.sleep(0.005)
    rclpy.nodes = []
    rclpy.create_node = lambda name: rclpy.nodes.append(FakeNode(name)) or rclpy.nodes[-1]
    signals = types.ModuleType("rclpy.signals")
    signals.SignalHandlerOptions = types.SimpleNamespace(NO="no-handlers")
    rclpy.signals = signals
    std_msgs = types.ModuleType("std_msgs")
    msg = types.ModuleType("std_msgs.msg")
    msg.String = FakeString
    std_msgs.msg = msg
    return {"rclpy": rclpy, "rclpy.signals": signals, "std_msgs": std_msgs, "std_msgs.msg": msg}, calls


class MockRclpyTests(unittest.IsolatedAsyncioTestCase):
    async def test_rclpy_graph_bridges_string_messages(self):
        modules, _ = fake_ros_modules()
        with mock.patch.dict(sys.modules, modules):
            node = FakeNode("n")
            graph = RclpyGraph(node)
            bridge = RosToMrp(graph, FakeClient(), allowed=[("inspect", "sim-room")])
            node.callbacks["mrp/command"](FakeString(submit("r1")))
            await bridge.pump()
            MspToRos(graph, {"temperature": "msp/temperature"})(
                "peer", 7, 1, Observation("temperature", 1.0, "Cel", 1))
        self.assertEqual(json.loads(node.publishers["mrp/status"][0])["state"], "accepted")
        self.assertEqual(json.loads(node.publishers["msp/temperature"][0])["sequence"], 1)

    def test_main_runs_node_lifecycle_with_mocked_rclpy(self):
        modules, calls = fake_ros_modules()
        seen = {}

        async def fake_run_bridge(graph, config, stop, on_ready=None):
            seen["graph"], seen["config"] = graph, config

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bridge.json"
            path.write_text(json.dumps({"mrp": {"port": 1, "cert": "c", "key": "k", "ca": "a",
                                                "allowed": [["inspect", "sim-room"]]}}))
            with mock.patch.dict(sys.modules, modules), \
                    mock.patch.object(ros2_bridge, "run_bridge", fake_run_bridge):
                self.assertEqual(ros2_bridge.main([str(path), "--node-name", "test_bridge"]), 0)
        node = modules["rclpy"].nodes[0]
        self.assertEqual((node.name, node.destroyed, calls), ("test_bridge", True, [("init", "no-handlers"), "shutdown"]))
        self.assertIsInstance(seen["graph"], RclpyGraph)

    def test_main_stops_when_ros_context_goes_away(self):
        modules, _ = fake_ros_modules()
        alive = {"ok": True}
        modules["rclpy"].ok = lambda: alive["ok"]
        stopped = []

        async def fake_run_bridge(graph, config, stop, on_ready=None):
            alive["ok"] = False  # e.g. the context was shut down from elsewhere
            await asyncio.wait_for(stop.wait(), 5)
            stopped.append(True)

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bridge.json"
            path.write_text(json.dumps({"mrp": {"port": 1, "cert": "c", "key": "k", "ca": "a",
                                                "allowed": [["inspect", "sim-room"]]}}))
            with mock.patch.dict(sys.modules, modules), \
                    mock.patch.object(ros2_bridge, "run_bridge", fake_run_bridge):
                self.assertEqual(ros2_bridge.main([str(path)]), 0)
        self.assertEqual(stopped, [True])

    def test_main_without_rclpy_exits_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bridge.json"
            path.write_text(json.dumps({"mrp": {"port": 1, "cert": "c", "key": "k", "ca": "a",
                                                "allowed": [["inspect", "x"]]}}))
            with mock.patch.dict(sys.modules, {"rclpy": None}), \
                    mock.patch("sys.stderr"), self.assertRaises(SystemExit) as exit_:
                ros2_bridge.main([str(path)])
        self.assertEqual(exit_.exception.code, 2)

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "c.json"
            for bad in ({}, {"msp": {"cert": "c", "key": "k", "ca": "a"}},
                        {"mrp": {"cert": "c", "key": "k", "ca": "a"}}, {"mrp": {"port": 1}}):
                path.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    ros2_bridge.load_config(path)


if __name__ == "__main__":
    unittest.main()
