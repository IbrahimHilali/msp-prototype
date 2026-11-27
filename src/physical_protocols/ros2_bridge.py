"""Optional ROS 2 bridge for MSP observations and MRP commands (simulation only).

Two directions, both fail-closed:

* **MSP -> ROS 2.** :class:`MspToRos` is a listener for
  :class:`~physical_protocols.secure_observations.ObservationReceiver`. It sees
  only observations that already passed certificate grants, sequence and
  timestamp checks and durable persistence, and republishes each on the topic
  configured for its sensor. Sensors without a configured topic are dropped.
* **ROS 2 -> MRP.** :class:`RosToMrp` subscribes to a command topic, applies a
  bridge-local allowlist, deadline bound and queue bound, re-serializes the
  envelope and forwards it to the authenticated MRP lifecycle server with the
  bridge's own client certificate. Results and later state changes are
  published on a status topic. The bridge never actuates anything itself.

Messages are JSON text carried in ``std_msgs/msg/String`` so that no custom
interface package has to be built; ``docs/ros2-bridge.md`` proposes typed
interfaces. ``rclpy`` is optional: the bridge logic runs against any object
with the small :class:`InMemoryGraph` interface, and :class:`RclpyGraph`
adapts a real ``rclpy`` node.

Security note: a ROS 2 graph without SROS2 is unauthenticated. Every node that
can publish on the command topic acts with the bridge certificate's grants, so
grant the bridge only what any such node may do and keep ``allowed`` minimal.
``status`` and ``cancel`` are forwarded only for commands submitted through
this bridge, and ``cancel`` only for actions in ``cancellable`` (by default
every allowed action except ``stop``: an unauthenticated node must not be able
to withdraw a stop that another node issued).
"""
import argparse
import asyncio
import collections
import json
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping

from .lifecycle_client import LifecycleRequestRejected, MtlsLifecycleClient
from .lifecycle_server import MAX_ENVELOPE_BYTES, EnvelopeRejected, parse_envelope
from .lifecycle_store import MAX_COMMAND_LIFETIME_MS, TERMINAL_STATES
from .command_lifecycle import CommandState
from .profiles import Observation

DEFAULT_COMMAND_TOPIC = "mrp/command"
DEFAULT_STATUS_TOPIC = "mrp/status"
MAX_TOPIC_LENGTH = 256
_TOPIC = re.compile(r"/?[A-Za-z][A-Za-z0-9_]*(/[A-Za-z][A-Za-z0-9_]*)*")
_TERMINAL = frozenset(state.value for state in TERMINAL_STATES)
REJECT_REASONS = ("malformed", "not_allowed", "deadline", "busy", "duplicate", "unknown",
                  "server", "unavailable")


def _now_ms() -> int:
    return int(time.time() * 1000)


def valid_topic(name) -> bool:
    """Conservative subset of ROS 2 topic names: letters, digits, '_' and '/' separators."""
    return (isinstance(name, str) and len(name) <= MAX_TOPIC_LENGTH
            and _TOPIC.fullmatch(name) is not None and "__" not in name)


def _dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), allow_nan=False)


# -- graph adapters ---------------------------------------------------------
class InMemoryGraph:
    """Synchronous in-process topic graph with keep-last history (tests and benchmarks)."""

    def __init__(self, depth: int = 64):
        self._subscribers = collections.defaultdict(list)
        self._history = collections.defaultdict(lambda: collections.deque(maxlen=depth))
        self._lock = threading.Lock()

    def publisher(self, topic: str) -> Callable[[str], None]:
        if not valid_topic(topic):
            raise ValueError("invalid topic name")

        def publish(data: str) -> None:
            with self._lock:
                self._history[topic].append(data)
                callbacks = tuple(self._subscribers[topic])
            for callback in callbacks:
                callback(data)
        return publish

    def subscribe(self, topic: str, callback: Callable[[str], None]) -> None:
        if not valid_topic(topic):
            raise ValueError("invalid topic name")
        with self._lock:
            self._subscribers[topic].append(callback)

    def history(self, topic: str) -> list:
        with self._lock:
            return list(self._history[topic])


class RclpyGraph:
    """Adapter for a real ``rclpy`` node; messages are ``std_msgs/msg/String`` JSON."""

    def __init__(self, node, qos_depth: int = 10):
        from std_msgs.msg import String  # imported lazily: rclpy is optional
        self._node = node
        self._string = String
        self._depth = qos_depth
        self._subscriptions = {}  # keep references alive
        self._publishers = {}

    def publisher(self, topic: str) -> Callable[[str], None]:
        if not valid_topic(topic):
            raise ValueError("invalid topic name")
        pub = self._node.create_publisher(self._string, topic, self._depth)
        self._publishers[topic] = pub

        def publish(data: str) -> None:
            pub.publish(self._string(data=data))
        return publish

    def matched_subscribers(self, topic: str) -> int:
        """Subscribers DDS has matched to this bridge's publisher on ``topic``.

        Matching is per endpoint and not simultaneous: a remote node can already
        see this publisher before writer and reader have matched each other. With
        the default volatile QoS, samples published in that window are lost.
        """
        return self._publishers[topic].get_subscription_count()

    def subscribe(self, topic: str, callback: Callable[[str], None]) -> None:
        if not valid_topic(topic):
            raise ValueError("invalid topic name")
        if topic in self._subscriptions:
            raise ValueError("already subscribed")
        self._subscriptions[topic] = self._node.create_subscription(
            self._string, topic, lambda msg: callback(msg.data), self._depth)

    def matched_publishers(self, topic: str) -> int:
        """Remote publishers DDS has matched to this bridge's subscription on ``topic``.

        Humble has no ``Subscription.get_publisher_count``; there the graph count
        (publishers discovered on the topic) is returned, which can run ahead of
        the actual match.
        """
        subscription = self._subscriptions[topic]
        if hasattr(subscription, "get_publisher_count"):
            return subscription.get_publisher_count()
        return self._node.count_publishers(topic)


# -- MSP -> ROS 2 -------------------------------------------------------------
def observation_message(peer: str, stream_id: int, sequence: int, observation: Observation) -> str:
    return _dumps({"sensor": observation.sensor, "value": observation.value,
                   "unit": observation.unit, "timestamp_ms": observation.timestamp_ms,
                   "stream_id": stream_id, "sequence": sequence, "source_sha256": peer})


class MspToRos:
    """Republish verified MSP observations on one configured topic per sensor."""

    def __init__(self, graph, topics: Mapping[str, str]):
        if not topics:
            raise ValueError("at least one sensor topic required")
        self._publishers = {}
        for sensor, topic in topics.items():
            if not isinstance(sensor, str) or not sensor:
                raise ValueError("sensor name required")
            self._publishers[sensor] = graph.publisher(topic)
        self.published = 0
        self.dropped = 0

    def __call__(self, peer: str, stream_id: int, sequence: int, observation: Observation) -> None:
        publish = self._publishers.get(observation.sensor)
        if publish is None:
            self.dropped += 1
            return
        publish(observation_message(peer, stream_id, sequence, observation))
        self.published += 1


# -- ROS 2 -> MRP -------------------------------------------------------------
def status_message(command_id, op, state, reason=None) -> str:
    return _dumps({"command_id": command_id, "op": op, "state": state, "reason": reason})


def _wire_envelope(envelope: dict) -> bytes:
    """Re-serialize a parsed envelope so the server never sees the ROS-side bytes."""
    out = {"op": envelope["op"], "command_id": envelope["command_id"]}
    if envelope["op"] == "submit":
        action = envelope["action"]
        out["deadline_ms"] = envelope["deadline_ms"]
        out["action"] = {"name": action.name, "target": action.target}
    return _dumps(out).encode()


class RosToMrp:
    """Forward ROS 2 command messages to the authenticated MRP lifecycle server.

    ``on_command`` may be called from any thread (an rclpy executor); forwarding
    happens on the asyncio loop running :meth:`run` (or explicit :meth:`pump`).
    Bridge-local rejections carry a coarse ``reason``; server rejections are
    reported only as ``server`` because the server never discloses why.
    """

    def __init__(self, graph, client, *, allowed: Iterable[tuple[str, str]],
                 cancellable: Iterable[str] | None = None,
                 command_topic: str = DEFAULT_COMMAND_TOPIC,
                 status_topic: str = DEFAULT_STATUS_TOPIC,
                 max_pending: int = 64, max_tracked: int = 1024,
                 max_lifetime_ms: int = MAX_COMMAND_LIFETIME_MS, clock=_now_ms):
        allowed = frozenset((name, target) for name, target in allowed)
        if not allowed or any(name not in ("inspect", "stop") or not isinstance(target, str)
                              or not target for name, target in allowed):
            raise ValueError("allowlist must name supported actions and non-empty targets")
        for value in (max_pending, max_tracked, max_lifetime_ms):
            if type(value) is not int or value < 1:
                raise ValueError("bounds must be positive integers")
        if max_lifetime_ms > MAX_COMMAND_LIFETIME_MS:
            raise ValueError("lifetime bound exceeds the MRP server limit")
        names = {name for name, _ in allowed}
        cancellable = names - {"stop"} if cancellable is None else frozenset(cancellable)
        if not cancellable <= names:
            raise ValueError("cancellable actions must be allowed actions")
        self._cancellable = frozenset(cancellable)
        self._client = client
        self._allowed = allowed
        self._max_pending = max_pending
        self._max_tracked = max_tracked
        self._max_lifetime = max_lifetime_ms
        self._clock = clock
        self._lock = threading.Lock()
        self._pending = collections.deque()
        self._tracked = {}  # command_id -> last published non-terminal state
        # command_id -> action name, for every command submitted through this
        # bridge that is queued or still tracked. Bounded by max_tracked.
        self._owned = {}
        self._loop = None
        self._wake = None
        self.counters = collections.Counter()
        self._publish = graph.publisher(status_topic)
        graph.subscribe(command_topic, self.on_command)

    @property
    def tracked(self) -> int:
        return len(self._tracked)

    def _reject(self, command_id, op, reason):
        self.counters[f"rejected_{reason}"] += 1
        self._publish(status_message(command_id, op, "rejected", reason))

    def on_command(self, data) -> None:
        try:
            if not isinstance(data, str):
                raise EnvelopeRejected("text message required")
            envelope = parse_envelope(data.encode("utf-8"))
        except (EnvelopeRejected, UnicodeEncodeError):
            return self._reject(None, None, "malformed")
        op, command_id = envelope["op"], envelope["command_id"]
        if op == "submit":
            action = envelope["action"]
            if (action.name, action.target) not in self._allowed:
                return self._reject(command_id, op, "not_allowed")
            now = self._clock()
            if not now < envelope["deadline_ms"] <= now + self._max_lifetime:
                return self._reject(command_id, op, "deadline")
        with self._lock:
            owned = self._owned.get(command_id)
            if op == "submit":
                reason = "duplicate" if owned is not None else None
            elif owned is None:
                reason = "unknown"  # never forward for commands this bridge did not submit
            elif op == "cancel" and owned not in self._cancellable:
                reason = "not_allowed"
            else:
                reason = None
            if reason is None and (len(self._pending) >= self._max_pending or (
                    op == "submit" and len(self._owned) >= self._max_tracked)):
                reason = "busy"
            if reason is None:
                if op == "submit":
                    self._owned[command_id] = envelope["action"].name
                self._pending.append((op, command_id, _wire_envelope(envelope)))
        if reason is not None:
            return self._reject(command_id, op, reason)
        self.counters["queued"] += 1
        loop, wake = self._loop, self._wake
        if loop is not None and wake is not None:
            loop.call_soon_threadsafe(wake.set)

    def _forget(self, command_id) -> None:
        self._tracked.pop(command_id, None)
        with self._lock:
            self._owned.pop(command_id, None)

    async def _forward(self, op, command_id, payload) -> str | None:
        try:
            reply = await self._client.request(payload)
        except LifecycleRequestRejected:
            self._forget(command_id)
            self._reject(command_id, op, "server")
            return None
        except (OSError, asyncio.TimeoutError):
            if op == "submit":
                self._forget(command_id)  # outcome unknown; stop holding a slot
            self._reject(command_id, op, "unavailable")
            return None
        state = reply["state"]
        if reply["command_id"] != command_id or not isinstance(state, str):
            self._reject(command_id, op, "server")
            return None
        if state in _TERMINAL:
            self._forget(command_id)
        elif op in ("submit", "status") and state in (CommandState.ACCEPTED.value,
                                                      CommandState.PENDING.value,
                                                      CommandState.RUNNING.value):
            if command_id in self._tracked or len(self._tracked) < self._max_tracked:
                self._tracked[command_id] = state
            else:
                self._forget(command_id)
        self.counters["forwarded"] += 1
        return state

    async def pump(self) -> int:
        """Forward every queued command; return how many were processed."""
        processed = 0
        while True:
            with self._lock:
                if not self._pending:
                    return processed
                op, command_id, payload = self._pending.popleft()
            state = await self._forward(op, command_id, payload)
            if state is not None:
                self._publish(status_message(command_id, op, state))
            processed += 1

    async def poll(self) -> int:
        """Query tracked commands; publish only state changes. Return changes published."""
        changes = 0
        for command_id, last in list(self._tracked.items()):
            payload = _dumps({"op": "status", "command_id": command_id}).encode()
            state = await self._forward("status", command_id, payload)
            if state is not None and state != last:
                self._publish(status_message(command_id, "status", state))
                changes += 1
        return changes

    async def run(self, stop: asyncio.Event, poll_interval_s: float = 1.0) -> None:
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        if self._pending:
            self._wake.set()
        next_poll = self._loop.time() + poll_interval_s
        try:
            while not stop.is_set():
                timeout = max(0.0, next_poll - self._loop.time())
                waiters = [asyncio.ensure_future(self._wake.wait()), asyncio.ensure_future(stop.wait())]
                await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                for waiter in waiters:
                    waiter.cancel()
                self._wake.clear()
                await self.pump()
                if self._loop.time() >= next_poll:
                    await self.poll()
                    next_poll = self._loop.time() + poll_interval_s
        finally:
            self._loop = self._wake = None


# -- runnable ROS 2 node --------------------------------------------------------
def load_config(path) -> dict:
    """Validate the bridge configuration (see docs/ros2-bridge.md)."""
    with open(path, encoding="utf-8") as handle:
        config = json.load(handle)
    if not isinstance(config, dict) or not ({"msp", "mrp"} & set(config)):
        raise ValueError("config needs an 'msp' and/or 'mrp' section")
    for section in ("msp", "mrp"):
        if section in config:
            missing = {"cert", "key", "ca"} - set(config[section])
            if missing:
                raise ValueError(f"{section} section missing {sorted(missing)}")
    if "msp" in config and not config["msp"].get("grants"):
        raise ValueError("msp section needs grants")
    if "mrp" in config and not ({"port", "allowed"} <= set(config["mrp"])):
        raise ValueError("mrp section needs port and allowed")
    return config


async def run_bridge(graph, config: dict, stop: asyncio.Event, on_ready=None) -> dict:
    """Run the configured directions until ``stop`` is set; return bridge objects.

    ``on_ready(parts)`` is called once the receiver listens and forwarding runs.
    """
    from .observation_store import ObservationStateStore
    from .secure_observations import ObservationReceiver

    parts = {}
    server = store = None
    try:
        if "msp" in config:
            msp = config["msp"]
            topics, grants = {}, {}
            for grant in msp["grants"]:
                grants[(grant["peer_sha256"], int(grant["stream_id"]))] = grant["sensor"]
                topics[grant["sensor"]] = grant["topic"]
            parts["msp"] = MspToRos(graph, topics)
            store = ObservationStateStore(msp["store"]) if msp.get("store") else None
            receiver = ObservationReceiver(grants, store, listener=parts["msp"])
            server = await receiver.serve(msp.get("host", "127.0.0.1"), int(msp.get("port", 0)),
                                          msp["cert"], msp["key"], msp["ca"])
            parts["msp_port"] = server.sockets[0].getsockname()[1]
            parts["receiver"] = receiver
        tasks = []
        if "mrp" in config:
            mrp = config["mrp"]
            client = MtlsLifecycleClient(mrp.get("host", "127.0.0.1"), int(mrp["port"]),
                                         mrp["cert"], mrp["key"], mrp["ca"])
            parts["mrp"] = RosToMrp(
                graph, client, allowed=[tuple(item) for item in mrp["allowed"]],
                cancellable=mrp.get("cancellable"),
                command_topic=mrp.get("command_topic", DEFAULT_COMMAND_TOPIC),
                status_topic=mrp.get("status_topic", DEFAULT_STATUS_TOPIC))
            parts["mrp_client"] = client
            tasks.append(asyncio.ensure_future(
                parts["mrp"].run(stop, float(mrp.get("poll_interval_s", 1.0)))))
        if on_ready is not None:
            on_ready(parts)
        await stop.wait()
        for task in tasks:
            await task
        return parts
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
        if "mrp_client" in parts:
            await parts["mrp_client"].close()
        if store is not None:
            store.close()


async def _serve_node(graph, config: dict, spin_stopped: threading.Event, stop_holder: dict) -> None:
    """Run the bridge until SIGINT/SIGTERM or until the ROS 2 context goes away."""
    import signal

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    stop_holder["stop"] = lambda: loop.call_soon_threadsafe(stop.set)
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
            installed.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):  # non-main thread / platform
            pass
    if spin_stopped.is_set():
        stop.set()
    try:
        await run_bridge(graph, config, stop)
    finally:
        stop_holder.pop("stop", None)
        for sig in installed:
            loop.remove_signal_handler(sig)


def _init_rclpy(rclpy) -> None:
    """Initialise rclpy without its own SIGINT/SIGTERM handlers.

    rclpy's default handlers shut the context down but cannot stop the asyncio
    side, so a SIGTERM (``ros2 launch``, systemd, ``docker stop``) left the
    bridge running with a dead ROS node. The bridge handles both signals itself.
    """
    try:
        from rclpy.signals import SignalHandlerOptions
    except ImportError:  # very old rclpy: keep its defaults
        rclpy.init()
        return
    rclpy.init(signal_handler_options=SignalHandlerOptions.NO)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="MSP/MRP <-> ROS 2 bridge (simulation only)")
    parser.add_argument("config", help="JSON bridge configuration")
    parser.add_argument("--node-name", default="msp_bridge")
    args = parser.parse_args(argv)
    config = load_config(args.config)
    try:
        import rclpy
    except ImportError:
        parser.exit(2, "rclpy is not installed; source a ROS 2 environment first\n")
    _init_rclpy(rclpy)
    node = rclpy.create_node(args.node_name)
    stop_spin = threading.Event()
    spin_stopped = threading.Event()
    stop_holder = {}

    def spin():
        try:
            while not stop_spin.is_set() and rclpy.ok():
                rclpy.spin_once(node, timeout_sec=0.1)
        except Exception:  # context shut down externally (ExternalShutdownException etc.)
            if not stop_spin.is_set():
                raise
        finally:
            spin_stopped.set()
            request_stop = stop_holder.get("stop")
            if request_stop is not None:  # a dead ROS node must not leave the bridge running
                try:
                    request_stop()
                except RuntimeError:  # the event loop already finished
                    pass

    spinner = threading.Thread(target=spin, daemon=True)
    spinner.start()
    try:
        asyncio.run(_serve_node(RclpyGraph(node), config, spin_stopped, stop_holder))
    except KeyboardInterrupt:
        pass
    finally:
        stop_spin.set()
        spinner.join(timeout=2)
        node.destroy_node()
        if hasattr(rclpy, "try_shutdown"):  # no error if a signal already shut it down
            rclpy.try_shutdown()
        else:
            rclpy.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
