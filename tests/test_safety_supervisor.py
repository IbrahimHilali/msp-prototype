"""Safety supervisor against a simulated actuator. No hardware is touched."""
import pathlib
import tempfile
import threading
import time
import unittest

from physical_protocols.authorization import AuthorizationError, Capability, CapabilityPolicy
from physical_protocols.hardware import SimulatedActuator
from physical_protocols.lifecycle_store import CommandLedger, LifecycleRejected
from physical_protocols.profiles import Action
from physical_protocols.safety import (AxisLimits, SafetyConfig, SafetyRejected,
                                       SafetySupervisor)
from physical_protocols.supervised_server import SupervisedLifecycleServer


class Clock:
    def __init__(self, start=1_000):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, ms):
        self.now += ms


LIMITS = {
    "shoulder": AxisLimits(-1.0, 1.0, max_velocity=2.0, max_following_error=0.05),
    "elbow": AxisLimits(0.0, 2.0, max_velocity=1.0, max_following_error=0.05),
}


def make(interlocks=("door",), **overrides):
    clock = Clock()
    device = SimulatedActuator(LIMITS, clock, initial={"elbow": 1.0})
    config = SafetyConfig(LIMITS, interlocks=interlocks, **overrides)
    events = []
    supervisor = SafetySupervisor(device, config, clock, on_event=events.append)
    return clock, device, supervisor, events


def arm(supervisor, clock):
    for name in supervisor.config.interlocks:
        supervisor.set_interlock(name, True)
    supervisor.heartbeat()
    supervisor.reset("operator-1")
    assert supervisor.armed


class StartupAndResetTests(unittest.TestCase):
    def test_starts_latched_and_stops_device(self):
        _clock, device, supervisor, _ = make()
        self.assertFalse(supervisor.armed)
        self.assertEqual(supervisor.trip_reasons, {"startup"})
        self.assertEqual(device.count("safe_stop"), 1)
        with self.assertRaises(SafetyRejected):
            supervisor.execute({"shoulder": 0.0, "elbow": 1.0}, 100)
        self.assertEqual(device.count("apply"), 0)

    def test_reset_requires_heartbeat_interlocks_and_operator(self):
        clock, device, supervisor, _ = make()
        with self.assertRaises(SafetyRejected):
            supervisor.reset("op")  # no heartbeat, door open
        supervisor.heartbeat()
        with self.assertRaisesRegex(SafetyRejected, "interlock:door"):
            supervisor.reset("op")
        supervisor.set_interlock("door", True)
        with self.assertRaises(SafetyRejected):
            supervisor.reset("")
        supervisor.reset("op")
        self.assertTrue(supervisor.armed)
        self.assertEqual(device.count("release"), 1)
        self.assertIn("reset", [e.kind for e in supervisor.audit_log()])

    def test_reset_refused_while_device_moving(self):
        clock, device, supervisor, _ = make()
        arm(supervisor, clock)
        supervisor.execute({"shoulder": 0.1, "elbow": 1.0}, 100)
        device.faults.stop_fails = True
        supervisor.emergency_stop("test")
        device.faults.stop_fails = False
        with self.assertRaisesRegex(SafetyRejected, "not_stopped|unconfirmed"):
            supervisor.reset("op")

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            AxisLimits(1.0, 1.0, 1.0, 0.1)
        with self.assertRaises(ValueError):
            AxisLimits(0.0, float("nan"), 1.0, 0.1)
        with self.assertRaises(ValueError):
            AxisLimits(0.0, 1.0, 0.0, 0.1)
        with self.assertRaises(ValueError):
            SafetyConfig(LIMITS, heartbeat_timeout_ms=0)
        with self.assertRaises(ValueError):
            SafetyConfig(LIMITS, interlocks=("a", "a"))
        clock = Clock()
        with self.assertRaises(ValueError):
            SafetySupervisor(SimulatedActuator(["shoulder"], clock), SafetyConfig(LIMITS), clock)


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.device, self.supervisor, _ = make()
        arm(self.supervisor, self.clock)

    def assert_rejected(self, positions, duration=1000):
        with self.assertRaises(SafetyRejected):
            self.supervisor.execute(positions, duration)
        self.assertEqual(self.device.count("apply"), 0)
        self.assertTrue(self.supervisor.armed, "a rejected setpoint is not a fault")

    def test_valid_setpoint_is_sent(self):
        self.supervisor.execute({"shoulder": 0.5, "elbow": 1.5}, 1000)
        self.assertEqual(self.device.calls[-1], ("apply", {"shoulder": 0.5, "elbow": 1.5}, 1000))

    def test_position_outside_envelope(self):
        self.assert_rejected({"shoulder": 1.01, "elbow": 1.0})
        self.assert_rejected({"shoulder": 0.0, "elbow": -0.01})

    def test_missing_extra_or_non_finite_axis(self):
        self.assert_rejected({"shoulder": 0.0})
        self.assert_rejected({"shoulder": 0.0, "elbow": 1.0, "wrist": 0.0})
        self.assert_rejected({"shoulder": float("nan"), "elbow": 1.0})
        self.assert_rejected({"shoulder": float("inf"), "elbow": 1.0})
        self.assert_rejected({"shoulder": True, "elbow": 1.0})
        self.assert_rejected({"shoulder": "0", "elbow": 1.0})
        self.assert_rejected([("shoulder", 0.0), ("elbow", 1.0)])

    def test_implied_velocity_limit(self):
        # elbow 1.0 -> 2.0 in 900 ms is 1.11/s > 1.0/s
        self.assert_rejected({"shoulder": 0.0, "elbow": 2.0}, 900)
        self.supervisor.execute({"shoulder": 0.0, "elbow": 2.0}, 1000)

    def test_duration_bounds(self):
        self.assert_rejected({"shoulder": 0.0, "elbow": 1.0}, 0)
        self.assert_rejected({"shoulder": 0.0, "elbow": 1.0}, 10_001)
        self.assert_rejected({"shoulder": 0.0, "elbow": 1.0}, 100.0)


class EmergencyStopTests(unittest.TestCase):
    def test_estop_latches_and_blocks_motion(self):
        clock, device, supervisor, events = make()
        arm(supervisor, clock)
        self.assertTrue(supervisor.emergency_stop("pendant", "button"))
        self.assertFalse(supervisor.armed)
        self.assertIn("estop:pendant:button", supervisor.trip_reasons)
        with self.assertRaises(SafetyRejected):
            supervisor.execute({"shoulder": 0.0, "elbow": 1.0}, 100)
        self.assertEqual(device.count("apply"), 0)
        self.assertIn("trip", [e.kind for e in events])
        supervisor.heartbeat()
        supervisor.reset("op")  # explicit reset re-arms
        self.assertTrue(supervisor.armed)

    def test_estop_does_not_wait_for_in_flight_apply_and_wins_race(self):
        clock, device, supervisor, _ = make()
        arm(supervisor, clock)
        gate = threading.Event()
        device.faults.apply_gate = gate
        device.faults.accept_unpowered = True  # the racing setpoint reaches the device
        errors = []

        def move():
            try:
                supervisor.execute({"shoulder": 0.2, "elbow": 1.0}, 1000)
            except SafetyRejected as exc:
                errors.append(exc)

        mover = threading.Thread(target=move)
        mover.start()
        time.sleep(0.05)  # mover now blocked inside device.apply holding the motion lock
        started = time.monotonic()
        supervisor.emergency_stop("remote")
        self.assertLess(time.monotonic() - started, 0.5, "e-stop must not wait for apply")
        stops_before = device.count("safe_stop")
        gate.set()
        mover.join(5)
        self.assertEqual(len(errors), 1)
        # The last device call is a stop issued after the racing apply landed.
        self.assertEqual(device.calls[-1], ("safe_stop",))
        self.assertGreater(device.count("safe_stop"), stops_before)
        self.assertTrue(device.read_state().stopped)

    def test_trip_during_reset_keeps_supervisor_latched(self):
        clock, device, supervisor, _ = make(interlocks=())
        supervisor.heartbeat()
        original = device.release

        def release_then_estop():
            original()
            supervisor.emergency_stop("concurrent")

        device.release = release_then_estop
        with self.assertRaisesRegex(SafetyRejected, "trip during reset"):
            supervisor.reset("op")
        self.assertFalse(supervisor.armed)
        self.assertEqual(device.calls[-1], ("safe_stop",))

    def test_failed_stop_stays_latched_and_is_retried(self):
        clock, device, supervisor, events = make()
        arm(supervisor, clock)
        device.faults.stop_fails = True
        self.assertFalse(supervisor.emergency_stop("pendant"))
        self.assertFalse(supervisor.stop_confirmed)
        self.assertIn("stop:failed", supervisor.trip_reasons)
        self.assertIn("stop_failed", [e.kind for e in events])
        supervisor.heartbeat()
        with self.assertRaises(SafetyRejected):
            supervisor.reset("op")
        device.faults.stop_fails = False
        supervisor.check()  # watchdog retries the stop
        self.assertTrue(supervisor.stop_confirmed)
        supervisor.heartbeat()
        supervisor.reset("op")
        self.assertTrue(supervisor.armed)

    def test_audit_sink_failure_never_blocks_stop(self):
        clock = Clock()
        device = SimulatedActuator(LIMITS, clock, initial={"elbow": 1.0})

        def broken(_event):
            raise RuntimeError("disk full")

        supervisor = SafetySupervisor(device, SafetyConfig(LIMITS), clock, on_event=broken)
        supervisor.heartbeat()
        supervisor.reset("op")
        self.assertTrue(supervisor.emergency_stop("x"))
        self.assertFalse(supervisor.armed)


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.device, self.supervisor, _ = make()
        arm(self.supervisor, self.clock)

    def test_heartbeat_keeps_supervisor_armed(self):
        for _ in range(10):
            self.clock.advance(200)
            self.supervisor.heartbeat()
            self.assertEqual(self.supervisor.check(), ())
        self.assertTrue(self.supervisor.armed)

    def test_missed_heartbeat_trips(self):
        self.clock.advance(251)
        self.assertIn("watchdog:heartbeat", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)
        self.assertEqual(self.device.calls[-1], ("safe_stop",))

    def test_execute_refuses_on_stale_heartbeat_without_watchdog_cycle(self):
        self.clock.advance(300)
        with self.assertRaisesRegex(SafetyRejected, "heartbeat"):
            self.supervisor.execute({"shoulder": 0.0, "elbow": 1.0}, 100)
        self.assertEqual(self.device.count("apply"), 0)
        self.assertFalse(self.supervisor.armed)

    def test_frozen_feedback_trips(self):
        self.device.faults.freeze_feedback = True
        self.supervisor.check()
        self.clock.advance(101)
        self.supervisor.heartbeat()
        self.assertIn("feedback:stale", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)

    def test_unreadable_feedback_trips(self):
        self.device.faults.read_fails = True
        self.assertIn("feedback:unavailable", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)

    def test_device_reported_fault_trips(self):
        self.device.faults.reported_fault = "overcurrent"
        self.assertIn("device:fault", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)

    def test_measured_position_outside_envelope_trips(self):
        self.device.faults.drift = 1.5  # elbow measured at 2.5 > 2.0
        self.assertIn("envelope:position:elbow", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)

    def test_following_error_after_settle_trips(self):
        self.supervisor.execute({"shoulder": 0.5, "elbow": 1.0}, 500)
        self.device.settle()
        self.device.faults.drift = 0.1  # device did not reach the target
        self.clock.advance(400)
        self.supervisor.heartbeat()
        self.assertEqual(self.supervisor.check(), ())  # still within move + settle window
        self.clock.advance(400)
        self.supervisor.heartbeat()
        self.assertIn("following_error:shoulder", self.supervisor.check())
        self.assertFalse(self.supervisor.armed)

    def test_apply_failure_trips(self):
        self.device.faults.apply_fails = True
        with self.assertRaises(SafetyRejected):
            self.supervisor.execute({"shoulder": 0.0, "elbow": 1.0}, 100)
        self.assertIn("device:apply_failed", self.supervisor.trip_reasons)

    def test_unverified_stop_is_detected_and_retried(self):
        self.supervisor.execute({"shoulder": 0.2, "elbow": 1.0}, 200)
        # Device silently ignores the stop: stays moving.
        original = self.device.safe_stop
        self.device.safe_stop = lambda: self.device.calls.append(("safe_stop",))
        self.supervisor.emergency_stop("pendant")
        self.clock.advance(501)
        self.supervisor.heartbeat()
        self.assertIn("stop:unverified", self.supervisor.check())
        with self.assertRaises(SafetyRejected):
            self.supervisor.reset("op")
        self.device.safe_stop = original
        self.clock.advance(501)
        self.supervisor.heartbeat()
        self.supervisor.check()
        self.supervisor.reset("op")

    def test_background_watchdog_trips_without_heartbeat(self):
        device = SimulatedActuator(LIMITS, lambda: int(time.monotonic() * 1000), initial={"elbow": 1.0})
        config = SafetyConfig(LIMITS, heartbeat_timeout_ms=100, feedback_timeout_ms=1000)
        supervisor = SafetySupervisor(device, config)
        supervisor.heartbeat()
        supervisor.reset("op")
        supervisor.start_watchdog(10)
        try:
            deadline = time.monotonic() + 3
            while supervisor.armed and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIn("watchdog:heartbeat", supervisor.trip_reasons)
        finally:
            supervisor.stop_watchdog()
        self.assertIn("watchdog:stopped", supervisor.trip_reasons)


class InterlockTests(unittest.TestCase):
    def test_opening_interlock_trips_and_closing_does_not_rearm(self):
        clock, device, supervisor, _ = make(interlocks=("door", "light_curtain"))
        arm(supervisor, clock)
        supervisor.set_interlock("light_curtain", False)
        self.assertFalse(supervisor.armed)
        self.assertEqual(device.calls[-1], ("safe_stop",))
        supervisor.heartbeat()
        with self.assertRaisesRegex(SafetyRejected, "light_curtain"):
            supervisor.reset("op")
        supervisor.set_interlock("light_curtain", True)
        self.assertFalse(supervisor.armed)
        supervisor.reset("op")
        self.assertTrue(supervisor.armed)

    def test_unknown_interlock_and_bad_state_rejected(self):
        _clock, _device, supervisor, _ = make()
        with self.assertRaises(ValueError):
            supervisor.set_interlock("window", True)
        with self.assertRaises(ValueError):
            supervisor.set_interlock("door", 1)


class SupervisedServerTests(unittest.TestCase):
    PEER = "a" * 64
    OTHER = "b" * 64

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.wall = 1_700_000_000_000
        self.ledger = CommandLedger(str(pathlib.Path(self.tmp.name) / "l.sqlite"), capacity=1,
                                    now_ms=self.wall)
        self.addCleanup(self.ledger.close)
        self.policy = CapabilityPolicy([Capability(self.PEER, "stop", "arm-1"),
                                        Capability(self.PEER, "stop", "everything"),
                                        Capability(self.PEER, "inspect", "arm-1")])
        self.devices = {}
        self.supervisors = {}
        for name in ("arm-1", "arm-2"):
            clock, device, supervisor, _ = make(interlocks=())
            arm(supervisor, clock)
            self.devices[name], self.supervisors[name] = device, supervisor
        self.server = SupervisedLifecycleServer(self.policy, self.ledger, self.supervisors,
                                                clock=lambda: self.wall)

    def submit(self, peer, command_id, name, target):
        return self.server.dispatch(peer, {"op": "submit", "command_id": command_id,
                                           "deadline_ms": self.wall + 1000,
                                           "action": Action(name, target)})

    def test_stop_reaches_supervisor_before_ledger(self):
        self.submit(self.PEER, "c1", "stop", "arm-1")
        self.assertFalse(self.supervisors["arm-1"].armed)
        self.assertTrue(self.supervisors["arm-2"].armed)
        # Ledger is now full (capacity 1) and c1 is a duplicate: stop still lands.
        self.supervisors["arm-1"].heartbeat()
        self.supervisors["arm-1"].reset("op")
        with self.assertRaises(LifecycleRejected):
            self.submit(self.PEER, "c1", "stop", "arm-1")
        self.assertFalse(self.supervisors["arm-1"].armed)

    def test_unknown_target_stops_every_device(self):
        self.submit(self.PEER, "c1", "stop", "everything")
        self.assertFalse(any(s.armed for s in self.supervisors.values()))

    def test_unauthorized_or_revoked_peer_cannot_stop(self):
        with self.assertRaises(AuthorizationError):
            self.submit(self.OTHER, "c1", "stop", "arm-1")
        self.policy.revoke(self.PEER)
        with self.assertRaises(AuthorizationError):
            self.submit(self.PEER, "c2", "stop", "arm-1")
        self.assertTrue(all(s.armed for s in self.supervisors.values()))

    def test_inspect_does_not_stop(self):
        self.submit(self.PEER, "c1", "inspect", "arm-1")
        self.assertTrue(all(s.armed for s in self.supervisors.values()))


if __name__ == "__main__":
    unittest.main()
