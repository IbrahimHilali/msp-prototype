"""Local safety supervisor between MRP commands and an actuated device.

The supervisor is the only component allowed to call an
:class:`~physical_protocols.hardware.ActuatorDevice`. It enforces:

* **Latched stop.** The supervisor starts stopped (reason ``startup``). Any trip
  (emergency stop, watchdog, interlock, feedback or device fault) commands
  ``safe_stop`` immediately and stays latched until an operator calls
  :meth:`SafetySupervisor.reset` while every condition is healthy. Nothing
  re-arms automatically.
* **Emergency stop bypasses every queue.** :meth:`emergency_stop` does not wait
  for the command ledger, the motion lock or a running ``apply``. If a setpoint
  was being sent concurrently, the supervisor commands ``safe_stop`` again
  once that ``apply`` returns, so a stop always wins a race.
* **Motion envelope.** Each setpoint must name every axis exactly once with
  finite positions inside ``[min_position, max_position]`` and an implied
  speed (distance from measured position over ``duration_ms``) at or below
  ``max_velocity``. Setpoints are rejected, never clamped.
* **Watchdog.** The commanding controller must call :meth:`heartbeat` at least
  every ``heartbeat_timeout_ms``. :meth:`check` (run by the watchdog thread)
  trips on a missing heartbeat, stale or unreadable feedback, a device-reported
  fault, measured position or speed outside the envelope, following error after
  a move should have settled, or a stop the device does not confirm.
* **Interlocks.** Named interlocks start *open* (unknown state is unsafe).
  Opening one trips; closing one never re-arms on its own.

Time comes from an injectable monotonic millisecond clock, never wall time,
so wall-clock changes cannot hide a missed heartbeat.

This is defence in depth in software. It is not a certified safety function and
does not replace a hardwired emergency-stop circuit or a hardware watchdog.
"""
from collections import deque
from dataclasses import dataclass
import math
import threading
import time
from types import MappingProxyType
from typing import Callable, Mapping, Optional, Tuple

from .hardware import ActuatorDevice, DeviceState, finite

MAX_REASON_LENGTH = 160


def monotonic_ms() -> int:
    return time.monotonic_ns() // 1_000_000


class SafetyRejected(PermissionError):
    """A motion request or reset was refused. The device was not moved."""


@dataclass(frozen=True)
class AxisLimits:
    min_position: float
    max_position: float
    max_velocity: float  # position units per second, measured and implied
    max_following_error: float  # allowed |measured - commanded| once settled

    def __post_init__(self):
        values = (self.min_position, self.max_position, self.max_velocity, self.max_following_error)
        if not all(finite(v) for v in values):
            raise ValueError("axis limits must be finite numbers")
        if not self.min_position < self.max_position:
            raise ValueError("min_position must be below max_position")
        if self.max_velocity <= 0 or self.max_following_error <= 0:
            raise ValueError("velocity and following-error limits must be positive")


@dataclass(frozen=True)
class SafetyConfig:
    limits: Mapping[str, AxisLimits]
    interlocks: Tuple[str, ...] = ()
    heartbeat_timeout_ms: int = 250
    feedback_timeout_ms: int = 100
    stop_timeout_ms: int = 500  # device must report stopped within this time
    settle_ms: int = 200  # following error is checked this long after a move ends
    min_duration_ms: int = 10
    max_duration_ms: int = 10_000

    def __post_init__(self):
        if not self.limits or not all(isinstance(k, str) and k and isinstance(v, AxisLimits)
                                      for k, v in self.limits.items()):
            raise ValueError("limits must map axis names to AxisLimits")
        object.__setattr__(self, "limits", MappingProxyType(dict(self.limits)))
        object.__setattr__(self, "interlocks", tuple(self.interlocks))
        if len(set(self.interlocks)) != len(self.interlocks) or not all(
                isinstance(n, str) and n for n in self.interlocks):
            raise ValueError("interlock names must be unique non-empty strings")
        timings = (self.heartbeat_timeout_ms, self.feedback_timeout_ms, self.stop_timeout_ms,
                   self.settle_ms, self.min_duration_ms, self.max_duration_ms)
        if not all(type(t) is int and t > 0 for t in timings):
            raise ValueError("timings must be positive integers")
        if self.min_duration_ms > self.max_duration_ms:
            raise ValueError("min_duration_ms exceeds max_duration_ms")


@dataclass(frozen=True)
class SafetyEvent:
    at_ms: int
    kind: str  # trip | stop | stop_failed | reset | reset_refused | motion | interlock | rejected
    detail: str


def _bounded(text: str) -> str:
    text = str(text)
    return text if len(text) <= MAX_REASON_LENGTH else text[:MAX_REASON_LENGTH]


class SafetySupervisor:
    def __init__(self, device: ActuatorDevice, config: SafetyConfig,
                 clock: Callable[[], int] = monotonic_ms, *, audit_limit: int = 1024,
                 on_event: Optional[Callable[[SafetyEvent], None]] = None):
        if set(device.axes) != set(config.limits) or len(device.axes) != len(config.limits):
            raise ValueError("config limits must cover exactly the device axes")
        self.device = device
        self.config = config
        self._clock = clock
        self._on_event = on_event
        self._state_lock = threading.Lock()  # short critical sections only, never device I/O
        self._motion_lock = threading.Lock()  # serialises apply/reset; never taken by stops
        self._trips = set()
        self._generation = 0  # increments on every trip
        self._stop_confirmed = False
        self._stop_requested_at = None
        self._interlocks = {name: False for name in config.interlocks}
        self._last_heartbeat = None
        self._last_feedback_ts = None
        self._feedback_changed_at = None
        self._commanded = None
        self._commanded_settle_at = None
        self._audit = deque(maxlen=audit_limit)
        self._watchdog = None
        self._watchdog_stop = threading.Event()
        self._trip("startup")

    # -- introspection ----------------------------------------------------
    @property
    def armed(self) -> bool:
        with self._state_lock:
            return not self._trips

    @property
    def trip_reasons(self) -> frozenset:
        with self._state_lock:
            return frozenset(self._trips)

    @property
    def stop_confirmed(self) -> bool:
        with self._state_lock:
            return self._stop_confirmed

    def audit_log(self):
        with self._state_lock:
            return list(self._audit)

    def _record(self, kind, detail):
        # Caller holds _state_lock.
        event = SafetyEvent(self._clock(), kind, _bounded(detail))
        self._audit.append(event)
        return event

    def _emit(self, event):
        if self._on_event is not None and event is not None:
            try:
                self._on_event(event)
            except Exception:  # audit sinks must never block a stop
                pass

    # -- stop path --------------------------------------------------------
    def _trip(self, reason: str) -> bool:
        """Latch ``reason`` and command a stop. Returns True if the stop was confirmed."""
        reason = _bounded(reason)
        with self._state_lock:
            new = reason not in self._trips
            self._trips.add(reason)
            self._generation += 1
            self._commanded = None
            event = self._record("trip", reason) if new else None
        self._emit(event)
        return self._command_stop()

    def _command_stop(self) -> bool:
        try:
            self.device.safe_stop()
        except Exception as exc:  # any driver failure means the stop is unconfirmed
            with self._state_lock:
                self._stop_confirmed = False
                self._stop_requested_at = self._clock()
                self._trips.add("stop:failed")
                event = self._record("stop_failed", f"{type(exc).__name__}: {exc}")
            self._emit(event)
            return False
        with self._state_lock:
            self._stop_confirmed = True
            self._stop_requested_at = self._clock()
            event = self._record("stop", "safe_stop commanded")
        self._emit(event)
        return True

    def emergency_stop(self, source: str, detail: str = "") -> bool:
        """Latch a stop from ``source`` immediately. Safe from any thread.

        Returns whether the device accepted the stop command. Even when it
        returns False the supervisor stays latched and refuses all motion.
        """
        if not isinstance(source, str) or not source:
            source = "unknown"
        return self._trip(f"estop:{source}" + (f":{detail}" if detail else ""))

    # -- inputs -----------------------------------------------------------
    def heartbeat(self) -> None:
        with self._state_lock:
            self._last_heartbeat = self._clock()

    def set_interlock(self, name: str, closed: bool) -> None:
        if type(closed) is not bool:
            raise ValueError("interlock state must be a bool")
        with self._state_lock:
            if name not in self._interlocks:
                raise ValueError("unknown interlock")
            changed = self._interlocks[name] != closed
            self._interlocks[name] = closed
            event = self._record("interlock", f"{name}={'closed' if closed else 'open'}") if changed else None
        self._emit(event)
        if not closed:
            self._trip(f"interlock:{name}")

    # -- condition evaluation -------------------------------------------
    def _read(self):
        try:
            state = self.device.read_state()
        except Exception:
            return None
        if not isinstance(state, DeviceState) or type(state.timestamp_ms) is not int:
            return None
        return state

    def _conditions(self, state: Optional[DeviceState], now: int):
        """Return every unsafe condition currently present (without tripping)."""
        problems = []
        with self._state_lock:
            heartbeat = self._last_heartbeat
            open_interlocks = [n for n, closed in self._interlocks.items() if not closed]
            commanded, settle_at = self._commanded, self._commanded_settle_at
            tripped = bool(self._trips)
            stop_at, stop_confirmed = self._stop_requested_at, self._stop_confirmed
            if state is not None:
                if state.timestamp_ms != self._last_feedback_ts:
                    self._last_feedback_ts = state.timestamp_ms
                    self._feedback_changed_at = now
                feedback_age = now - self._feedback_changed_at
        if heartbeat is None or now - heartbeat > self.config.heartbeat_timeout_ms:
            problems.append("watchdog:heartbeat")
        problems.extend(f"interlock:{n}" for n in open_interlocks)
        if state is None:
            problems.append("feedback:unavailable")
            return problems
        if feedback_age > self.config.feedback_timeout_ms:
            problems.append("feedback:stale")
        if state.fault is not None:
            problems.append("device:fault")
        if set(state.axes) != set(self.config.limits):
            problems.append("feedback:axes")
            return problems
        for axis, limits in self.config.limits.items():
            measured = state.axes[axis]
            if not (finite(measured.position) and finite(measured.velocity)):
                problems.append(f"feedback:invalid:{axis}")
                continue
            if not limits.min_position <= measured.position <= limits.max_position:
                problems.append(f"envelope:position:{axis}")
            if abs(measured.velocity) > limits.max_velocity:
                problems.append(f"envelope:velocity:{axis}")
            if commanded is not None and now >= settle_at and \
                    abs(measured.position - commanded[axis]) > limits.max_following_error:
                problems.append(f"following_error:{axis}")
        if tripped and not state.stopped and stop_at is not None and \
                now - stop_at > self.config.stop_timeout_ms:
            problems.append("stop:unverified")
        if tripped and not stop_confirmed:
            problems.append("stop:unconfirmed")
        return problems

    def check(self) -> Tuple[str, ...]:
        """One watchdog cycle: trip on every unsafe condition. Returns them."""
        now = self._clock()
        problems = self._conditions(self._read(), now)
        with self._state_lock:
            armed = not self._trips
        for problem in problems:
            if problem in ("stop:unverified", "stop:unconfirmed"):
                # Retry the stop; latch the reason so reset sees it.
                self._trip(problem)
            elif armed or problem not in self.trip_reasons:
                self._trip(problem)
        return tuple(problems)

    # -- motion -----------------------------------------------------------
    def _validate(self, positions, duration_ms, state: DeviceState):
        if type(duration_ms) is not int or not \
                self.config.min_duration_ms <= duration_ms <= self.config.max_duration_ms:
            raise SafetyRejected("duration outside bounds")
        if not isinstance(positions, Mapping) or set(positions) != set(self.config.limits):
            raise SafetyRejected("setpoint must name every axis exactly once")
        clean = {}
        for axis, limits in self.config.limits.items():
            target = positions[axis]
            if not finite(target):
                raise SafetyRejected(f"non-finite setpoint for {axis}")
            if not limits.min_position <= target <= limits.max_position:
                raise SafetyRejected(f"position outside envelope for {axis}")
            speed = abs(target - state.axes[axis].position) * 1000.0 / duration_ms
            if not math.isfinite(speed) or speed > limits.max_velocity:
                raise SafetyRejected(f"implied velocity exceeds limit for {axis}")
            clean[axis] = float(target)
        return clean

    def execute(self, positions: Mapping[str, float], duration_ms: int) -> None:
        """Validate and send one setpoint. Raises SafetyRejected if refused."""
        with self._motion_lock:
            with self._state_lock:
                if self._trips:
                    raise SafetyRejected("supervisor stopped: " + ",".join(sorted(self._trips)))
                generation = self._generation
            now = self._clock()
            state = self._read()
            problems = [p for p in self._conditions(state, now) if not p.startswith("following_error")]
            if problems:
                for problem in problems:
                    self._trip(problem)
                raise SafetyRejected("unsafe condition: " + ",".join(problems))
            try:
                clean = self._validate(positions, duration_ms, state)
            except SafetyRejected as exc:
                with self._state_lock:
                    event = self._record("rejected", str(exc))
                self._emit(event)
                raise
            with self._state_lock:
                if self._generation != generation or self._trips:
                    raise SafetyRejected("supervisor stopped")
                self._commanded = clean
                self._commanded_settle_at = now + duration_ms + self.config.settle_ms
                event = self._record("motion", f"{duration_ms}ms {sorted(clean.items())}")
            self._emit(event)
            try:
                self.device.apply(clean, duration_ms)
            except Exception as exc:
                self._trip("device:apply_failed")
                raise SafetyRejected("device rejected setpoint") from exc
            finally:
                with self._state_lock:
                    raced = self._generation != generation
                if raced:
                    # A stop arrived while apply was in flight: stop again so it wins.
                    self._command_stop()
            if raced:
                raise SafetyRejected("stopped during motion")

    # -- reset ------------------------------------------------------------
    def reset(self, operator: str) -> None:
        """Clear a latched stop. Refused unless every condition is healthy."""
        if not isinstance(operator, str) or not operator or len(operator) > 64:
            raise SafetyRejected("operator identity required")
        with self._motion_lock:
            now = self._clock()
            state = self._read()
            with self._state_lock:
                self._commanded = None  # following error restarts from the next move
            problems = [p for p in self._conditions(state, now)
                        if p not in ("stop:unverified",)]
            if state is not None and not state.stopped:
                problems.append("device:not_stopped")
            if problems:
                with self._state_lock:
                    event = self._record("reset_refused", f"{operator}: {','.join(problems)}")
                self._emit(event)
                raise SafetyRejected("reset refused: " + ",".join(problems))
            with self._state_lock:
                generation = self._generation
            try:
                self.device.release()
            except Exception as exc:
                self._trip("device:release_failed")
                raise SafetyRejected("device refused release") from exc
            with self._state_lock:
                if self._generation == generation:
                    cleared = sorted(self._trips)
                    self._trips.clear()
                    event = self._record("reset", f"{operator} cleared {','.join(cleared)}")
                    raced = False
                else:
                    event, raced = None, True
            if raced:
                self._command_stop()
                raise SafetyRejected("trip during reset")
            self._emit(event)

    # -- watchdog thread --------------------------------------------------
    def start_watchdog(self, period_ms: int = 20) -> None:
        if type(period_ms) is not int or period_ms <= 0:
            raise ValueError("period must be a positive integer")
        if self._watchdog is not None:
            raise RuntimeError("watchdog already running")
        self._watchdog_stop.clear()

        def loop():
            while not self._watchdog_stop.wait(period_ms / 1000):
                try:
                    self.check()
                except Exception:
                    self._trip("watchdog:error")

        self._watchdog = threading.Thread(target=loop, name="mrp-safety-watchdog", daemon=True)
        self._watchdog.start()

    def stop_watchdog(self) -> None:
        """Stop the watchdog thread. Latches a stop: no motion without a watchdog."""
        thread, self._watchdog = self._watchdog, None
        self._watchdog_stop.set()
        if thread is not None:
            thread.join(2)
        self._trip("watchdog:stopped")
