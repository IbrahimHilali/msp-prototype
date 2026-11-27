"""Hardware abstraction for actuated devices, plus a simulated device for tests.

A real device driver implements :class:`ActuatorDevice`. Only the
:class:`~physical_protocols.safety.SafetySupervisor` may call it; protocol
servers, ledgers and remote peers never hold a device reference.

Contract every driver must honour (checked on real hardware, see
docs/safety/hardware-safety-supervisor.md):

* ``safe_stop`` brings every axis to a controlled stop and removes or holds
  motion power. It is idempotent, must be callable from any thread at any time
  (including while ``apply`` is running in another thread), and must return
  within the device's stop-time budget. It raises only when the stop could not
  be commanded.
* ``apply`` sends one bounded motion setpoint and returns without waiting for
  the motion to finish.
* ``read_state`` reports measured feedback with a timestamp from the device's
  own monotonic clock, so frozen feedback can be detected.

Software in this module is not a safety function in the sense of
IEC 61508 / ISO 13849. A real installation still needs a hardwired,
independently rated emergency-stop circuit and hardware watchdog.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
import math
import threading
from types import MappingProxyType
from typing import Mapping, Optional, Tuple


@dataclass(frozen=True)
class AxisState:
    position: float
    velocity: float


@dataclass(frozen=True)
class DeviceState:
    """Measured device feedback."""
    axes: Mapping[str, AxisState]
    timestamp_ms: int  # device monotonic clock; must advance while healthy
    stopped: bool  # all axes at rest with motion power removed or held
    fault: Optional[str] = None  # device-reported fault, if any


class DeviceError(RuntimeError):
    """The device could not perform the requested operation."""


class ActuatorDevice(ABC):
    @property
    @abstractmethod
    def axes(self) -> Tuple[str, ...]:
        """Axis names, fixed for the device's lifetime."""

    @abstractmethod
    def apply(self, positions: Mapping[str, float], duration_ms: int) -> None:
        """Move every axis to ``positions`` over ``duration_ms``."""

    @abstractmethod
    def safe_stop(self) -> None:
        """Controlled stop of all motion. Idempotent and thread-safe."""

    @abstractmethod
    def release(self) -> None:
        """Re-enable motion power after an operator reset. Must not move."""

    @abstractmethod
    def read_state(self) -> DeviceState:
        """Return current measured feedback."""


@dataclass
class SimulatedFaults:
    """Fault injection switches for :class:`SimulatedActuator`."""
    stop_fails: bool = False  # safe_stop raises DeviceError
    apply_fails: bool = False  # apply raises DeviceError
    freeze_feedback: bool = False  # feedback timestamp stops advancing
    drift: float = 0.0  # added to every measured position
    reported_fault: Optional[str] = None  # device reports a fault
    apply_gate: Optional[threading.Event] = None  # apply blocks until set
    read_fails: bool = False  # read_state raises DeviceError
    accept_unpowered: bool = False  # apply moves even after safe_stop (setpoint already in flight)


class SimulatedActuator(ActuatorDevice):
    """Deterministic multi-axis actuator. Moves instantly to each setpoint.

    ``clock`` is a callable returning the simulated device's monotonic time
    in milliseconds.
    """

    def __init__(self, axes, clock, initial=None):
        self._axes = tuple(axes)
        if not self._axes or len(set(self._axes)) != len(self._axes):
            raise ValueError("axes must be unique and non-empty")
        self._clock = clock
        self._lock = threading.Lock()
        self._positions = {axis: float((initial or {}).get(axis, 0.0)) for axis in self._axes}
        self._velocities = {axis: 0.0 for axis in self._axes}
        self._stopped = True
        self._powered = False
        self._frozen_at = None
        self.faults = SimulatedFaults()
        self.calls = []  # ordered ("apply"|"safe_stop"|"release", args) for assertions

    @property
    def axes(self):
        return self._axes

    def apply(self, positions, duration_ms):
        gate = self.faults.apply_gate
        if gate is not None:
            gate.wait(5)
        with self._lock:
            self.calls.append(("apply", dict(positions), duration_ms))
            if self.faults.apply_fails:
                raise DeviceError("simulated apply failure")
            if not self._powered and not self.faults.accept_unpowered:
                raise DeviceError("motion power is off")
            for axis in self._axes:
                delta = positions[axis] - self._positions[axis]
                self._velocities[axis] = delta * 1000.0 / duration_ms
                self._positions[axis] = float(positions[axis])
            self._stopped = False

    def safe_stop(self):
        with self._lock:
            self.calls.append(("safe_stop",))
            if self.faults.stop_fails:
                raise DeviceError("simulated stop failure")
            self._velocities = {axis: 0.0 for axis in self._axes}
            self._stopped = True
            self._powered = False

    def release(self):
        with self._lock:
            self.calls.append(("release",))
            self._powered = True

    def settle(self):
        """Simulate the commanded motion finishing (velocity returns to zero)."""
        with self._lock:
            self._velocities = {axis: 0.0 for axis in self._axes}

    def read_state(self):
        with self._lock:
            if self.faults.read_fails:
                raise DeviceError("simulated feedback failure")
            now = self._clock()
            if self.faults.freeze_feedback:
                if self._frozen_at is None:
                    self._frozen_at = now
                now = self._frozen_at
            else:
                self._frozen_at = None
            axes = {axis: AxisState(self._positions[axis] + self.faults.drift, self._velocities[axis])
                    for axis in self._axes}
            return DeviceState(MappingProxyType(axes), now, self._stopped, self.faults.reported_fault)

    def count(self, name):
        return sum(1 for call in self.calls if call[0] == name)


def finite(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


__all__ = ["ActuatorDevice", "AxisState", "DeviceError", "DeviceState", "SimulatedActuator",
           "SimulatedFaults", "finite"]
