"""Bounded, fail-closed MSP observation sequencing (simulation only)."""
from dataclasses import dataclass
from .core import Frame, OBSERVATION, ProtocolError
from .profiles import Observation


@dataclass(frozen=True)
class StreamStatus:
    accepted: int
    gaps: int
    last_sequence: int | None
    last_timestamp_ms: int | None


class SensorStream:
    """Validate one MPCC observation stream with monotonic sequence and timestamp.

    Missing frames are counted but never reconstructed. This validator does not
    authenticate a sensor; ``ObservationStateStore`` persists its high-water mark.
    """

    def __init__(self, stream_id: int, *, max_gap: int = 1024, max_payload: int = 8192):
        if not 0 <= stream_id < 2**32 or not 0 <= max_gap < 2**64 or not 0 < max_payload <= 1024 * 1024:
            raise ValueError("invalid stream configuration")
        self.stream_id = stream_id
        self.max_gap = max_gap
        self.max_payload = max_payload
        self._last_sequence = None
        self._last_timestamp_ms = None
        self._accepted = 0
        self._gaps = 0

    def accept(self, frame: Frame, *, expected_sensor: str | None = None) -> Observation:
        if frame.kind != OBSERVATION or frame.stream_id != self.stream_id:
            raise ProtocolError("unexpected stream or message kind")
        if len(frame.payload) > self.max_payload:
            raise ProtocolError("observation payload exceeds profile limit")
        if not 0 <= frame.sequence < 2**64:
            raise ProtocolError("invalid sequence")
        if self._last_sequence is not None:
            if frame.sequence <= self._last_sequence:
                raise ProtocolError("duplicate or out-of-order observation")
            gap = frame.sequence - self._last_sequence - 1
            if gap > self.max_gap:
                raise ProtocolError("excessive observation loss")
        else:
            gap = 0
        try:
            observation = Observation.parse(frame.payload)
        except (TypeError, ValueError, KeyError, OverflowError, RecursionError) as exc:
            raise ProtocolError("invalid observation payload") from exc
        if expected_sensor is not None and observation.sensor != expected_sensor:
            raise ProtocolError("unexpected sensor for stream")
        if type(observation.timestamp_ms) is not int:
            raise ProtocolError("timestamp must be integer milliseconds")
        if self._last_timestamp_ms is not None and observation.timestamp_ms < self._last_timestamp_ms:
            raise ProtocolError("observation timestamp regression")
        self._last_sequence = frame.sequence
        self._last_timestamp_ms = observation.timestamp_ms
        self._accepted += 1
        self._gaps += gap
        return observation

    def restore(self, last_sequence: int, last_timestamp_ms: int, accepted: int = 0, gaps: int = 0):
        """Resume from a persisted high-water mark so a restart cannot reopen old sequences."""
        if self._last_sequence is not None:
            raise ValueError("stream already has state")
        for value, bound in ((last_sequence, 2**64), (last_timestamp_ms, 2**63),
                             (accepted, 2**63), (gaps, 2**63)):
            if type(value) is not int or not 0 <= value < bound:
                raise ValueError("invalid persisted stream state")
        self._apply(last_sequence, last_timestamp_ms, accepted, gaps)

    def revert(self, previous: StreamStatus):
        """Undo an accept whose durable persistence failed."""
        self._apply(previous.last_sequence, previous.last_timestamp_ms,
                    previous.accepted, previous.gaps)

    def _apply(self, last_sequence, last_timestamp_ms, accepted, gaps):
        self._last_sequence = last_sequence
        self._last_timestamp_ms = last_timestamp_ms
        self._accepted = accepted
        self._gaps = gaps

    @property
    def status(self) -> StreamStatus:
        return StreamStatus(self._accepted, self._gaps, self._last_sequence, self._last_timestamp_ms)
