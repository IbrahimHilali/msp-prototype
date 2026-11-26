"""Minimal typed MSP observations and MRP action requests."""
from dataclasses import dataclass
import json
import math

MAX_SENSOR_BYTES = 128
MAX_UNIT_BYTES = 32
_OBSERVATION_FIELDS = frozenset(("sensor", "value", "unit", "timestamp_ms"))


def _bounded_text(value, limit):
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:
        return False


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _no_constants(_token):
    raise ValueError("non-finite number")


@dataclass(frozen=True)
class Observation:
    """One MSP sample. Same acceptance rules as the Rust ``msp`` module."""
    sensor: str
    value: float
    unit: str
    timestamp_ms: int

    def serialize(self) -> bytes:
        if (not _bounded_text(self.sensor, MAX_SENSOR_BYTES) or not _bounded_text(self.unit, MAX_UNIT_BYTES)
                or type(self.value) not in (int, float) or type(self.timestamp_ms) is not int
                or not 0 <= self.timestamp_ms < 2**63):
            raise ValueError('invalid observation')
        try:
            if not math.isfinite(self.value):
                raise ValueError('invalid observation')
        except OverflowError as exc:
            raise ValueError('invalid observation') from exc
        return json.dumps(self.__dict__, separators=(',', ':'), allow_nan=False).encode()

    @classmethod
    def parse(cls, payload: bytes):
        # Strict UTF-8, no duplicate keys, no NaN/Infinity tokens, exact fields.
        data = json.loads(payload.decode('utf-8'), object_pairs_hook=_unique_object,
                          parse_constant=_no_constants)
        if not isinstance(data, dict) or set(data) != _OBSERVATION_FIELDS:
            raise ValueError('invalid observation fields')
        obj = cls(**data)
        obj.serialize()
        return obj

@dataclass(frozen=True)
class Action:
    name: str
    target: str

    def serialize(self) -> bytes:
        if self.name not in ('inspect', 'stop') or not self.target:
            raise ValueError('unsupported action')
        return json.dumps(self.__dict__, separators=(',', ':')).encode()

    @classmethod
    def parse(cls, payload: bytes):
        obj = cls(**json.loads(payload))
        obj.serialize()
        return obj
