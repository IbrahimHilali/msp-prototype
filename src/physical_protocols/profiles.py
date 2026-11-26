"""Minimal typed MSP observations and MRP action requests."""
from dataclasses import dataclass
import json
import math

@dataclass(frozen=True)
class Observation:
    sensor: str
    value: float
    unit: str
    timestamp_ms: int

    def serialize(self) -> bytes:
        if not self.sensor or not self.unit or not math.isfinite(self.value) or self.timestamp_ms < 0:
            raise ValueError('invalid observation')
        return json.dumps(self.__dict__, separators=(',', ':'), allow_nan=False).encode()

    @classmethod
    def parse(cls, payload: bytes):
        data = json.loads(payload)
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
