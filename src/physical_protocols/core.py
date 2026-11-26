"""MPCC v0.1 experimental binary frame codec; not a stable wire specification."""
from dataclasses import dataclass
import struct

MAGIC = b'MPCC'
VERSION = 1
MAX_PAYLOAD = 1024 * 1024
# magic(4), version(1), type(1), stream(4), sequence(8), payload length(4)
HEADER = struct.Struct('!4sBBIQI')
OBSERVATION = 1
ACTION_REQUEST = 2
ACTION_RESULT = 3
ERROR = 4

class ProtocolError(ValueError):
    pass

@dataclass(frozen=True)
class Frame:
    kind: int
    stream_id: int
    sequence: int
    payload: bytes


def encode(frame: Frame) -> bytes:
    if frame.kind not in (OBSERVATION, ACTION_REQUEST, ACTION_RESULT, ERROR):
        raise ProtocolError('unsupported message type')
    if not (0 <= frame.stream_id < 2**32 and 0 <= frame.sequence < 2**64):
        raise ProtocolError('invalid stream or sequence')
    if len(frame.payload) > MAX_PAYLOAD:
        raise ProtocolError('payload too large')
    return HEADER.pack(MAGIC, VERSION, frame.kind, frame.stream_id, frame.sequence, len(frame.payload)) + frame.payload


def decode(data: bytes) -> Frame:
    if len(data) < HEADER.size:
        raise ProtocolError('truncated header')
    magic, version, kind, stream, seq, size = HEADER.unpack_from(data)
    if magic != MAGIC or version != VERSION:
        raise ProtocolError('invalid magic or version')
    if kind not in (OBSERVATION, ACTION_REQUEST, ACTION_RESULT, ERROR):
        raise ProtocolError('unsupported message type')
    if size > MAX_PAYLOAD or len(data) != HEADER.size + size:
        raise ProtocolError('invalid frame size')
    return Frame(kind, stream, seq, data[HEADER.size:])


async def read_frame(reader):
    header = await reader.readexactly(HEADER.size)
    magic, version, kind, stream, seq, size = HEADER.unpack(header)
    if magic != MAGIC or version != VERSION or kind not in (OBSERVATION, ACTION_REQUEST, ACTION_RESULT, ERROR) or size > MAX_PAYLOAD:
        raise ProtocolError('invalid frame header')
    payload = await reader.readexactly(size)
    return Frame(kind, stream, seq, payload)
