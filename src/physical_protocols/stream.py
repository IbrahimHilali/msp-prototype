"""Incremental MPCC frame parser for TCP-style byte streams."""
from .core import HEADER, MAGIC, VERSION, MAX_PAYLOAD, Frame, ProtocolError, OBSERVATION, ACTION_REQUEST, ACTION_RESULT, ERROR

class StreamDecoder:
    def __init__(self, max_buffer=2 * (HEADER.size + MAX_PAYLOAD)):
        if max_buffer < HEADER.size + MAX_PAYLOAD:
            raise ValueError("buffer must fit a maximum-size frame")
        self._buffer = bytearray()
        self._max_buffer = max_buffer

    def feed(self, chunk: bytes):
        if len(self._buffer) + len(chunk) > self._max_buffer:
            raise ProtocolError("stream buffer limit exceeded")
        self._buffer.extend(chunk)
        frames = []
        while len(self._buffer) >= HEADER.size:
            magic, version, kind, stream, seq, size = HEADER.unpack_from(self._buffer)
            if magic != MAGIC or version != VERSION or kind not in (OBSERVATION, ACTION_REQUEST, ACTION_RESULT, ERROR):
                raise ProtocolError("invalid frame header")
            if size > MAX_PAYLOAD:
                raise ProtocolError("oversized frame")
            total = HEADER.size + size
            if len(self._buffer) < total:
                break
            frames.append(Frame(kind, stream, seq, bytes(self._buffer[HEADER.size:total])))
            del self._buffer[:total]
        return frames
