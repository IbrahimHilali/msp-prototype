"""Experimental MSP latest-value subscription over MPCC loopback TCP.

No authentication or encryption: bind to loopback only.
"""
import asyncio
import time
from .core import Frame, OBSERVATION, encode, read_frame
from .profiles import Observation

class LatestValuePublisher:
    """Each subscriber has one bounded pending value; slow consumers skip stale values."""
    def __init__(self):
        self._subscribers = set()
        self._sequence = 0

    @property
    def subscribers(self):
        return len(self._subscribers)

    def publish(self, observation: Observation):
        payload = observation.serialize()
        self._sequence += 1
        frame = Frame(OBSERVATION, 1, self._sequence, payload)
        for queue in tuple(self._subscribers):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(frame)

    async def handle(self, reader, writer):
        queue = asyncio.Queue(maxsize=1)
        self._subscribers.add(queue)
        try:
            while True:
                frame = await queue.get()
                writer.write(encode(frame))
                await writer.drain()
        except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
            pass
        finally:
            self._subscribers.discard(queue)
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

async def demo():
    publisher = LatestValuePublisher()
    server = await asyncio.start_server(publisher.handle, '127.0.0.1', 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        await asyncio.sleep(0)
        for value in (20.0, 21.0, 22.0):
            publisher.publish(Observation('sim-temperature', value, 'Cel', int(time.time() * 1000)))
        frame = await asyncio.wait_for(read_frame(reader), timeout=2)
        print('MSP latest-value:', Observation.parse(frame.payload), 'sequence:', frame.sequence)
        writer.close()
        await writer.wait_closed()

if __name__ == '__main__':
    asyncio.run(demo())
