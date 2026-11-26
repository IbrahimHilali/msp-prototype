"""Local loopback proof of concept. No network security; never expose publicly."""
import asyncio
import time
from .core import Frame, OBSERVATION, ACTION_REQUEST, ACTION_RESULT, encode, read_frame
from .profiles import Observation, Action

async def handler(reader, writer):
    try:
        writer.write(encode(Frame(OBSERVATION, 1, 1, Observation('sim-temp-1', 21.5, 'Cel', int(time.time()*1000)).serialize())))
        await writer.drain()
        request = await read_frame(reader)
        if request.kind != ACTION_REQUEST:
            return
        action = Action.parse(request.payload)
        # Simulated action only. Not connected to physical hardware.
        result = f'simulated:{action.name}:{action.target}'.encode()
        writer.write(encode(Frame(ACTION_RESULT, request.stream_id, request.sequence, result)))
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()

async def run():
    server = await asyncio.start_server(handler, '127.0.0.1', 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        observation = await read_frame(reader)
        print('MSP observation:', Observation.parse(observation.payload))
        writer.write(encode(Frame(ACTION_REQUEST, 2, 1, Action('inspect', 'sim-room').serialize())))
        await writer.drain()
        response = await read_frame(reader)
        print('MRP result:', response.payload.decode())
        writer.close()
        await writer.wait_closed()

if __name__ == '__main__':
    asyncio.run(run())
