#!/usr/bin/env python3
"""Verify a TCP echo stack with exact binary payloads and concurrent clients."""
import argparse
import asyncio
import time

p = argparse.ArgumentParser()
p.add_argument('--host', default='192.168.0.119')
p.add_argument('--port', type=int, default=9999)
p.add_argument('--connections', type=int, default=32)
p.add_argument('--rounds', type=int, default=10)
a = p.parse_args()
if not 1 <= a.connections <= 128 or not 1 <= a.rounds <= 100:
    p.error('connections must be 1..128; rounds must be 1..100')

async def client(i, rounds):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(a.host, a.port), 5)
    writer.get_extra_info('socket').setsockopt(6, 1, 1)  # TCP_NODELAY
    try:
        for n in range(rounds):
            msg = f'client={i:04d};round={n:04d};'.encode() + bytes(range(64))
            writer.write(msg)
            await writer.drain()
            got = await asyncio.wait_for(reader.readexactly(len(msg)), 5)
            if got != msg:
                raise AssertionError(f'echo mismatch client={i}, round={n}: {got!r}')
        writer.write_eof()
        extra = await asyncio.wait_for(reader.read(), 5)
        if extra:
            raise AssertionError(f'unexpected trailing bytes: {extra!r}')
    finally:
        writer.close()
        await writer.wait_closed()

async def main():
    start = time.monotonic()
    await client(0, 3)
    print('PASS single connection: 3 binary echo round trips and orderly close', flush=True)
    await asyncio.gather(*(client(i + 1, a.rounds) for i in range(a.connections)))
    print(f'PASS {a.connections} concurrent connections: {a.connections * a.rounds} exact binary echoes and orderly closes', flush=True)
    print(f'Elapsed: {time.monotonic() - start:.3f}s (functional test, not a performance benchmark)', flush=True)

asyncio.run(main())
