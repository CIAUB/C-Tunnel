"""Echo independently patterned blocks and measure verified bytes in both directions."""
import asyncio
import hashlib
import json
import os
import sys
import time
size = 32768

async def echo(reader, writer):
    try:
        while (block := (await reader.read(size))):
            writer.write(block)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()

async def main():
    if sys.argv[1] == 'server':
        async with await asyncio.start_server(echo, sys.argv[2], 25001) as srv:
            print('ready', flush=True)
            await srv.serve_forever()
    else:
        n = int(os.getenv('CT_MATRIX_CLIENTS', '16'))
        seconds = int(os.getenv('CT_MATRIX_SECONDS', '4'))
        gate = asyncio.Event()
        opened = 0

        async def transfer(i):
            nonlocal opened
            total = 0
            payload = hashlib.shake_256(str(i).encode()).digest(size)
            writer = None
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(sys.argv[2], 25001), 5)
                opened += 1
                if opened == n:
                    gate.set()
                await asyncio.wait_for(gate.wait(), 7)
                until = time.monotonic() + seconds
                while time.monotonic() < until:
                    writer.write(payload)
                    await writer.drain()
                    received = await asyncio.wait_for(reader.readexactly(size), 5)
                    if received != payload:
                        raise RuntimeError('payload mismatch')
                    total += size * 2
                return (total, None)
            except Exception as err:
                return (total, type(err).__name__ + ' ' + str(err))
            finally:
                if writer:
                    writer.close()
        start = time.monotonic()
        result = await asyncio.gather(*(transfer(i) for i in range(n)))
        elapsed = time.monotonic() - start
        bytecount = sum((b for b, _ in result))
        failures = [e for _, e in result if e]
        print(json.dumps(dict(opened=opened, attempts=n, elapsed=elapsed, bytes=bytecount, mbps=8 * bytecount / 1000000.0 / elapsed, errors=len(failures), sample=failures[:1])))
asyncio.run(main())
