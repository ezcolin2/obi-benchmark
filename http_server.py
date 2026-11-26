import asyncio
import os

async def handle(reader, writer):
    try:
        while True:
            await reader.readuntil(b'\r\n\r\n')
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok')
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, BrokenPipeError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass

async def main():
    server = await asyncio.start_server(handle, '127.0.0.1', int(os.environ['BENCH_PORT']))
    async with server:
        print('READY', flush=True)
        await server.serve_forever()

asyncio.run(main())
