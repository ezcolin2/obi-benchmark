import asyncio
import csv
import gzip
import math
import os
import statistics
import sys
import time

port = int(os.environ['BENCH_PORT'])
seconds = float(os.environ.get('BENCH_SECONDS', '5'))
workers = int(os.environ.get('BENCH_CONCURRENCY', '10'))
method_mode = os.environ.get('BENCH_MODE', 'get')
protocol = os.environ.get('BENCH_PROTOCOL', 'http')
latencies = []
errors = []

async def work(deadline):
    try:
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        i = 0
        while time.perf_counter() < deadline:
            if protocol == 'redis':
                start = time.perf_counter_ns()
                writer.write(b'*2\r\n$3\r\nGET\r\n$9\r\nbenchmark\r\n')
                await writer.drain()
                if await reader.readline() != b'$-1\r\n':
                    raise ValueError('unexpected Redis response')
                latencies.append((time.perf_counter_ns() - start) / 1e6)
                continue
            method = 'UNDEFINED' if (method_mode == 'unregistered' or (method_mode == 'mixed' and i % 5 == 4)) else 'GET'
            request = f'{method} /x HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n'.encode()
            start = time.perf_counter_ns()
            writer.write(request)
            await writer.drain()
            headers = await reader.readuntil(b'\r\n\r\n')
            body = await reader.readexactly(2)
            if not headers.startswith(b'HTTP/1.1 200 ') or body != b'ok':
                raise ValueError('unexpected response')
            latencies.append((time.perf_counter_ns() - start) / 1e6)
            i += 1
        writer.close()
        await writer.wait_closed()
    except Exception as exc:
        errors.append(str(exc))

def mysql_work(deadline):
    import pymysql

    with pymysql.connect(host='127.0.0.1', port=port, user='benchmark',
                         password='benchmark', database='benchmark',
                         ssl_disabled=True, read_timeout=10, write_timeout=10) as connection:
        with connection.cursor() as cursor:
            while time.perf_counter() < deadline:
                start = time.perf_counter_ns()
                cursor.execute('SELECT 1')
                if cursor.fetchone() != (1,):
                    raise ValueError('unexpected MySQL response')
                latencies.append((time.perf_counter_ns() - start) / 1e6)

async def main():
    epoch_start = time.time()
    start = time.perf_counter()
    if protocol == 'mysql':
        await asyncio.gather(*(asyncio.to_thread(mysql_work, start + seconds) for _ in range(workers)))
    else:
        await asyncio.gather(*(work(start + seconds) for _ in range(workers)))
    elapsed = time.perf_counter() - start
    if errors or not latencies:
        raise SystemExit(f'load errors: {errors}')
    values = sorted(latencies)
    def pct(p):
        idx = (len(values) - 1) * p
        lo, hi = math.floor(idx), math.ceil(idx)
        return values[lo] + (values[hi] - values[lo]) * (idx - lo)
    raw_path = os.environ.get('BENCH_RAW_FILE')
    if raw_path:
        with gzip.open(raw_path, 'wt', encoding='utf-8') as raw:
            raw.writelines(f'{round(v * 1e6)}\n' for v in latencies)
    csv.writer(sys.stdout).writerow([len(values), f'{elapsed:.6f}', f'{len(values)/elapsed:.2f}', f'{statistics.mean(values):.6f}', f'{pct(.95):.6f}', f'{pct(.99):.6f}',len(errors), f'{epoch_start:.6f}'])

asyncio.run(main())
