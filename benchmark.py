#!/usr/bin/env python3
import argparse
import csv
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

BENCH = Path(__file__).resolve().parent
BASE_REF = 'e1f5dc401b2d55b6023863928946a3e9df27ed83'
HEAD_REF = 'f686734430ab26a0dd586f9d4c461c9162fb051b'
OBI_REMOTE = 'https://github.com/ezcolin2/opentelemetry-ebpf-instrumentation.git'
TRACERS = ('generictracer', 'gotracer', 'tpinjector')
COUNTS = (0, 4, 8, 16)
USER = f'{os.getuid()}:{os.getgid()}'
GENERATOR_PATH = '/usr/lib/llvm22/bin:/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


def run(*args, **options):
    return subprocess.run(args, check=True, **options)


def output(*args):
    return run(*args, text=True, stdout=subprocess.PIPE).stdout.strip()


def mounts(*pairs):
    return [word for local, target in pairs for word in ('-v', f'{local}:{target}')]


def env(**values):
    return [word for key, value in values.items() for word in ('-e', f'{key}={value}')]


def available(command, *args):
    return subprocess.run((command, *args), stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


@contextmanager
def container(name, image, options, command):
    identifier = output('docker', 'run', '-d', '--name', name, *options, image, *command)
    try:
        yield identifier
    finally:
        subprocess.run(('docker', 'rm', '-f', '-v', identifier), stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)


def wait_ready(identifier, probe, attempts=30):
    for _ in range(attempts):
        if probe():
            return
        if output('docker', 'inspect', '-f', '{{.State.Running}}', identifier) != 'true':
            break
        time.sleep(1)
    run('docker', 'logs', identifier, stdout=sys.stderr)
    raise RuntimeError(f'container {identifier[:12]} failed readiness check')


def logs_contain(identifier, message):
    logs = run('docker', 'logs', identifier, text=True, stdout=subprocess.PIPE,
               stderr=subprocess.STDOUT).stdout
    return message in logs


def archive(repo, ref, directory):
    directory.mkdir(parents=True)
    with subprocess.Popen(('git', '-C', repo, 'archive', ref), stdout=subprocess.PIPE) as source:
        try:
            run('tar', '-xf', '-', '-C', directory, stdin=source.stdout)
        finally:
            source.stdout.close()
        if source.wait():
            raise RuntimeError(f'git archive failed for {ref}')


def build(result, repo, commits, image, go_options):
    objects = result / 'objects'
    objects.mkdir()
    shutil.copyfile(BENCH / 'changed_programs.csv', objects / 'changed_programs.csv')
    for version, commit in commits.items():
        source = result / 'source' / version
        archive(repo, commit, source)
        docker = ('docker', 'run', '--rm', '-u', USER, *go_options,
                  *mounts((source, '/src')), '-w', '/src')
        run(*docker, *env(PATH=GENERATOR_PATH), '--entrypoint', 'make', image,
            'generate/all', 'BPF_TARGETS=amd64', 'BPF_GENERATE_JOBS=4')
        run(*docker, *env(CGO_ENABLED=0), '--entrypoint', 'go', image,
            'build', '-o', 'obi', './cmd/obi')
        (objects / version).mkdir()
        for tracer in TRACERS:
            shutil.copyfile(source / 'pkg/internal/ebpf' / tracer / 'bpf_x86_bpfel.o',
                            objects / version / f'{tracer}.o')


def bpf_benchmarks(result, image, go_options, settings):
    micro = result / 'micro'
    verifier = result / 'verifier'
    micro.mkdir()
    verifier.mkdir()
    head = result / 'source/head'
    for version in ('base', 'head'):
        source = result / 'source' / version
        run('docker', 'run', '--rm', '-u', USER, *mounts((source, '/src:ro'),
            (BENCH, '/bench:ro'), (micro, '/micro')), '--entrypoint',
            '/usr/lib/llvm22/bin/clang', image, '-target', 'bpfel',
            '-D__TARGET_ARCH_x86', '-O2', '-g', '-I/src/bpf', '-c',
            '/bench/detect.c', '-o', f'/micro/{version}.o')
    go = ('docker', 'run', '--rm', *go_options, *mounts((head, '/src:ro'),
          (BENCH, '/bench:ro')), '-w', '/src')
    with (micro / 'results.csv').open('w') as out:
        run(*go, '--privileged', '--cpuset-cpus', settings['cpuset'],
            *mounts((micro, '/micro:ro')), '--entrypoint', 'go', image, 'run',
            '/bench/main-by-count.go', '-objects', '/micro', '-repeat', str(settings['repeat']),
            '-samples', str(settings['samples']), stdout=out)
    with (verifier / 'verifier.csv').open('w') as out, (verifier / 'verifier.log').open('w') as log:
        run(*go, '--privileged', *mounts((result / 'objects', '/objects:ro')),
            '--entrypoint', 'go', image, 'run', '/bench/verifier-by-count-repeated.go',
            '-runs', str(settings['verifier_runs']), stdout=out, stderr=log)
    log = (verifier / 'verifier.log').read_text()
    if 'FAILED' in log:
        raise RuntimeError(log)
    run(*go, '-u', USER, *mounts((result, '/results')), *env(CGO_ENABLED=0),
        '--entrypoint', 'go', image, 'build', '-o', '/results/bpf-runtime', '/bench/bpf-runtime.go')


def server_command(protocol, port):
    options = ['--network', 'host']
    if protocol == 'http':
        options += ['-u', USER, *mounts((BENCH, '/bench:ro')), *env(BENCH_PORT=port)]
        return options, ['python3', '-u', '/bench/http_server.py']
    if protocol == 'redis':
        return options, ['redis-server', '--bind', '127.0.0.1', '--port', str(port),
                         '--save', '', '--appendonly', 'no']
    options += env(MYSQL_ROOT_PASSWORD='benchmark', MYSQL_USER='benchmark',
                   MYSQL_PASSWORD='benchmark', MYSQL_DATABASE='benchmark')
    return options, [f'--port={port}', '--bind-address=127.0.0.1', '--mysqlx=OFF']


def server_ready(protocol, identifier, port):
    if protocol == 'http':
        return logs_contain(identifier, 'READY')
    if protocol == 'redis':
        return available('docker', 'exec', identifier, 'redis-cli', '-p', str(port), 'ping')
    return available('docker', 'exec', '-e', 'MYSQL_PWD=benchmark', identifier, 'mysql',
                     '--protocol=TCP', '-h', '127.0.0.1', '-P', str(port), '-u', 'benchmark',
                     '-e', 'SELECT 1')


def workload(result, protocol, images, settings, client, prefix, trials):
    directory = result / protocol
    directory.mkdir()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    options, command = server_command(protocol, port)
    with container(f'{prefix}-{protocol}', images[protocol], options, command) as server:
        wait_ready(server, lambda: server_ready(protocol, server, port), attempts=120)
        pid = output('docker', 'inspect', '-f', '{{.State.Pid}}', server)
        with (result / 'metadata.txt').open('a') as file:
            print(f'{protocol}_server_pid={pid}', file=file)
        for round_id in range(1, settings['rounds'] + 1):
            offset = (round_id - 1) % len(COUNTS)
            versions = ('base', 'head') if round_id % 2 else ('head', 'base')
            for count in COUNTS[offset:] + COUNTS[:offset]:
                for version in versions:
                    measure(result, protocol, port, pid, count, version, round_id,
                            images['http'], settings, client, prefix, trials)


def measure(result, protocol, port, pid, count, version, round_id, image, settings,
            client, prefix, trials):
    variant = f'{version}{count}'
    print(f'{protocol}: round {round_id}/{settings["rounds"]}, {variant}', flush=True)
    methods = ['GET', *('PURGE' if i == 0 else f'M{i:02d}' for i in range(count))]
    binary = result / 'source' / version / 'obi'
    options = ['--privileged', '--pid', 'host', '--network', 'host',
               *mounts((binary, '/obi:ro')),
               *env(OTEL_EBPF_TARGET_PID=pid, OTEL_EBPF_TRACE_PRINTER='counter',
                    OTEL_EBPF_DISCOVERY_POLL_INTERVAL='500ms', OTEL_EBPF_LOG_LEVEL='INFO',
                    OTEL_INSTRUMENTATION_HTTP_KNOWN_METHODS=','.join(methods)),
               '--entrypoint', '/obi']
    stats = settings['stats_container']
    work = dict(BENCH_PORT=port, BENCH_CONCURRENCY=settings['concurrency'], BENCH_PROTOCOL=protocol)
    modes = ('get', 'mixed', 'unregistered') if protocol == 'http' else ('get',)
    if round_id % 2 == 0:
        modes = tuple(reversed(modes))
    with container(f'{prefix}-agent', image, options, []) as agent:
        wait_ready(agent, lambda: logs_contain(agent, 'Launching p.Tracer'))
        agent_pid = output('docker', 'inspect', '-f', '{{.State.Pid}}', agent)
        run('docker', 'exec', *env(**work, BENCH_SECONDS=settings['warmup']),
            client, 'python3', '/bench/http_load.py', stdout=subprocess.DEVNULL)
        for mode in modes:
            name = f'{round_id}-{variant}-{mode}'
            directory = result / protocol
            before = output('docker', 'exec', stats, '/bpf-runtime', agent_pid)
            metrics = output('docker', 'exec', *env(**work, BENCH_SECONDS=settings['seconds'],
                BENCH_MODE=mode, BENCH_RAW_FILE=f'/results/{protocol}/raw-{name}.csv.gz'),
                client, 'python3', '/bench/http_load.py')
            after = output('docker', 'exec', stats, '/bpf-runtime', agent_pid)
            (directory / f'{name}-before.csv').write_text(before + '\n')
            (directory / f'{name}-after.csv').write_text(after + '\n')
            trials.writerow([round_id, variant, count, mode, *next(csv.reader([metrics]))])
        run('docker', 'stop', '-t', '10', agent, stdout=subprocess.DEVNULL)
        with (result / protocol / f'agent-{round_id}-{variant}.log').open('w') as log:
            run('docker', 'logs', agent, stdout=log, stderr=subprocess.STDOUT)
        log_text = (result / protocol / f'agent-{round_id}-{variant}.log').read_text()
        if not re.search(r'Processed [1-9][0-9]* requests', log_text):
            raise RuntimeError(f'OBI recorded no requests for {protocol}/{variant}')


def revisions(root):
    refs = {
        'base': os.environ.get('OBI_BASE_REF', BASE_REF),
        'head': os.environ.get('OBI_HEAD_REF', HEAD_REF),
    }
    neighbor = BENCH.parent / 'opentelemetry-ebpf-instrumentation'
    explicit = os.environ.get('OBI_REPO')
    repo = Path(explicit).expanduser().resolve() if explicit else neighbor
    if explicit or (repo.exists() and all(
        available('git', '-C', repo, 'cat-file', '-e', ref + '^{commit}') for ref in refs.values()
    )):
        return repo, {version: output('git', '-C', repo, 'rev-parse', '--verify', ref + '^{commit}')
                      for version, ref in refs.items()}

    if refs != {'base': BASE_REF, 'head': HEAD_REF}:
        raise RuntimeError('Set OBI_REPO to a checkout containing the requested commits.')
    repo = root / '.obi-source'
    if not repo.exists():
        run('git', 'init', '--bare', '--quiet', repo)
    for ref in refs.values():
        if not available('git', '-C', repo, 'cat-file', '-e', ref + '^{commit}'):
            run('git', '-C', repo, 'fetch', '--no-tags', '--depth=1', OBI_REMOTE, ref)
    return repo, refs


def main():
    parser = argparse.ArgumentParser(description=__doc__ or 'Run the OBI protocol benchmarks.')
    parser.add_argument('--smoke', action='store_true', help='Use short runs for checking report generation.')
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise RuntimeError('This benchmark requires an x86-64 Linux host.')
    output('docker', 'info', '--format', '{{.ServerVersion}}')
    images = {
        'generator': os.environ.get('OBI_GENERATOR_IMAGE', 'ghcr.io/open-telemetry/obi-generator:0.2.18'),
        'http': os.environ.get('OBI_HTTP_IMAGE', 'python:3.12-slim-bookworm'),
        'redis': os.environ.get('OBI_REDIS_IMAGE', 'redis:7.4-alpine'),
        'mysql': os.environ.get('OBI_MYSQL_IMAGE', 'mysql:8.4'),
    }
    allowed_cpus = os.sched_getaffinity(0)
    default_cpu = 2 if 2 in allowed_cpus else min(allowed_cpus)
    settings = {'cpuset': os.environ.get('OBI_BENCH_CPUSET', str(default_cpu))}
    defaults = [
        ('samples', 'OBI_BENCH_SAMPLES', 300, 2), ('repeat', 'OBI_BENCH_REPEAT', 100000, 1000),
        ('rounds', 'OBI_HTTP_ROUNDS', 5, 1), ('seconds', 'OBI_HTTP_SECONDS', 30, 2),
        ('warmup', 'OBI_HTTP_WARMUP_SECONDS', 5, 1), ('concurrency', 'OBI_HTTP_CONCURRENCY', 10, 10),
        ('verifier_runs', 'OBI_VERIFIER_RUNS', 5, 1),
    ]
    for key, variable, full, smoke in defaults:
        settings[key] = int(os.environ.get(variable, smoke if args.smoke else full))
        if settings[key] < 1:
            raise ValueError(f'{variable} must be positive')
    root = BENCH / 'results'
    root.mkdir(exist_ok=True)
    repo, commits = revisions(root)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    result = Path(tempfile.mkdtemp(prefix=f'run-{stamp}-', dir=root))
    print(f'Results: {result}', flush=True)
    go_home = Path(os.environ.get('GOPATH', Path.home() / 'go')).expanduser()
    go_cache = root / '.go-build'
    go_home.mkdir(parents=True, exist_ok=True)
    go_cache.mkdir(exist_ok=True)
    go_options = [*mounts((go_home, '/go'), (go_cache, '/go-cache')),
                  *env(GOPATH='/go', GOCACHE='/go-cache')]
    metadata = dict(base_commit=commits['base'], head_commit=commits['head'],
                    kernel=platform.release(), **settings)
    for key, image in images.items():
        if not available('docker', 'image', 'inspect', image):
            run('docker', 'pull', image)
        metadata[f'{key}_image'] = image
        metadata[f'{key}_image_id'] = output('docker', 'image', 'inspect', '--format', '{{.Id}}', image)
    (result / 'metadata.txt').write_text(''.join(f'{key}={value}\n' for key, value in metadata.items()))
    image = images['generator']
    print('Building baseline and modified OBI', flush=True)
    build(result, repo, commits, image, go_options)
    with (result / 'metadata.txt').open('a') as file:
        for version in commits:
            with (result / 'source' / version / 'obi').open('rb') as binary:
                print(f'{version}_sha256={hashlib.file_digest(binary, "sha256").hexdigest()}', file=file)
    print('Measuring BPF detection and verifier workload', flush=True)
    bpf_benchmarks(result, image, go_options, settings)
    prefix = f'obi-benchmark-{result.name}'
    client_options = ['--network', 'host', '-u', USER, *mounts((BENCH, '/bench:ro'),
                      (result, '/results')), *env(PYTHONPATH='/results/.deps', MPLCONFIGDIR='/results/.mpl')]
    stats_options = ['--privileged', '--pid', 'host', *mounts((result/'bpf-runtime', '/bpf-runtime:ro')),
                     '--entrypoint', '/bpf-runtime']
    with container(f'{prefix}-client', images['http'], client_options, ['sleep', 'infinity']) as client:
        run('docker', 'exec', client, 'python3', '-m', 'pip', 'install', '--disable-pip-version-check',
            '--no-cache-dir', '--target', '/results/.deps', '-r', '/bench/requirements.txt')
        with container(f'{prefix}-stats', images['http'], stats_options, ['enable']) as stats:
            wait_ready(stats, lambda: logs_contain(stats, 'READY'))
            settings['stats_container'] = stats
            for protocol in ('http', 'redis', 'mysql'):
                with (result / f'{protocol}-trials.csv').open('w', newline='') as file:
                    trials = csv.writer(file)
                    trials.writerow(['round', 'variant', 'extra_methods', 'mode', 'requests', 'seconds',
                                     'requests_per_second', 'mean_ms', 'p95_ms', 'p99_ms', 'errors', 'epoch_start'])
                    workload(result, protocol, images, settings, client, prefix, trials)
        run('docker', 'exec', client, 'python3', '/bench/plot-results.py', '/results',
            '--samples', str(settings['samples']), '--rounds', str(settings['rounds']),
            '--verifier-runs', str(settings['verifier_runs']))
        run('docker', 'exec', client, 'python3', '/bench/write-report.py', '/results')
    print(f'Report: {result / "REPORT.md"}')


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupt)
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f'Benchmark failed: {error}') from error
    except KeyboardInterrupt:
        raise SystemExit('Benchmark interrupted')
