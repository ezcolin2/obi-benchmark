#!/usr/bin/env python3
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
metadata = dict(line.split('=', 1) for line in (root / 'metadata.txt').read_text().splitlines() if '=' in line)
report = f'''# OBI HTTP Method Detection Benchmark

| Graph key | Meaning |
|---|---|
| Dashed line / solid line | Baseline / modified version |
| Blue / orange / red | Mean / p95 / p99, respectively, in timing charts |
| Each point | Independently measured at the indicated additional method count, with equal repetitions for both versions |

## Measurement conditions

| Item | Conditions |
|---|---|
| Build | Baseline `{metadata['base_commit']}` and modified `{metadata['head_commit']}` built from clean sources with the same tools |
| Environment | {metadata['kernel']}; single host; HTTP, Redis and MySQL over loopback |
| BPF detection timing | CPU {metadata['cpuset']} pinned; {metadata['samples']} samples per version, method count and input; each sample is the mean of {metadata['repeat']} calls |
| Client workloads and BPF runtime | CPU not pinned; {metadata['concurrency']} concurrent connections; {metadata['rounds']} runs of {metadata['seconds']} seconds per version, method count and workload; statistics pooled across individual requests |
| BPF program size and verifier workload | {metadata['verifier_runs']} separate loads per version and method count; charts show the mean; other constants at defaults and program-array initial entries removed |
| Baseline behavior | The baseline does not use the additional method list for detection, but is independently measured at each count |
| Run order | Count order rotated between rounds; baseline/modified order alternated by round |
| Scope | Synthetic workload on one machine; older supported kernels and real service workloads were not tested. Small latency differences may reflect run-to-run variation |

## BPF method detection time

Each of the first three charts shows HTTP GET 100%, HTTP GET 80% + unregistered 20%,
HTTP unregistered 100%, Redis GET, and MySQL SELECT.

Detection timing uses request wire prefixes in the socket-filter microbenchmark.
The mixed series combines paired GET and unregistered batch means with weights
of 80% and 20%. Mean, p95 and p99 summarize the batch means.

![BPF method detection time](charts/01-bpf-detection.png)

## Client request latency

Mean, p95 and p99 are computed from individual successful requests pooled across
rounds at fixed client concurrency. Check achieved throughput when interpreting
the latency comparison.

![Client request latency](charts/02-request-latency.png)

## BPF runtime per request

Runtime is the sum of kernel runtime-counter deltas for the BPF programs held
by the OBI process, divided by successful requests. Those programs can also run
for background traffic in the measurement window. The CSV includes BPF
calls per request alongside runtime.

![BPF runtime per request](charts/03-bpf-runtime.png)

## BPF program size

Number of translated instructions in each loaded BPF program.

![BPF program size](charts/05-bpf-instructions.png)

## BPF verifier workload

Number of instructions processed by the verifier when loading each program. This is an instruction count, not a time measurement.

![BPF verifier workload](charts/06-verifier-instructions.png)

[Request and BPF runtime statistics](request-summary.csv) · [BPF timing statistics](micro/paired-summary.csv) · [Verifier statistics](verifier/paired-summary.csv)
'''
(root / 'REPORT.md').write_text(report, encoding='utf-8')
