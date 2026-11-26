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
| Environment | {metadata['kernel']}; single host; HTTP over loopback |
| BPF detection timing | CPU {metadata['cpuset']} pinned; {metadata['samples']} samples per version, method count and input; each sample is the mean of {metadata['repeat']} calls |
| HTTP latency | CPU not pinned; {metadata['concurrency']} concurrent connections; {metadata['rounds']} runs of {metadata['seconds']} seconds per version, method count and workload; statistics pooled across individual requests |
| BPF program size and verifier workload | {metadata['verifier_runs']} separate loads per version and method count; charts show the mean; other constants at defaults and program-array initial entries removed |
| Baseline behavior | The baseline does not use the additional method list for detection, but is independently measured at each count |
| Run order | Count order rotated between rounds; baseline/modified order alternated by round |
| Scope | Synthetic workload on one machine; older supported kernels and real service workloads were not tested. Small HTTP differences may reflect run-to-run variation |

## BPF method detection time

| Input | Description |
|---|---|
| GET | Built-in method |
| UNDEFINED | Unregistered method |
| PURGE | First additional method; not detected by the baseline |

Mean, p95 and p99 describe the distribution of batch averages, not individual calls.

![BPF method detection time](charts/01-bpf-detection.png)

## HTTP request latency

Mean, p95 and p99 are computed from all individual requests across the runs.

![HTTP request latency](charts/02-http-latency.png)

## BPF program size

Number of translated instructions in each loaded BPF program.

![BPF program size](charts/05-bpf-instructions.png)

## BPF verifier workload

Number of instructions processed by the verifier when loading each program. This is an instruction count, not a time measurement.

![BPF verifier workload](charts/06-verifier-instructions.png)

[HTTP statistics](http/paired-summary.csv) · [BPF timing statistics](micro/paired-summary.csv) · [Verifier statistics](verifier/paired-summary.csv)
'''
(root / 'REPORT.md').write_text(report, encoding='utf-8')
