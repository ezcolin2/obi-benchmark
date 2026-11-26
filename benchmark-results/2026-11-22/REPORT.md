# OBI HTTP Method Detection Benchmark

| Graph key | Meaning |
|---|---|
| Dashed line / solid line | Baseline / modified version |
| Blue / orange / red | Mean / p95 / p99, respectively, in timing charts |
| Each point | Independently measured at the indicated additional method count, with equal repetitions for both versions |

## Measurement conditions

| Item | Conditions |
|---|---|
| Build | Baseline commit `e1f5dc401` and modified commit `f68673443` built from clean sources with the same tools |
| Environment | Single laptop; Linux 7.0; HTTP over loopback |
| BPF detection timing | CPU 2 pinned; 300 samples per version, method count and input; each sample is the mean of 100,000 calls |
| HTTP latency | CPU not pinned; 10 concurrent connections; five 30-second runs per version, method count and workload; statistics pooled across individual requests |
| BPF program size and verifier workload | Five separate loads per version and method count; charts show the mean; other constants at defaults and program-array initial entries removed |
| Baseline behavior | The baseline does not use the additional method list for detection, but is independently measured at each count |
| Run order | Count order rotated between rounds; baseline/modified order alternated by round |
| Scope | Synthetic workload on one machine; older supported kernels and real service workloads were not tested. Small HTTP differences may reflect run-to-run variation |

## BPF method detection time

| Input | Description |
|---|---|
| GET | Built-in method |
| UNDEFINED | Unregistered method |
| PURGE | First additional method; not detected by the baseline |

Mean, p95 and p99 describe the distribution of 300 **batch averages**, not individual calls.

![BPF method detection time](charts/01-bpf-판별시간.png)

## HTTP request latency

Mean, p95 and p99 are computed from all individual requests across the five runs.

![HTTP request latency](charts/02-http-요청지연.png)

## BPF program size

Number of translated instructions in each loaded BPF program.

![BPF program size](charts/05-bpf-명령어.png)

## BPF verifier workload

Number of instructions processed by the verifier when loading each program. This is an instruction count, not a time measurement.

![BPF verifier workload](charts/06-verifier-명령어.png)

[HTTP statistics](http-latency.csv) · [BPF timing statistics](bpf-timing.csv) · [Verifier statistics](verifier.csv) · [Run instructions](../../README.md)
