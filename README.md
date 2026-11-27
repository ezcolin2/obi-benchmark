# OBI HTTP method detection benchmark

Compares baseline and modified OBI commits for BPF detection time, client latency, BPF runtime per request, loaded program size, and verifier workload. Results and graphs are generated locally; previous results and build artifacts are not needed.

## Requirements

- Linux x86-64 with BTF and BPF support, and Docker access with permission to run privileged containers.
- Git and Python 3.11 or newer on the host.
- Internet access for the OBI generator, Python, Redis and MySQL images, and uncached Python and Go dependencies.

```sh
python3 benchmark.py
```

By default, the script compares baseline `e1f5dc401b2d55b6023863928946a3e9df27ed83` with modified commit `f686734430ab26a0dd586f9d4c461c9162fb051b`. The script uses these commits from a neighboring OBI checkout when available and fetches them into `results/.obi-source` otherwise. To benchmark a candidate rebased on the latest upstream main, set `OBI_REPO`, `OBI_BASE_REF` and `OBI_HEAD_REF` to your checkout and its local refs.

The script installs plotting and client dependencies in a Docker client container. The host Python needs only its standard library. The script archives the two committed revisions, generates their BPF objects, builds both OBI binaries with the same generator image, performs the measurements and writes `results/run-*/REPORT.md`, raw data, and five charts in PNG and SVG under `charts/`. Uncommitted changes are not included. The head commit must contain the additional-method BPF constants introduced by this change; the baseline must have the old behavior. The scripts are purpose-built for this comparison and require the listed BPF programs to exist in both commits.

The default experiment uses: 300 BPF timing samples (100,000 calls each), five runs of 30 seconds per workload and condition with 10 connections and 5 seconds warmup, and five BPF loads per verifier condition. BPF timing is pinned to CPU 2 when available, or to the first allowed CPU. Client workloads are not pinned. Count order rotates each round and baseline/modified order alternates. Allow roughly two hours plus build time. Use `OBI_BENCH_CPUSET` to override the CPU selection.

For a short functionality check (not a meaningful performance comparison):

```sh
python3 benchmark.py --smoke
```

Settings: `OBI_BASE_REF`, `OBI_HEAD_REF`, `OBI_REPO`, `OBI_BENCH_CPUSET`, `OBI_BENCH_SAMPLES`, `OBI_BENCH_REPEAT`, `OBI_HTTP_ROUNDS`, `OBI_HTTP_SECONDS`, `OBI_HTTP_WARMUP_SECONDS`, `OBI_HTTP_CONCURRENCY`, `OBI_VERIFIER_RUNS`, `OBI_GENERATOR_IMAGE`, `OBI_HTTP_IMAGE`, `OBI_REDIS_IMAGE`, and `OBI_MYSQL_IMAGE`. The `OBI_HTTP_*` timing settings also apply to Redis and MySQL.

The first three charts compare HTTP GET only, HTTP GET with 20% unregistered methods, HTTP unregistered methods only, Redis GET, and MySQL SELECT. Detection microbenchmarks use wire prefixes; the mixed series combines paired GET and unregistered batch means at 80/20. Client latency percentiles pool individual requests at fixed concurrency. The request summary also records throughput so achieved load can be checked across trials.

BPF runtime per request sums the runtime-counter deltas for programs held by the OBI process and divides by successful requests. The kernel accounts for all executions of those programs during the measurement window, including background traffic. Run on an otherwise idle host. The last two charts show program size and verifier workload by BPF program. Verifier results use individual program loads with default constants and cleared program-array entries; they do not represent the entire OBI collection.

Results include raw request samples, source snapshots, binaries, metadata and graphs and can be large. `results/`, `final*/` and `work/` are ignored by Git.

The [November 22 benchmark report](benchmark-results/2026-11-22/REPORT.md) contains the saved graphs and summary statistics. It covers the original HTTP-only comparison.
