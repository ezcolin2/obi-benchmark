# OBI HTTP method detection benchmark

Compares baseline and modified OBI commits for HTTP method detection time, HTTP request latency, loaded BPF program size, and verifier workload. Results and graphs are generated locally; previous results and build artifacts are not needed.

## Requirements

- Linux x86-64 with BTF and BPF support, and Docker access with permission to run privileged containers.
- A neighboring checkout of `opentelemetry-ebpf-instrumentation`, with both commits available locally. Set `OBI_REPO` if it is elsewhere.
- Git, Python 3 and Python packages from `requirements.txt`.
- Internet access to pull `ghcr.io/open-telemetry/obi-generator:0.2.18` and `python:3.12-slim-bookworm`, and to fetch Go dependencies if absent from the Go module cache.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
./run-all.sh
```

By default, the script compares baseline `e1f5dc401b2d55b6023863928946a3e9df27ed83` with modified commit `f686734430ab26a0dd586f9d4c461c9162fb051b`. Make both commits available in the OBI checkout (for example, fetch `feature/http-custom-methods` from `https://github.com/ezcolin2/opentelemetry-ebpf-instrumentation`). Override the refs using `OBI_BASE_REF` and `OBI_HEAD_REF` to compare other compatible commits.

The script archives the two committed revisions, generates their BPF objects, builds both OBI binaries with the same generator image, performs the measurements and prints the path to `results/run-*/REPORT.md`. Uncommitted changes are not included. The head commit must contain the additional-method BPF constants introduced by this change; the baseline must have the old behavior. The scripts are purpose-built for this comparison and require the listed BPF programs to exist in both commits.

The default experiment matches the previous comparison: 300 BPF timing samples (100,000 calls each), five HTTP runs of 30 seconds per condition with 10 connections and 5 seconds warmup, and five BPF loads per verifier condition. BPF timing is pinned to CPU 2; HTTP is not pinned. Count order rotates each round and baseline/modified order alternates. Allow roughly one hour plus build time. CPU 2 must be available in the host's allowed CPU set; use `OBI_BENCH_CPUSET` to choose another CPU.

For a short functionality check (not a meaningful performance comparison):

```sh
OBI_BENCH_SAMPLES=2 OBI_BENCH_REPEAT=1000 OBI_HTTP_ROUNDS=1 \
OBI_HTTP_SECONDS=2 OBI_HTTP_WARMUP_SECONDS=1 OBI_VERIFIER_RUNS=1 ./run-all.sh
```

Settings: `OBI_BASE_REF`, `OBI_HEAD_REF`, `OBI_REPO`, `OBI_BENCH_CPUSET`, `OBI_BENCH_SAMPLES`, `OBI_BENCH_REPEAT`, `OBI_HTTP_ROUNDS`, `OBI_HTTP_SECONDS`, `OBI_HTTP_WARMUP_SECONDS`, `OBI_HTTP_CONCURRENCY`, `OBI_VERIFIER_RUNS`, `OBI_GENERATOR_IMAGE`, and `OBI_HTTP_IMAGE`.

BPF timing p95/p99 describe batch means, not individual calls. HTTP percentiles use all individual requests pooled across rounds. The baseline does not recognize added methods, even though it is independently measured at every method count. Verifier results use individual program loads with default constants and cleared program-array entries; they do not represent the entire OBI collection. Loopback results from one host are sensitive to scheduling and are not a substitute for real workloads or supported-kernel testing.

Results include raw request samples, source snapshots, binaries, metadata and graphs and can be large. `results/`, `final*/` and `work/` are ignored by Git.

The [November 22 benchmark report](benchmark-results/2026-11-22/REPORT.md) contains the saved graphs and summary statistics. New runs use the same protocol, but measurements vary with the host and runtime conditions.
