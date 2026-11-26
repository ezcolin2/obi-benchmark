#!/usr/bin/env bash
set -euo pipefail
bench=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(cd -- "${OBI_REPO:-$bench/../opentelemetry-ebpf-instrumentation}" && pwd)
base_ref=${OBI_BASE_REF:-e1f5dc401b2d55b6023863928946a3e9df27ed83}
head_ref=${OBI_HEAD_REF:-f686734430ab26a0dd586f9d4c461c9162fb051b}
image=${OBI_GENERATOR_IMAGE:-ghcr.io/open-telemetry/obi-generator:0.2.18}
http_image=${OBI_HTTP_IMAGE:-python:3.12-slim-bookworm}
samples=${OBI_BENCH_SAMPLES:-300}
repeat=${OBI_BENCH_REPEAT:-100000}
rounds=${OBI_HTTP_ROUNDS:-5}
seconds=${OBI_HTTP_SECONDS:-30}
warmup=${OBI_HTTP_WARMUP_SECONDS:-5}
concurrency=${OBI_HTTP_CONCURRENCY:-10}
runs=${OBI_VERIFIER_RUNS:-5}
cpuset=${OBI_BENCH_CPUSET:-2}
command -v docker >/dev/null
python3 -c 'import matplotlib' || { echo 'Install requirements.txt before running.' >&2; exit 1; }
[[ $(uname -m) == x86_64 ]] || { echo 'Only x86-64 is supported.' >&2; exit 1; }
base_commit=$(git -C "$repo" rev-parse --verify "$base_ref^{commit}")
head_commit=$(git -C "$repo" rev-parse --verify "$head_ref^{commit}")
mkdir -p "$bench/results"
result=$(mktemp -d "$bench/results/run-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
printf 'Results: %s\n' "$result"
mkdir -p "$result"/{source/base,source/head,objects/base,objects/head,verifier,micro,http}
printf 'base_commit=%s\nhead_commit=%s\nkernel=%s\ncpuset=%s\nsamples=%s\nrepeat=%s\nrounds=%s\nseconds=%s\nwarmup=%s\nconcurrency=%s\nverifier_runs=%s\ngenerator_image=%s\nhttp_image=%s\n' "$base_commit" "$head_commit" "$(uname -r)" "$cpuset" "$samples" "$repeat" "$rounds" "$seconds" "$warmup" "$concurrency" "$runs" "$image" "$http_image" > "$result/metadata.txt"
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
docker image inspect "$http_image" >/dev/null 2>&1 || docker pull "$http_image"
for version in base head; do
    commit=$base_commit; [[ $version == head ]] && commit=$head_commit
    git -C "$repo" archive "$commit" | tar -xf - -C "$result/source/$version"
    docker run --rm -u "$(id -u):$(id -g)" -v "$result/source/$version:/src" -v "${GOPATH:-$HOME/go}:/go" -e GOPATH=/go -e GOCACHE=/tmp/go-build -w /src --entrypoint sh "$image" -c 'export PATH=/usr/lib/llvm22/bin:$PATH; make generate/all BPF_TARGETS=amd64 BPF_GENERATE_JOBS=4 && CGO_ENABLED=0 go build -o obi ./cmd/obi'
    for tracer in generictracer gotracer tpinjector; do
        cp "$result/source/$version/pkg/internal/ebpf/$tracer/bpf_x86_bpfel.o" "$result/objects/$version/$tracer.o"
    done
done
sha256sum "$result/source/base/obi" "$result/source/head/obi" >> "$result/metadata.txt"
docker image inspect "$image" "$http_image" --format '{{.Id}}' >> "$result/metadata.txt"
cp "$bench/changed_programs.csv" "$result/objects/changed_programs.csv"
OBI_REPO="$repo" OBI_BASE_REF="$base_commit" OBI_HEAD_REF="$head_commit" OBI_GENERATOR_IMAGE="$image" OBI_BENCH_CPUSET="$cpuset" OBI_BENCH_SAMPLES="$samples" OBI_BENCH_REPEAT="$repeat" OBI_MICRO_OUT="$result/micro" "$bench/run-by-count.sh"
docker run --rm --privileged -v "$result/source/head:/src:ro" -v "$result/objects:/objects:ro" -v "$bench:/bench:ro" -v "${GOPATH:-$HOME/go}:/go" -e GOPATH=/go -e GOCACHE=/tmp/go-build -w /src --entrypoint go "$image" run /bench/verifier-by-count-repeated.go -runs "$runs" > "$result/verifier/verifier.csv" 2> "$result/verifier/verifier.log"
if grep -q FAILED "$result/verifier/verifier.log"; then cat "$result/verifier/verifier.log" >&2; exit 1; fi
OBI_BASE_BIN="$result/source/base/obi" OBI_HEAD_BIN="$result/source/head/obi" OBI_HTTP_IMAGE="$http_image" OBI_HTTP_ROUNDS="$rounds" OBI_HTTP_SECONDS="$seconds" OBI_HTTP_WARMUP_SECONDS="$warmup" OBI_HTTP_CONCURRENCY="$concurrency" OBI_HTTP_OUT="$result/http" "$bench/run-paired-by-count.sh"
python3 "$bench/plot-results.py" "$result" --samples "$samples" --rounds "$rounds" --verifier-runs "$runs"
python3 "$bench/write-report.py" "$result"
printf 'Report: %s/REPORT.md\n' "$result"
