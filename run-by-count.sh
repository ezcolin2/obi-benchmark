#!/usr/bin/env bash
set -euo pipefail
bench_dir=$(cd -- "$(dirname -- "$0")" && pwd)
repo=${OBI_REPO:-"$bench_dir/../opentelemetry-ebpf-instrumentation"}
repo=$(cd -- "$repo" && pwd)
if [[ $(uname -m) != x86_64 ]]; then
    echo "This benchmark currently supports x86-64 only." >&2
    exit 1
fi
base_ref=${OBI_BASE_REF:-HEAD}
head_ref=${OBI_HEAD_REF:-HEAD}
image=${OBI_GENERATOR_IMAGE:-ghcr.io/open-telemetry/obi-generator:0.2.18}
repeat=${OBI_BENCH_REPEAT:-100000}
samples=${OBI_BENCH_SAMPLES:-200}
cpuset=${OBI_BENCH_CPUSET:-}
mkdir -p "$bench_dir/work" "$bench_dir/results"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/base" "$work/head"
git -C "$repo" archive "$base_ref" bpf | tar -xf - -C "$work/base"
git -C "$repo" archive "$head_ref" bpf | tar -xf - -C "$work/head"
base_commit=$(git -C "$repo" rev-parse "$base_ref^{commit}")
stamp=$(date -u +%Y%m%dT%H%M%SZ)
result_dir=${OBI_MICRO_OUT:-$(mktemp -d "$bench_dir/results/$stamp-XXXXXX")}
mkdir -p "$result_dir"
printf 'base_commit=%s\nhead_commit=%s\nkernel=%s\nimage=%s\nrepeat=%s\nsamples=%s\n' "$base_commit" "$(git -C "$repo" rev-parse "$head_ref^{commit}")" "$(uname -r)" "$image" "$repeat" "$samples" > "$result_dir/metadata.txt"
docker image inspect "$image" --format "image_id={{.Id}}" >> "$result_dir/metadata.txt"
git -C "$repo" diff --binary "$base_ref" "$head_ref" -- bpf > "$result_dir/head-bpf.patch"
cp "$work/base/bpf/common/http_types.h" "$result_dir/base-http_types.h"
cp "$work/head/bpf/common/http_types.h" "$result_dir/head-http_types.h"
for version in base head; do
    docker run --rm -u "$(id -u):$(id -g)" -v "$work:/input:ro" -v "$bench_dir:/bench" --entrypoint /usr/lib/llvm22/bin/clang "$image" -target bpfel -D__TARGET_ARCH_x86 -O2 -g -I"/input/$version/bpf" -c /bench/detect.c -o "/bench/work/$version.o"
done
cp "$bench_dir/work/base.o" "$bench_dir/work/head.o" "$result_dir/"
cpu_args=()
if [[ -n "$cpuset" ]]; then cpu_args+=(--cpuset-cpus "$cpuset"); fi
printf 'cpuset=%s\n' "${cpuset:-unrestricted}" >> "$result_dir/metadata.txt"
docker run --rm --privileged "${cpu_args[@]}" -v "$repo:/src:ro" -v "$bench_dir:/bench" -v "${GOPATH:-$HOME/go}:/go" -e GOPATH=/go -e GOCACHE=/tmp/go-build -w /src --entrypoint go "$image" run /bench/main-by-count.go -repeat "$repeat" -samples "$samples" > "$result_dir/results.csv"
printf 'Results: %s\n' "$result_dir"
