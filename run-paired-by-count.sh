#!/usr/bin/env bash
set -euo pipefail
bench=$(cd -- "$(dirname -- "$0")" && pwd)
repo=${OBI_REPO:-"$bench/../opentelemetry-ebpf-instrumentation"}
base=${OBI_BASE_BIN:?Set OBI_BASE_BIN to the baseline OBI binary}
head=${OBI_HEAD_BIN:?Set OBI_HEAD_BIN to the modified OBI binary}
image=${OBI_HTTP_IMAGE:-python:3.12-slim-bookworm}
rounds=${OBI_HTTP_ROUNDS:-5}
seconds=${OBI_HTTP_SECONDS:-30}
concurrency=${OBI_HTTP_CONCURRENCY:-10}
warmup=${OBI_HTTP_WARMUP_SECONDS:-5}
sampler_pid=""
test -x "$base" && test -x "$head"
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
server="obi-benchmark-server-$$"
agent=""
cleanup() {
    if [[ -n "$sampler_pid" ]]; then kill "$sampler_pid" >/dev/null 2>&1 || true; wait "$sampler_pid" 2>/dev/null || true; fi
    if [[ -n "$agent" ]]; then docker stop -t 10 "$agent" >/dev/null 2>&1 || true; fi
    docker stop -t 10 "$server" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
mkdir -p "$bench/results"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
result_dir=${OBI_HTTP_OUT:-$(mktemp -d "$bench/results/http-$stamp-XXXXXX")}
mkdir -p "$result_dir"
result_name=${result_dir##*/}
printf 'kernel=%s\nimage=%s\nrounds=%s\nseconds=%s\nconcurrency=%s\nwarmup=%s\nport=%s\n' "$(uname -r)" "$image" "$rounds" "$seconds" "$concurrency" "$warmup" "$port" > "$result_dir/metadata.txt"
sha256sum "$base" "$head" >> "$result_dir/metadata.txt"
docker image inspect "$image" --format 'image_id={{.Id}}' >> "$result_dir/metadata.txt"
printf 'round,variant,extra_methods,mode,requests,seconds,requests_per_second,mean_ms,p95_ms,p99_ms,errors,epoch_start\n' > "$result_dir/http-trials.csv"
docker run -d --rm -u "$(id -u):$(id -g)" --name "$server" --network host -e BENCH_PORT="$port" -v "$bench:/bench" -v "$result_dir:/http-results" --entrypoint /usr/local/bin/python3 "$image" -u /bench/http_server.py >/dev/null
for _ in {1..30}; do
    if docker logs "$server" 2>&1 | grep -q READY; then break; fi
    sleep 1
done
docker logs "$server" 2>&1 | grep -q READY
pid=$(docker inspect --format '{{.State.Pid}}' "$server")
printf 'server_host_pid=%s\n' "$pid" >> "$result_dir/metadata.txt"
counts=(0 4 8 16)
for ((round=1; round<=rounds; round++)); do
    configs=()
    for ((offset=0; offset<${#counts[@]}; offset++)); do
        count=${counts[$(((offset+round-1)%${#counts[@]}))]}
        if ((round % 2)); then configs+=("base$count" "head$count"); else configs+=("head$count" "base$count"); fi
    done
    for config in "${configs[@]}"; do
        count=${config#head}; binary=$head
        if [[ $config == base* ]]; then count=${config#base}; binary=$base; fi
        methods=GET
        for ((i=0; i<count; i++)); do
            if ((i==0)); then m=PURGE; else printf -v m 'M%02d' "$i"; fi
            methods+=",$m"
        done
        agent="obi-benchmark-agent-$$-$round-$config"
        log="$result_dir/agent-$round-$config.log"
        printf 'Round %s/%s: %s\n' "$round" "$rounds" "$config" >&2
        docker run -d --rm --name "$agent" --privileged --pid host --network host -v "$binary:/obi:ro" -e OTEL_EBPF_TARGET_PID="$pid" -e OTEL_EBPF_TRACE_PRINTER=counter -e OTEL_EBPF_DISCOVERY_POLL_INTERVAL=500ms -e OTEL_EBPF_LOG_LEVEL=INFO -e OTEL_INSTRUMENTATION_HTTP_KNOWN_METHODS="$methods" --entrypoint /obi "$image" >/dev/null
        for _ in {1..30}; do
            if docker logs "$agent" 2>&1 | grep -q 'Launching p.Tracer'; then break; fi
            if ! docker inspect "$agent" >/dev/null 2>&1; then echo "OBI exited unexpectedly" >&2; exit 1; fi
            sleep 1
        done
        docker logs "$agent" 2>&1 | grep -q 'Launching p.Tracer' || { echo "OBI failed to attach" >&2; exit 1; }
        agent_pid=$(docker inspect --format '{{.State.Pid}}' "$agent")
        python3 "$bench/cpu_sampler.py" "$agent_pid" "$result_dir/cpu-$round-$config.csv" & sampler_pid=$!
        docker exec -e BENCH_PORT="$port" -e BENCH_SECONDS="$warmup" -e BENCH_CONCURRENCY="$concurrency" "$server" python3 /bench/http_load.py >/dev/null
        modes=(get mixed)
        if ((round % 2 == 0)); then modes=(mixed get); fi
        for mode in "${modes[@]}"; do
            printf '  %s (%ss)\n' "$mode" "$seconds" >&2
            raw="/http-results/raw-$round-$config-$mode.csv.gz"
            metrics=$(docker exec -e BENCH_PORT="$port" -e BENCH_SECONDS="$seconds" -e BENCH_CONCURRENCY="$concurrency" -e BENCH_MODE="$mode" -e BENCH_RAW_FILE="$raw" "$server" python3 /bench/http_load.py)
            printf '%s,%s,%s,%s,%s\n' "$round" "$config" "$count" "$mode" "$metrics" >> "$result_dir/http-trials.csv"
        done
        kill "$sampler_pid"; wait "$sampler_pid" || true; sampler_pid=""
        docker logs -f "$agent" > "$log" 2>&1 & log_pid=$!
        docker stop -t 20 "$agent" >/dev/null
        wait "$log_pid" || true
        agent=""
        grep -Eq 'Processed [1-9][0-9]* requests' "$log" || { echo "No spans processed for $config" >&2; exit 1; }
    done
done
printf 'Results: %s\n' "$result_dir"
