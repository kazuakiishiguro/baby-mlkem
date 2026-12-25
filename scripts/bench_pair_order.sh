#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0


BENCH_PAIR_ORDER="${BENCH_PAIR_ORDER:-local-first}"
BENCH_LOCAL_ENV="${BENCH_LOCAL_ENV:-}"
BENCH_COMPETITOR_ENV="${BENCH_COMPETITOR_ENV:-}"
case "$BENCH_PAIR_ORDER" in
  local-first|competitor-first) ;;
  *)
    echo "invalid BENCH_PAIR_ORDER: $BENCH_PAIR_ORDER (expected local-first|competitor-first)" >&2
    return 1
    ;;
esac

bench_pair_run_one() {
  if [ "$#" -ne 4 ]; then
    echo "bench_pair_run_one expects: env-spec bin iters output" >&2
    return 1
  fi

  local env_spec="$1"
  local bin="$2"
  local iters="$3"
  local output="$4"
  # Bash 3.2 on macOS treats an empty array as unset under nounset.
  local -a env_args=()

  if [ -n "$env_spec" ]; then
    read -r -a env_args <<< "$env_spec"
    env "${env_args[@]}" ${RUNNER[@]+"${RUNNER[@]}"} "$bin" "$iters" > "$output"
  else
    ${RUNNER[@]+"${RUNNER[@]}"} "$bin" "$iters" > "$output"
  fi
}

bench_pair_run() {
  if [ "$#" -ne 5 ]; then
    echo "bench_pair_run expects: local-bin competitor-bin iters local-out competitor-out" >&2
    return 1
  fi

  local local_bin="$1"
  local competitor_bin="$2"
  local iters="$3"
  local local_out="$4"
  local competitor_out="$5"

  if [ "$BENCH_PAIR_ORDER" = "local-first" ]; then
    bench_pair_run_one "$BENCH_LOCAL_ENV" "$local_bin" "$iters" "$local_out"
    bench_pair_run_one "$BENCH_COMPETITOR_ENV" "$competitor_bin" "$iters" "$competitor_out"
  else
    bench_pair_run_one "$BENCH_COMPETITOR_ENV" "$competitor_bin" "$iters" "$competitor_out"
    bench_pair_run_one "$BENCH_LOCAL_ENV" "$local_bin" "$iters" "$local_out"
  fi
}

bench_pair_capture() {
  if [ "$#" -ne 4 ]; then
    echo "bench_pair_capture expects: local-bin competitor-bin iters work-dir" >&2
    return 1
  fi

  local local_out="$4/local-benchmark.out"
  local competitor_out="$4/competitor-benchmark.out"
  # Keep one pair of binaries for every warmup and measured sample.
  # Execute under the comparator's lock with its CPU pin and runtime flags.
  if [ -n "${BENCH_PAIR_DIR:-}" ]; then
    printf "local_binary_sha256=%s\n" "$(sha256sum "$1" | cut -d' ' -f1)"
    printf "competitor_binary_sha256=%s\n" "$(sha256sum "$2" | cut -d' ' -f1)"
    local phase count i stem
    for phase in warmup run; do
      count="$BENCH_PAIR_RUNS"
      if [ "$phase" = warmup ]; then count="$BENCH_PAIR_WARMUPS"; fi
      for ((i=1; i<=count; i++)); do
        BENCH_PAIR_ORDER=local-first
        if (( i % 2 == 0 )); then BENCH_PAIR_ORDER=competitor-first; fi
        stem="$BENCH_PAIR_DIR/${phase}_$i"
        local_out="$stem.local"
        competitor_out="$stem.other"
        bench_pair_run "$1" "$2" "$3" "$local_out" "$competitor_out"
        printf '%s\n' "$BENCH_PAIR_ORDER" > "$stem.order"
      done
    done
  else
    bench_pair_run "$1" "$2" "$3" "$local_out" "$competitor_out"
  fi
  printf "bench_pair_order=%s\n" "$BENCH_PAIR_ORDER"
  BENCH_LOCAL_OUT="$(cat "$local_out")"
  BENCH_COMPETITOR_OUT="$(cat "$competitor_out")"
}
