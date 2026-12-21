#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compare the current cache-disabled product with the v1.0.8 release.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
source scripts/bench_pair_order.sh
source scripts/goal_speed_profile.sh
goal_speed_configure_profile avx2 clang
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/before" "$work/after" "$work/pairs"
git archive v1.0.8 | tar -x -C "$work/before"
cp -p Makefile *.c *.S *.h "$work/after/"
mkdir "$work/after/scripts"
cp -p scripts/generate_ntt_constants.c "$work/after/scripts/"
iters=3000
runs=40
warmups=4
RUNNER=(taskset -c "${PIN_CPU:-0}")

printf 'before_revision=%s\n' "$(git rev-parse 'v1.0.8^{commit}')"
printf 'compiler=%s\n' "$(clang --version | head -1)"
printf 'arch=%s\n' "$ARCH_CFLAGS"
printf 'cpu=%s iters=%d runs=%d warmups=%d\n' "${PIN_CPU:-0}" "$iters" "$runs" "$warmups"
for side in before after; do
  make -s -C "$work/$side" CC=clang bench-product
  bin="$work/$side/bench_productc"
  printf '%s_binary_sha256=%s\n' "$side" "$(sha256sum "$bin" | cut -d' ' -f1)"
  "$bin" --emit-corpus > "$work/$side.bin"
done
cmp "$work/before.bin" "$work/after.bin"
printf 'corpus_sha256=%s\n' "$(sha256sum "$work/after.bin" | cut -d' ' -f1)"

BENCH_PAIR_DIR="$work/pairs" BENCH_PAIR_RUNS="$runs" BENCH_PAIR_WARMUPS="$warmups" \
  bench_pair_capture "$work/after/bench_productc" "$work/before/bench_productc" \
    "$iters" "$work" >/dev/null

# Keep raw times in local/competitor order, i.e. after/before.
metrics=(keygen encaps decaps roundtrip)
for ((i=1; i<=runs; i++)); do
  pair="$work/pairs/run_$i"
  printf 'pair=%d order=%s' "$i" "$(<"$pair.order")"
  for op in "${metrics[@]}"; do
    for side in local other; do
      awk -F= -v k="mlkem_${op}_core_ns_per_op" '$1 == k {print $2}' \
        "$pair.$side" >> "$work/$op.$side"
    done
    printf ' %s=%s/%s' "$op" "$(tail -1 "$work/$op.local")" "$(tail -1 "$work/$op.other")"
  done
  printf '\n'
done
for op in "${metrics[@]}"; do
  python3 -B scripts/paired_benchmark_stats.py --metric "$op" \
    --local "$work/$op.local" --competitor "$work/$op.other" --expected-runs "$runs"
done
