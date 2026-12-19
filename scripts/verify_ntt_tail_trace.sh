#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compare the two AVX2 product layouts and the benchmark tail to AddressLanes.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
pilot="$root/benchmarks/2026-12-13-simd-proof-pilot"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [[ $# == 0 ]]; then
  ELAN_TOOLCHAIN="$(cat "$pilot/lean-toolchain")"
  export ELAN_TOOLCHAIN
  lean --run "$pilot/AddressLanes.lean" > "$tmp/schedule"
elif [[ $# == 1 ]]; then
  cp "$1" "$tmp/schedule"
else
  echo "Usage: $0 [AddressLanes-output]" >&2
  exit 2
fi
[[ $(wc -l < "$tmp/schedule") == 1152 ]] || {
  echo "Expected 3 paths x 3 layers x 128 pairs in the Lean schedule" >&2
  exit 1
}

cd "$root"
flags=(-std=c99 -O2 -D_GNU_SOURCE -DBABY_MLKEM_DISABLE_INTERNAL_CACHES
       -march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f)

check_layout() {
  local cc="$1" layout="$2"
  shift 2
  "$cc" "${flags[@]}" scripts/trace_ntt_tail.c "$@" -o "$tmp/trace"
  "$tmp/trace" > "$tmp/observed"
  awk -v layout="$layout" '$1 == layout || $1 == "benchmark"' \
    "$tmp/schedule" > "$tmp/expected"
  diff -u "$tmp/expected" "$tmp/observed"
  printf 'ntt_tail_trace=%s layout=%s,benchmark pairs=768\n' "$cc" "$layout"
}

check_layout gcc normal -Wno-attributes
check_layout clang reversed -DMLKEM_AVX2_EXTERNAL_INV_MONT \
  -DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS ntt_roots_avx2_constants.S avx2_shared_constants.S
