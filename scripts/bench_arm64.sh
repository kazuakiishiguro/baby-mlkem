#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Native arm64 comparison. Fetch once with scripts/fetch_arm_comparators.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo "usage: $0 [--check-only] [--baseline REVISION]" >&2
  exit 2
}
check_only=0
baseline=
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only) check_only=1 ;;
    --baseline)
      [[ $# -ge 2 && -z "$baseline" ]] || usage
      baseline=$(git rev-parse --verify --end-of-options "$2^{commit}")
      shift ;;
    *) usage ;;
  esac
  shift
done

export CC=${CC:-clang}
flags=(-O3 -mcpu=native)
link_flags=("${flags[@]}")
host=$(uname -sm)
case "$host" in
  "Darwin arm64") ;;
  "Linux aarch64"|"Linux arm64") link_flags+=(-pthread -Wl,-z,noexecstack) ;;
  *) echo "This benchmark requires native arm64 macOS or Linux." >&2; exit 2 ;;
esac
RUNNER=()
if [[ $check_only == 0 && -n "${PIN_CPU:-}" ]]; then
  if [[ $host != Linux* || ! $PIN_CPU =~ ^[0-9]+$ ]] || ! command -v taskset >/dev/null; then
    echo "PIN_CPU requires a Linux CPU number and taskset." >&2
    exit 2
  fi
  RUNNER=(taskset -c "$PIN_CPU")
  "${RUNNER[@]}" true
fi
if ! command -v sha256sum >/dev/null; then
  sha256sum() { shasum -a 256 "$@"; }
fi
sources="$PWD/.verify-work/arm-sources"
names=(mlkem-native liboqs PQClean)
builders=(mlkem_native liboqs pqclean)
for name in "${names[@]}"; do
  if [[ ! -d "$sources/$name/.git" ]]; then
    echo "Missing $name. Run bash scripts/fetch_arm_comparators.sh first." >&2
    exit 2
  fi
  changes=$(git -C "$sources/$name" status --porcelain)
  if [[ -n "$changes" ]]; then
    echo "Expected a clean checkout of $name" >&2
    exit 2
  fi
done
work=$(mktemp -d "$PWD/.verify-work/arm-comparison.XXXXXX")
echo "Output directory: $work"
echo "host=$host"
"$CC" --version
"$CC" -mcpu=native -dM -E -x c /dev/null > "$work/features"
if ! grep -q '^#define __ARM_NEON ' "$work/features"; then
  echo "$CC must target AArch64 with NEON enabled." >&2
  exit 1
fi
grep -E '^#define (__ARM_FEATURE_SHA3|__ARM_NEON) ' "$work/features"

# Use one bench.o so both sides run exactly the same seed schedule and loops.
"$CC" "${flags[@]}" -Iscripts -DUSE_GOAL_SIZE_ADAPTER_API -c bench.c -o "$work/bench.o"
"$CC" "${flags[@]}" -DBABY_MLKEM_DISABLE_INTERNAL_CACHES -c baby_mlkem_api.c -o "$work/product.o"
"$CC" "${link_flags[@]}" test_product.c "$work/product.o" -o "$work/test_product"
"$work/test_product"
"$CC" "${link_flags[@]}" -I. "$work/bench.o" scripts/goal_size_baby_adapter.c "$work/product.o" -o "$work/native"
"$work/native" --emit-corpus > "$work/native.bin"
expected=e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67
echo "$expected  $work/native.bin" | sha256sum -c -

for i in "${!names[@]}"; do
  name=${names[i]}
  dir="$work/$name"
  mkdir "$dir"
  echo "Building $name $(git -C "$sources/$name" rev-parse HEAD)"
  if ! bash "scripts/build_arm_${builders[i]}.sh" "$sources/$name" "$dir" > "$dir/build.log" 2>&1; then
    cat "$dir/build.log" >&2
    exit 1
  fi
  "$CC" "${link_flags[@]}" -I. "-DINTEROP_NAME=\"$name\"" scripts/test_openssl_interop.c \
    "$work/product.o" "$dir/adapter.a" -o "$dir/interop"
  "$dir/interop"
  "$CC" "${link_flags[@]}" "$work/bench.o" "$dir/adapter.a" -o "$dir/bench"
  "$dir/bench" --emit-corpus > "$dir/corpus.bin"
  cmp "$work/native.bin" "$dir/corpus.bin"
done

# Optionally compare with an earlier local product under the same harness.
if [[ -n "$baseline" ]]; then
  name="baseline-${baseline:0:12}"
  dir="$work/$name"
  mkdir "$dir"
  echo "Building baseline $baseline"
  for file in baby_mlkem_api.c baby_mlkem_api.h baby-mlkem.c ntt_roots_generated.h; do
    git show "$baseline:$file" > "$dir/$file"
  done
  "$CC" "${flags[@]}" -DBABY_MLKEM_DISABLE_INTERNAL_CACHES \
    -c "$dir/baby_mlkem_api.c" -o "$dir/product.o"
  "$CC" "${link_flags[@]}" -I"$dir" "$work/bench.o" scripts/goal_size_baby_adapter.c \
    "$dir/product.o" -o "$dir/bench"
  "$dir/bench" --emit-corpus > "$dir/corpus.bin"
  cmp "$work/native.bin" "$dir/corpus.bin"
  names+=("$name")
fi

# Do not time anything until all correctness checks pass.
if [[ $check_only == 1 ]]; then
  echo "ARM64 product, interoperability and corpus checks passed"
  exit 0
fi
echo "pin_cpu=${PIN_CPU:-<unset>}"
source scripts/bench_pair_order.sh
BENCH_LOCAL_ENV=
BENCH_COMPETITOR_ENV=
BENCH_PAIR_WARMUPS=4
BENCH_PAIR_RUNS=20
for name in "${names[@]}"; do
  echo "Measuring $name"
  BENCH_PAIR_DIR="$work/$name/pairs"
  mkdir "$BENCH_PAIR_DIR"
  bench_pair_capture "$work/native" "$work/$name/bench" 1000 "$work"
done
python3 -B scripts/report_arm64.py "$work"
