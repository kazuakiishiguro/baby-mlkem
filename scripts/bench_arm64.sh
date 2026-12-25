#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apple Silicon comparison. Fetch once with scripts/fetch_arm_comparators.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -sm)" != "Darwin arm64" ]]; then
  echo "This benchmark requires an arm64 macOS host." >&2
  exit 2
fi
baseline=
if [[ $# -eq 2 && "$1" == --baseline ]]; then
  baseline=$(git rev-parse --verify --end-of-options "$2^{commit}")
elif [[ $# -ne 0 ]]; then
  echo "usage: $0 [--baseline REVISION]" >&2
  exit 2
fi
export CC=clang
flags=(-O3 -mcpu=native)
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
"$CC" --version
"$CC" -mcpu=native -dM -E -x c /dev/null > "$work/features"
grep -E '(__ARM_FEATURE_SHA3|__ARM_NEON )' "$work/features"

# Use one bench.o so both sides run exactly the same seed schedule and loops.
"$CC" "${flags[@]}" -Iscripts -DUSE_GOAL_SIZE_ADAPTER_API -c bench.c -o "$work/bench.o"
"$CC" "${flags[@]}" -DBABY_MLKEM_DISABLE_INTERNAL_CACHES -c baby_mlkem_api.c -o "$work/product.o"
"$CC" "${flags[@]}" test_product.c "$work/product.o" -o "$work/test_product"
"$work/test_product"
"$CC" "${flags[@]}" -I. "$work/bench.o" scripts/goal_size_baby_adapter.c "$work/product.o" -o "$work/native"
"$work/native" --emit-corpus > "$work/native.bin"
expected=e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67
echo "$expected  $work/native.bin" | shasum -a 256 -c -

for i in "${!names[@]}"; do
  name=${names[i]}
  dir="$work/$name"
  mkdir "$dir"
  echo "Building $name $(git -C "$sources/$name" rev-parse HEAD)"
  if ! bash "scripts/build_arm_${builders[i]}.sh" "$sources/$name" "$dir" > "$dir/build.log" 2>&1; then
    cat "$dir/build.log" >&2
    exit 1
  fi
  "$CC" "${flags[@]}" -I. "-DINTEROP_NAME=\"$name\"" scripts/test_openssl_interop.c \
    "$work/product.o" "$dir/adapter.a" -o "$dir/interop"
  "$dir/interop"
  "$CC" "${flags[@]}" "$work/bench.o" "$dir/adapter.a" -o "$dir/bench"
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
  "$CC" "${flags[@]}" -I"$dir" "$work/bench.o" scripts/goal_size_baby_adapter.c \
    "$dir/product.o" -o "$dir/bench"
  "$dir/bench" --emit-corpus > "$dir/corpus.bin"
  cmp "$work/native.bin" "$dir/corpus.bin"
  names+=("$name")
fi

# Do not time anything until all correctness checks pass.
if ! command -v sha256sum >/dev/null; then
  sha256sum() { shasum -a 256 "$@"; }
fi
source scripts/bench_pair_order.sh
RUNNER=()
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
