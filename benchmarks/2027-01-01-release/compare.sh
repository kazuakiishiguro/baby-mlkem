#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the repository root at the release revision.
set -eo pipefail
source scripts/goal_speed_profile.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for profile in avx2 native; do
  goal_speed_configure_profile "$profile" clang
  for rev in v1.0.9 7223118 HEAD; do
    dir="$work/$profile-$rev"
    mkdir "$dir"
    git archive "$rev" Makefile '*.c' '*.h' '*.S' scripts | tar -xf - -C "$dir"
    (
      cd "$dir"
      make -s -j4 CC=clang test-product bench-product >&2
      sha256sum baby_mlkem768_product.o bench_productc >&2
      ./bench_productc --emit-corpus > corpus
      cmp corpus "$work/avx2-v1.0.9/corpus"
      cmp bench_product.o "$work/$profile-v1.0.9/bench_product.o"
    )
  done
  clang "$work/$profile-v1.0.9/test_product.o" "$work/$profile-HEAD/baby_mlkem768_product.o" -o "$work/legacy"
  "$work/legacy" >&2
done
sha256sum "$work/avx2-v1.0.9/corpus" >&2
echo 'cpu,profile,reference,pair,operation,local_ns,reference_ns'
for cpu in 0 6; do
  for profile in avx2 native; do
    for ref in v1.0.9 7223118; do
      if [[ $profile == native && $ref == 7223118 ]]; then continue; fi
      for ((i=-4; i<30; ++i)); do
        order=(HEAD "$ref")
        if ((i % 2)); then order=("$ref" HEAD); fi
        for rev in "${order[@]}"; do
          taskset -c "$cpu" "$work/$profile-$rev/bench_productc" 3000 > "$work/$rev"
        done
        if ((i >= 0)); then
          paste "$work/HEAD" "$work/$ref" | awk -F '[=\t]' -v prefix="$cpu,$profile,$ref,$i," '
            $1 ~ /_core_ns_per_op$/ {
              if ($1 != $3) exit 1
              split($1, name, "_")
              print prefix name[2] "," $2 "," $4
              n++
            } END {if (n != 4) exit 1}'
        fi
      done
    done
  done
done
