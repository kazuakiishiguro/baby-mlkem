#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the repository root on the measured x86-64 host.
set -eo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cpu=${PIN_CPU:-6}
: "${MLKEM_NATIVE_DIR:?Set MLKEM_NATIVE_DIR to the pinned mlkem-native checkout}"
test "$(git -C "$MLKEM_NATIVE_DIR" rev-parse HEAD)" = 5bf5679d87f0e884f45cf499226107bb2a75f11f
C_COMPILER=clang bash scripts/build_goal_mlkem_native_product.sh avx2 "$work/mlk.o" >&2
for profile in avx2 native; do
  source scripts/goal_speed_profile.sh
  goal_speed_configure_profile "$profile" clang
  for rev in base current; do
    target="$work/$profile-$rev"
    mkdir "$target"
    if [[ $rev == base ]]; then
      git archive 49972f1cc3d1d377a79d67356a47657376b69b61 Makefile '*.c' '*.h' '*.S' scripts |
        tar -xf - -C "$target"
    else
      cp -p Makefile *.c *.h *.S "$target/"
      mkdir "$target/scripts"
      cp -p scripts/generate_ntt_constants.c "$target/scripts/"
    fi
    (
      cd "$target"
      make -s -j4 CC=clang test-product bench-product bench-checked >&2
      sha256sum baby_mlkem768_product.o bench_productc bench_checkedc >&2
      for bin in bench_productc bench_checkedc; do
        ./"$bin" --emit-corpus > "$bin.corpus"
        cmp "$bin.corpus" "$work/avx2-base/bench_productc.corpus"
      done
      if [[ $profile == avx2 ]]; then
        objcopy --redefine-sym ntt_mont_lazy_avx2=product_ntt --globalize-symbol=product_ntt \
          baby_mlkem768_product.o probe.o
        clang -std=c11 -I. -D_GNU_SOURCE $OPT_CFLAGS $EXTRA_CFLAGS $ARCH_CFLAGS \
          -ffunction-sections -fdata-sections -DBABY_MLKEM_DISABLE_INTERNAL_CACHES \
          -DMLKEM_AVX2_EXTERNAL_INV_MONT -DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS \
          "$here/forward.c" probe.o "$work/mlk.o" -Wl,--gc-sections,-z,noexecstack -o forward
      fi
    )
  done
done
echo 'profile,api,pair,operation,local_ns,reference_ns'
for rev in base current; do
  taskset -c "$cpu" "$work/avx2-$rev/forward" | sed "s/^/avx2,$rev-vs-mlk,/"
done
for profile in avx2 native; do
  for api in product checked; do
    suffix=core
    if [[ $api == checked ]]; then suffix=checked; fi
    for ((r=-4; r<30; ++r)); do
      order=(current base)
      if (( r % 2 )); then order=(base current); fi
      for rev in "${order[@]}"; do
        taskset -c "$cpu" "$work/$profile-$rev/bench_${api}c" 3000 > "$work/$rev"
      done
      if (( r >= 0 )); then
        paste "$work/current" "$work/base" | awk -F '[=\t]' -v prefix="$profile,$api,$r," -v s="$suffix" '
          $1 ~ ("_" s "_ns_per_op$") {
            if ($1 != $3) exit 1
            split($1, name, "_")
            print prefix name[2] "," $2 "," $4
            n++
          } END {if (n != 4) exit 1}'
      fi
    done
  done
done
