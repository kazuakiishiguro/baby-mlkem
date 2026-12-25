#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the pinned mlkem-native C and assembly backends outside the checkout.
set -euo pipefail

if [[ $# != 2 || $1 != /* || $2 != /* ]]; then
  echo "usage: $0 SOURCE_ABS WORK_ABS" >&2
  exit 2
fi
src=$1
work=$2
scripts="$(cd "$(dirname "$0")" && pwd)"
cc=${CC:-clang}
revision=0f6924149d0574e846bc953b191242675be690b7
if [ ! -e "$src/.git" ] || [ "$(git -C "$src" rev-parse HEAD)" != "$revision" ] ||
   ! git -C "$src" diff --quiet HEAD -- mlkem; then
  echo "expected clean mlkem-native sources at $revision" >&2
  exit 2
fi

flags=(-O3 -mcpu=native -I"$src/mlkem"
       -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NO_RANDOMIZED_API
       -DMLK_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202)
"$cc" "${flags[@]}" -c "$src/mlkem/mlkem_native.c" -o "$work/native.o"
"$cc" "${flags[@]}" -c "$src/mlkem/mlkem_native_asm.S" -o "$work/native_asm.o"
"$cc" "${flags[@]}" -DGOAL_MLKEM_NATIVE_MODERN_API -DGOAL_MLKEM_NATIVE_NAMESPACED_API \
  -c "$scripts/goal_size_mlkem_native_adapter.c" -o "$work/adapter.o"

# Check calls from the C object, since the assembly may contain unused backends.
nm -u "$work/native.o" > "$work/native.calls"
for routine in ntt intt 'keccak_f1600_.*'; do
  if ! grep -q "_${routine}_aarch64_asm$" "$work/native.calls"; then
    echo "mlkem-native did not select AArch64 $routine" >&2
    exit 1
  fi
done
# SHA3 selects an x2 permutation on Apple Silicon and a hybrid x4 on
# typical Linux CPUs. ARMv8-A without SHA3 uses the v8a scalar hybrid.
"$cc" -mcpu=native -dM -E -x c /dev/null > "$work/features"
if grep -q __ARM_FEATURE_SHA3 "$work/features" &&
   ! grep -q 'keccak.*v84a' "$work/native.calls"; then
  echo "mlkem-native did not select SHA3 on a capable CPU" >&2
  exit 1
fi
ar rcs "$work/adapter.a" "$work/adapter.o" "$work/native.o" "$work/native_asm.o"
link_flags=(-O3 -mcpu=native)
if [[ $(uname -s) == Linux ]]; then link_flags+=(-Wl,-z,noexecstack); fi
"$cc" "${link_flags[@]}" "$scripts/goal_size_adapter_test.c" "$work/adapter.a" -o "$work/smoke"
"$work/smoke"
