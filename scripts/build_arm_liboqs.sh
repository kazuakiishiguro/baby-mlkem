#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the ML-KEM-768 adapter against liboqs' native AArch64 backend.

set -euo pipefail

if [[ $# != 2 || $1 != /* || $2 != /* ]]; then
  echo "usage: $0 SOURCE_ABS WORK_ABS" >&2
  exit 2
fi
src=$1
work=$2
build="$work/build"
cc=${CC:-clang}
flags=(-O3 -mcpu=native)
scripts="$(cd "$(dirname "$0")" && pwd)"

revision=1208bb3cd8303f6da76630adb0d6533828f49a5a
if [[ ! -e "$src/.git" || "$(git -C "$src" rev-parse HEAD)" != "$revision" ]] ||
   ! git -C "$src" diff --quiet HEAD --; then
  echo "expected clean liboqs sources at $revision" >&2
  exit 2
fi

CC="$cc" cmake -S "$src" -B "$build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="${flags[*]}" \
  -DCMAKE_ASM_FLAGS="${flags[*]}" -DBUILD_SHARED_LIBS=OFF \
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=native \
  -DOQS_MINIMAL_BUILD=KEM_ml_kem_768
if ! grep -q '^#define OQS_ENABLE_KEM_ml_kem_768_aarch64 1$' \
    "$build/include/oqs/oqsconfig.h"; then
  echo "liboqs did not select the ML-KEM-768 AArch64 backend" >&2
  exit 1
fi
cmake --build "$build" --target oqs --parallel "${BUILD_JOBS:-4}"

"$cc" "${flags[@]}" -I"$build/include" \
  -c "$scripts/goal_size_liboqs_adapter.c" -o "$work/adapter.o"
cp "$build/lib/liboqs.a" "$work/adapter.a"
ar rcs "$work/adapter.a" "$work/adapter.o"

# Check both transforms after the linker discards unused code.
if [[ $(uname -s) == Linux ]]; then
  link_flags=(-Wl,--gc-sections -Wl,-z,noexecstack -pthread)
else
  link_flags=(-Wl,-dead_strip)
fi
"$cc" "${flags[@]}" "${link_flags[@]}" "$scripts/goal_size_adapter_test.c" \
  "$work/adapter.a" -o "$work/smoke"
"$work/smoke"
nm "$work/smoke" > "$work/symbols.txt"
for transform in ntt intt; do
  if ! grep -q "_MLKEM768_AARCH64_${transform}_aarch64_asm$" "$work/symbols.txt"; then
    echo "liboqs smoke test did not link the AArch64 $transform" >&2
    exit 1
  fi
done
