#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compile the pinned PQClean implementation outside its source checkout.
set -euo pipefail

if [[ $# != 2 || $1 != /* || $2 != /* ]]; then
  echo "usage: $0 SOURCE_ABS WORK_ABS" >&2
  exit 2
fi
src=$1
work=$2
cc=${CC:-clang}
scripts="$(cd "$(dirname "$0")" && pwd)"
revision=0586a824fc0d49df0b6b6e9179d8d15d06d0974f
if [[ ! -e "$src/.git" || "$(git -C "$src" rev-parse HEAD)" != "$revision" ]] ||
   ! git -C "$src" diff --quiet HEAD -- common crypto_kem/ml-kem-768; then
  echo "expected clean PQClean sources at $revision" >&2
  exit 2
fi

impl="$src/crypto_kem/ml-kem-768/aarch64"
flags=(-O3 -mcpu=native -I"$src/common" -I"$impl" -I"$scripts")

# This backend's kem.h exposes the same crypto_kem_* API as upstream Kyber.
(
  cd "$work"
  "$cc" "${flags[@]}" -c "$scripts/goal_size_kyber_adapter.c" "$src/common"/{fips202,randombytes}.c \
    "$src/common/keccak2x"/{fips202x2.c,feat.S} \
    "$impl"/{cbd,indcpa,kem,neon_poly,neon_polyvec,neon_symmetric-shake,ntt}.c \
    "$impl"/{poly,polyvec,reduce,rejsample,symmetric-shake,verify}.c \
    "$impl"/__asm_{base_mul,NTT,iNTT,poly}.S
  ar rcs adapter.a ./*.o
  # The upstream assembly does not declare a GNU stack note.
  if [[ $(uname -s) == Linux ]]; then flags+=(-Wl,-z,noexecstack); fi
  "$cc" "${flags[@]}" "$scripts/goal_size_adapter_test.c" adapter.a -o smoke
  ./smoke
  nm smoke > symbols.txt
  for symbol in ntt intt; do
    if ! grep -q "PQCLEAN_MLKEM768_AARCH64__asm_${symbol}_SIMD_top" symbols.txt; then
      echo "PQClean smoke test did not link the AArch64 $symbol" >&2
      exit 1
    fi
  done
  # Without SHA3, PQClean uses the NEON C implementation in fips202x2.c.
  "$cc" -mcpu=native -dM -E -x c /dev/null > features
  if grep -q __ARM_FEATURE_SHA3 features && ! grep -Eq ' [Tt] _?f1600x2$' symbols.txt; then
    echo "PQClean did not select the SHA3 permutation on a capable CPU" >&2
    exit 1
  fi
)
echo "pqclean_backend=aarch64"
