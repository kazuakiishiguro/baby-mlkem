#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Link the vendored PQClean clean implementation against the product object and
# check interoperability in both directions.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
PQCLEAN_DIR="${PQCLEAN_DIR:-$ROOT_DIR/.verify-work/comparators/PQClean}"
cd "$ROOT_DIR"
if [ ! -d "$PQCLEAN_DIR/crypto_kem/ml-kem-768/clean" ]; then
  echo "PQClean checkout not found at $PQCLEAN_DIR (set PQCLEAN_DIR)" >&2
  exit 2
fi
BASE="$PQCLEAN_DIR/crypto_kem/ml-kem-768/clean"
make clean >/dev/null
make product CC="$CC" >/dev/null
$CC -O2 -std=c99 -D_POSIX_C_SOURCE=200809L -DKEM_PREFIX=PQCLEAN_MLKEM768_CLEAN \
  -I"$PQCLEAN_DIR/common" -I"$BASE" -I. \
  test_interop.c baby_mlkem768_product.o \
  "$BASE/cbd.c" "$BASE/indcpa.c" "$BASE/kem.c" "$BASE/ntt.c" "$BASE/poly.c" \
  "$BASE/polyvec.c" "$BASE/reduce.c" "$BASE/symmetric-shake.c" "$BASE/verify.c" \
  "$PQCLEAN_DIR/common/fips202.c" "$PQCLEAN_DIR/common/randombytes.c" \
  -o test_interop
./test_interop
