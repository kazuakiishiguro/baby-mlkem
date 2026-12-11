#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Timing tests for decapsulation (dudect-style Welch t-test).
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
cd "$ROOT_DIR"
make clean >/dev/null
make product CC="$CC" >/dev/null
$CC -O2 -std=c11 -lm -I. test_timing.c baby_mlkem768_product.o -o test_timing
./test_timing
