#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and run the correctness suite under AddressSanitizer and UBSan.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
cd "$ROOT_DIR"
$CC -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -std=gnu11 test.c -o test_asan
./test_asan
rm -f test_asan
