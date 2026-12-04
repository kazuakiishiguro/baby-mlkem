#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the product object the way the artifact is built (internal caches off)
# and run the concurrent smoke test against it.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
CFLAGS="${CFLAGS:--O2 -std=c11}"
cd "$ROOT_DIR"
make clean >/dev/null
make product CC="$CC" EXTRA_CFLAGS="-DMLKEM_THREAD_SAFE" >/dev/null
$CC $CFLAGS -pthread -I. test_threads.c baby_mlkem768_product.o -o test_threads
./test_threads
