#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the libFuzzer harness for decapsulation for a number of seconds.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
SECONDS_TO_RUN="${1:-60}"
cd "$ROOT_DIR"
LIBSTDCPP_DIR="$(dirname "$(gcc -print-file-name=libstdc++.so 2>/dev/null || echo /usr/lib)")"
$CC -O1 -g -fsanitize=fuzzer,address,undefined -std=gnu11 -I. \
  -L"$LIBSTDCPP_DIR" fuzz_decaps.c -o fuzz_decaps
./fuzz_decaps -max_total_time="$SECONDS_TO_RUN" -rss_limit_mb=2048 -print_final_stats=1
rm -f fuzz_decaps
