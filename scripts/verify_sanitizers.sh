#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and run the correctness suite under AddressSanitizer and UBSan.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
cd "$ROOT_DIR"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -std=gnu11)
"$CC" "${flags[@]}" test.c -o "$work/test_asan"
"$work/test_asan"
"$CC" "${flags[@]}" baby_mlkem_api.c test_product.c -o "$work/product_asan"
"$work/product_asan"
