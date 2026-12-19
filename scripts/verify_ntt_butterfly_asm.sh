#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Capture opcode evidence for the product and the separate 32-bit benchmark.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
OBJDUMP="${OBJDUMP:-llvm-objdump-18}"
AVX2_FLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"

evidence="${ASM_EVIDENCE_DIR:-$(mktemp -d /tmp/baby-mlkem-asm.XXXXXXXX)}"
mkdir -p "$evidence"
evidence="$(cd "$evidence" && pwd)"
printf 'asm_evidence_dir=%s\n' "$evidence"

cd "$ROOT_DIR"
python3 -B scripts/test_ntt_butterfly_asm.py

# Isolate this profile from existing builds. Make does not track flag changes.
build="$(mktemp -d /tmp/baby-mlkem-build.XXXXXXXX)"
trap 'rm -rf "$build"' EXIT
mkdir "$build/scripts"
cp -p Makefile *.c *.h *.S "$build/"
cp -p scripts/generate_ntt_constants.c "$build/scripts/"
cd "$build"

"$CC" --version > "$evidence/build.log"
grep -qi 'clang version' "$evidence/build.log" || {
  echo "The AVX2 product check requires Clang" >&2
  exit 2
}
"$OBJDUMP" --version >> "$evidence/build.log"
printf 'arch_cflags=%s\n' "$AVX2_FLAGS" >> "$evidence/build.log"
make product bench-ntt CC="$CC" ARCH_CFLAGS="$AVX2_FLAGS" >> "$evidence/build.log"
sha256sum baby_mlkem768_product.o bench_nttc | tee "$evidence/SHA256SUMS"

disassemble() {
  "$OBJDUMP" -d --no-show-raw-insn --x86-asm-syntax=att \
    --disassemble-symbols="$2" "$1" > "$evidence/$1.asm"
}
disassemble baby_mlkem768_product.o ntt_mont_lazy_avx2
disassemble bench_nttc ntt_tail_avx2
python3 -B "$ROOT_DIR/scripts/check_ntt_butterfly_asm.py" \
  "$evidence/baby_mlkem768_product.o.asm" "$evidence/bench_nttc.asm" \
  | tee "$evidence/matches.txt"
printf 'ntt_butterfly_asm_verified=1\n'
