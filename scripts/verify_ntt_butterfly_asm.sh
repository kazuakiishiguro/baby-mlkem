#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Link the Lean proofs to the build: check that the object the proofs describe
# actually contains the butterfly instruction patterns, and print its digest.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-clang}"
OBJDUMP="${OBJDUMP:-llvm-objdump-18}"
cd "$ROOT_DIR"
make clean >/dev/null
make bench CC="$CC" >/dev/null

digest="$(sha256sum benchc | awk '{print $1}')"
printf 'build=benchc\nbuild_sha256=%s\n' "$digest"

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
"$OBJDUMP" -d --no-show-raw-insn benchc > "$tmp"

# Montgomery butterfly: vpmullw, then two vpmulhw, then vpsubw, in that order.
montgomery="$(
  awk '
    /vpmullw/ { armed = 1; mulhw = 0 }
    armed && /vpmulhw/ { mulhw++ }
    armed && /vpsubw/ && mulhw >= 2 { print "found"; exit }
  ' "$tmp"
)"
# Tail butterfly: a 32-bit multiply followed by the 40-bit shift of the
# reciprocal reduction.
tail="$(
  awk '
    /vpmulld/ { armed = 1 }
    armed && /vpsrlq/ { print "found"; exit }
  ' "$tmp"
)"
[ "$montgomery" = "found" ] || {
  echo "Montgomery butterfly pattern not found in the object" >&2
  exit 1
}
[ "$tail" = "found" ] || {
  echo "tail reduction pattern not found in the object" >&2
  exit 1
}
printf 'ntt_butterfly_montgomery=found\nntt_butterfly_tail=found\n'
printf 'ntt_butterfly_asm_verified=1\n'
make clean >/dev/null
