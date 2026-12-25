#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the same cache-disabled product as the x86 cross-path corpus.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -m)" in
  arm64|aarch64) ;;
  *) echo "Run on an AArch64 machine." >&2; exit 2 ;;
esac
if [[ $# -gt 1 || ! ${1:-all} =~ ^(all|scalar|neon|native)$ ]]; then
  echo "usage: $0 [all|scalar|neon|native]" >&2
  exit 2
fi
export CC=${CC:-clang}
"$CC" --version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for profile in scalar neon native; do
  [[ ${1:-all} == all || $1 == "$profile" ]] || continue
  case "$profile" in
    scalar) flags=(-march=armv8-a -DMLKEM_DISABLE_NEON) ;;
    neon)   flags=(-march=armv8-a) ;;
    native) flags=(-mcpu=native) ;;
  esac
  "$CC" "${flags[@]}" -D_GNU_SOURCE -DBABY_MLKEM_DISABLE_INTERNAL_CACHES \
    -dM -E baby_mlkem_api.c > "$work/macros"
  neon=0
  sha3=0
  if grep -q '^#define MLKEM_HAVE_NEON ' "$work/macros"; then neon=1; fi
  if grep -q '^#define MLKEM_HAVE_ARM_SHA3 ' "$work/macros"; then sha3=1; fi
  echo "arm64_profile=$profile compiler=$CC neon=$neon sha3=$sha3"
  case "$profile:$neon:$sha3" in
    scalar:0:0|neon:1:0|native:1:0|native:1:1) ;;
    *) echo "Unexpected ARM64 backend" >&2; exit 1 ;;
  esac
  make -s clean CC="$CC"
  make -s -j3 test test-product bench_productc CC="$CC" ARCH_CFLAGS="${flags[*]}"
  ./bench_productc --emit-corpus > "$work/$profile.bin"
  python3 - "$work/$profile.bin" <<'PY'
import hashlib
import pathlib
import sys

corpus = pathlib.Path(sys.argv[1]).read_bytes()
digest = hashlib.sha256(corpus).hexdigest()
print(f"arm64_corpus_bytes={len(corpus)} sha256={digest}")
if len(corpus) != 381228 or digest != "e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67":
    sys.exit("ARM64 product corpus differs from the cross-path reference")
PY
  if [[ $profile == native ]]; then
    python3 -B scripts/check_neon_helpers.py
    python3 -B scripts/check_neon_sha3.py
  fi
done
if [[ ${1:-all} == all ]]; then
  cmp "$work/scalar.bin" "$work/neon.bin"
  cmp "$work/scalar.bin" "$work/native.bin"
fi
