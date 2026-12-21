#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Deterministic ML-KEM-768 on serialized keys via the public wolfCrypt API.
# WOLFSSL_ARCHIVE supplies a local codeload tarball. UPDATE_REPOS=1 requires
# the selected digest-pinned tag to equal the latest official stable release.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT_DIR/scripts/bench_pair_order.sh"
ITERS="${1:-2000}"
UPDATE_REPOS="${UPDATE_REPOS:-0}"
PIN_CPU="${PIN_CPU:-}"
BENCH_ISA_PROFILE="${BENCH_ISA_PROFILE:-native}"
C_COMPILER="${C_COMPILER:-clang}"
WOLFSSL_CC="${WOLFSSL_CC:-gcc}"
WOLFSSL_BUILD_JOBS="${WOLFSSL_BUILD_JOBS:-${BUILD_JOBS:-8}}"
WOLFSSL_TAG="${WOLFSSL_TAG:-v5.9.6-stable}"
SKIP_LOCAL_BUILD="${SKIP_LOCAL_BUILD:-0}"
CLEAN_LOCAL_BUILD_ARTIFACTS="${CLEAN_LOCAL_BUILD_ARTIFACTS:-1}"
LOCAL_BENCH_BIN="${LOCAL_BENCH_BIN:-$ROOT_DIR/bench_productc}"
LOCAL_ROUNDTRIP_METRIC="${LOCAL_ROUNDTRIP_METRIC:-mlkem_roundtrip_core_ns_per_op}"
BENCH_LOCK_FILE="${BENCH_LOCK_FILE:-$ROOT_DIR/.bench-compare.lock}"

fail() { echo "$*" >&2; exit 2; }
for name in UPDATE_REPOS SKIP_LOCAL_BUILD CLEAN_LOCAL_BUILD_ARTIFACTS; do
  [[ "${!name}" =~ ^[01]$ ]] || fail "$name must be 0 or 1"
done
[[ "$ITERS" =~ ^[1-9][0-9]*$ ]] || fail "invalid iteration count: $ITERS"
[[ "$WOLFSSL_BUILD_JOBS" =~ ^[1-9][0-9]*$ ]] || fail "invalid WOLFSSL_BUILD_JOBS"
case "$WOLFSSL_TAG" in
  v5.9.6-stable) digest=e22c032dd03c637f27907b56284d5f17cd3d811ec149fe25cefc6909179a56a2 ;;
  v5.9.4-stable) digest=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57 ;;
  *) fail "no verified wolfSSL source digest for $WOLFSSL_TAG" ;;
esac
case "$BENCH_ISA_PROFILE" in
  native) arch=(-march=native) ;;
  avx2) arch=(-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f) ;;
  *) fail "unsupported benchmark ISA profile: $BENCH_ISA_PROFILE" ;;
esac
flags=(-O3 "${arch[@]}" -fomit-frame-pointer)
# Compiler flags alone do not disable wolfCrypt's runtime assembly dispatch.
if [ "$BENCH_ISA_PROFILE" = avx2 ]; then
  flags+=(-DNO_AVX512_SUPPORT)
fi
RUNNER=()
if [ -n "$PIN_CPU" ]; then RUNNER=(taskset -c "$PIN_CPU"); fi
WORK_DIR="$(mktemp -d /tmp/baby-mlkem-wolfssl.XXXXXXXX)"
LOCAL_BUILD_DONE=0
cleanup() {
  rm -rf "$WORK_DIR"
  if [ "$CLEAN_LOCAL_BUILD_ARTIFACTS" = 1 ] && [ "$LOCAL_BUILD_DONE" = 1 ]; then
    make -C "$ROOT_DIR" clean CC="$C_COMPILER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
if command -v flock >/dev/null; then
  exec 9>"$BENCH_LOCK_FILE"
  flock 9
fi

echo "[1/4] Verifying wolfSSL source"
url="https://codeload.github.com/wolfSSL/wolfssl/tar.gz/refs/tags/$WOLFSSL_TAG"
download=(curl -fsSL --proto '=https' --retry 2 --max-time 120)
if [ "$UPDATE_REPOS" = 1 ]; then
  latest="$("${download[@]}" https://api.github.com/repos/wolfSSL/wolfssl/releases/latest |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])')"
  [ "$latest" = "$WOLFSSL_TAG" ] ||
    fail "wolfSSL latest release $latest differs from selected $WOLFSSL_TAG"
  echo "wolfssl_latest_verified=$latest"
fi
archive="$WORK_DIR/source.tar.gz"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/baby-mlkem/wolfssl-$WOLFSSL_TAG.tar.gz"
if [ -n "${WOLFSSL_ARCHIVE:-}" ]; then
  cp -- "$WOLFSSL_ARCHIVE" "$archive"
elif [ -f "$cache" ]; then
  cp -- "$cache" "$archive"
else
  "${download[@]}" -o "$archive" "$url"
fi
[[ "$(sha256sum "$archive" | cut -d' ' -f1)" = "$digest" ]] ||
  fail "wolfSSL archive SHA-256 mismatch for $WOLFSSL_TAG"
if [ -z "${WOLFSSL_ARCHIVE:-}" ] && [ ! -f "$cache" ]; then
  mkdir -p "$(dirname "$cache")"
  cp "$archive" "$cache"
fi
echo "wolfssl_source_url=$url"
echo "wolfssl_source_sha256=$digest"
echo "wolfssl_release_tag=$WOLFSSL_TAG"
echo "update_repos=$UPDATE_REPOS"
src="$WORK_DIR/src"
mkdir "$src"
tar -xzf "$archive" --strip-components=1 -C "$src"

echo "[2/4] Building wolfCrypt and checking ML-KEM-768"
configure=(--enable-cryptonly --enable-mlkem --enable-intelasm --enable-static
           --disable-shared --disable-examples --disable-crypttests)
echo "wolfssl_compiler=$("$WOLFSSL_CC" --version | sed -n '1p')"
echo "wolfssl_cflags=${flags[*]}"
echo "wolfssl_configure=${configure[*]}"
echo "wolfssl_product_profile=$BENCH_ISA_PROFILE"
echo "wolfssl_key_policy=fresh-wire-keys-per-operation"
(
  cd "$src" &&
  ./autogen.sh &&
  CC="$WOLFSSL_CC" CFLAGS="${flags[*]}" CCASFLAGS="${flags[*]}" \
    ./configure "${configure[@]}" &&
  make -j"$WOLFSSL_BUILD_JOBS" src/libwolfssl.la
) >"$WORK_DIR/build.log" 2>&1 || {
  tail -60 "$WORK_DIR/build.log" >&2
  fail "wolfSSL build failed"
}

cc=("$WOLFSSL_CC" -std=gnu11 "${flags[@]}" -I"$src" -I"$ROOT_DIR/scripts" -I"$ROOT_DIR")
libs=("$src/src/.libs/libwolfssl.a" -pthread -lm -Wl,-z,noexecstack)
adapter="$ROOT_DIR/scripts/goal_size_wolfssl_adapter.c"
asm=avx2
macros="$("${cc[@]}" -dM -E -x c /dev/null)"
if [[ "$macros" == *'__AVX512F__'* && "$macros" == *'__AVX512BW__'* ]]; then
  asm=avx512
fi
wrap=()
for op in keygen encapsulate decapsulate; do
  wrap+=("-Wl,--wrap=mlkem_${op}_$asm")
done
"${cc[@]}" -Dmain=check_roundtrip -c "$ROOT_DIR/scripts/goal_size_adapter_test.c" \
  -o "$WORK_DIR/check.o"
"${cc[@]}" -DWOLFSSL_ASM="$asm" "$adapter" "$ROOT_DIR/scripts/test_wolfssl.c" \
  "$WORK_DIR/check.o" "${wrap[@]}" "${libs[@]}" -o "$WORK_DIR/smoke"
"${RUNNER[@]}" "$WORK_DIR/smoke"
echo "wolfssl_assembly_dispatch=$asm"

WOLFSSL_BIN="$WORK_DIR/wolfssl_bench"
"${cc[@]}" -Dmain=wolfssl_harness '-DGOAL_BENCH_METRIC_PREFIX="wolfssl_"' \
  -c "$ROOT_DIR/scripts/goal_size_adapter_bench.c" -o "$WORK_DIR/bench.o"
"${cc[@]}" "$adapter" "$WORK_DIR/bench.o" "${libs[@]}" -o "$WOLFSSL_BIN"
if [ "$BENCH_ISA_PROFILE" = avx2 ]; then
  # A 0x62 instruction prefix in x86-64 code indicates EVEX encoding.
  objdump -d "$WOLFSSL_BIN" > "$WORK_DIR/asm"
  if grep -Eq '^[[:space:]]*[[:xdigit:]]+:[[:space:]]+62 ' "$WORK_DIR/asm"; then
    fail "AVX2-only wolfSSL benchmark contains an EVEX instruction"
  fi
  echo "wolfssl_avx512_audit=pass"
fi
echo "wolfssl_benchmark_sha256=$(sha256sum "$WOLFSSL_BIN" | cut -d' ' -f1)"

echo "[3/4] Preparing local benchmark"
echo "pin_cpu=${PIN_CPU:-<unset>}"
echo "c_compiler=$C_COMPILER"
echo "local_roundtrip_metric=$LOCAL_ROUNDTRIP_METRIC"
if [ "$SKIP_LOCAL_BUILD" = 0 ]; then
  make -C "$ROOT_DIR" clean CC="$C_COMPILER" >/dev/null
  make -C "$ROOT_DIR" bench-product CC="$C_COMPILER" ARCH_CFLAGS="${arch[*]}" >/dev/null
  LOCAL_BUILD_DONE=1
fi
[ -x "$LOCAL_BENCH_BIN" ] || fail "missing executable: $LOCAL_BENCH_BIN"
bench_pair_capture "$LOCAL_BENCH_BIN" "$WOLFSSL_BIN" "$ITERS" "$WORK_DIR"

echo "[4/4] Results"
echo "--- local (baby-mlkem) ---"
echo "$BENCH_LOCAL_OUT"
echo "--- wolfSSL ML-KEM-768 ---"
echo "$BENCH_COMPETITOR_OUT"
local_rt="$(awk -F= -v metric="$LOCAL_ROUNDTRIP_METRIC" '$1 == metric {print $2}' <<< "$BENCH_LOCAL_OUT")"
wolf_rt="$(awk -F= '$1 == "wolfssl_roundtrip_ns_per_op" {print $2}' <<< "$BENCH_COMPETITOR_OUT")"
awk -v a="$local_rt" -v b="$wolf_rt" 'BEGIN {
  if (a <= 0 || b <= 0) exit 1
  printf("local_vs_wolfssl_speedup=%.3fx\n", b/a)
}'
