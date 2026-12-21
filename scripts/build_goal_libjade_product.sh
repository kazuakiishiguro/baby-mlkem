#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT_DIR/scripts/goal_speed_profile.sh"
PROFILE="${PROFILE:-${1:-native}}"
OUTPUT="${OUTPUT:-${2:-/tmp/baby-mlkem-libjade-${PROFILE}-product.o}}"
source "$ROOT_DIR/scripts/libjade_defaults.sh"
UPDATE_REPOS="${UPDATE_REPOS:-0}"
C_COMPILER="${C_COMPILER:-clang}"
REQUIRED_SYMBOLS="goal_mlkem768_keypair_derand goal_mlkem768_encaps_derand goal_mlkem768_decaps"

case "$PROFILE" in
  native|avx2) ;;
  *)
    echo "unsupported goal size profile: $PROFILE (expected native|avx2)" >&2
    exit 2
    ;;
esac
if [[ "$OUTPUT" != /* ]]; then
  OUTPUT="$ROOT_DIR/$OUTPUT"
fi
if [ "$UPDATE_REPOS" != "0" ] && [ "$UPDATE_REPOS" != "1" ]; then
  echo "UPDATE_REPOS must be 0 or 1" >&2
  exit 2
fi
if [ "$(uname -m)" != "x86_64" ]; then
  echo "normalized libjade AVX2 product currently requires x86_64" >&2
  exit 2
fi
for tool in "$C_COMPILER" awk cmp git ld nm objcopy objdump readelf rg \
    sha256sum sort; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required tool not found: $tool" >&2
    exit 2
  fi
done

libjade_cflags_override="${LIBJADE_HARNESS_CFLAGS:-}"
goal_speed_configure_profile "$PROFILE" "$C_COMPILER"
if [ -n "$libjade_cflags_override" ]; then
  LIBJADE_HARNESS_CFLAGS="$libjade_cflags_override"
fi

validate_native_flags() {
  local flags="$1"
  local token
  local -a flag_array

  read -r -a flag_array <<< "$flags"
  if [[ " $flags " != *" -march=native "* ]]; then
    echo "native libjade flags are missing -march=native" >&2
    return 2
  fi
  for token in "${flag_array[@]}"; do
    if [[ "$token" == -march=* ]] && [ "$token" != "-march=native" ]; then
      echo "native libjade flags contain conflicting architecture flag: $token" >&2
      return 2
    fi
  done
}

validate_avx2_flags() {
  local flags="$1"
  local token
  local -a flag_array

  read -r -a flag_array <<< "$flags"
  for token in -march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f; do
    if [[ " $flags " != *" $token "* ]]; then
      echo "AVX2-only libjade flags are missing $token" >&2
      return 2
    fi
  done
  if [[ " $flags " == *" -march=native "* ]]; then
    echo "AVX2-only libjade flags contain forbidden -march=native" >&2
    return 2
  fi
  for token in "${flag_array[@]}"; do
    if [[ "$token" == -mavx512* ]]; then
      echo "AVX2-only libjade flags explicitly enable AVX512: $token" >&2
      return 2
    fi
  done
}

case "$PROFILE" in
  native) validate_native_flags "$LIBJADE_HARNESS_CFLAGS" ;;
  avx2) validate_avx2_flags "$LIBJADE_HARNESS_CFLAGS" ;;
esac

work_dir="$(mktemp -d /tmp/baby-mlkem-libjade-product.XXXXXX)"
cleanup() {
  rm -rf "$work_dir"
}
trap cleanup EXIT

latest_release_tag=unchecked
latest_release_audit=skipped
source_commit=unchecked
source_origin=local-pinned-release
source_kem_dir="$LIBJADE_KEM_DIR"
source_header_dir="$LIBJADE_HEADER_DIR"
source_jazz="$LIBJADE_DIST_ROOT/$LIBJADE_JAZZ_PATH"

checkout_source() {
  local checkout="$work_dir/libjade-src"

  git init --quiet "$checkout"
  if ! git -C "$checkout" fetch --quiet --depth=1 --no-tags "$LIBJADE_REPO_URL" "$LIBJADE_RELEASE_TAG"; then
    echo "failed to fetch libjade comparator commit: $LIBJADE_RELEASE_TAG" >&2
    exit 2
  fi
  git -C "$checkout" checkout --quiet --detach FETCH_HEAD
  source_commit="$(git -C "$checkout" rev-parse HEAD)"
  source_kem_dir="$checkout/asm/mlkem/avx2"
  source_header_dir="$checkout/src/include"
  source_jazz="$checkout/$LIBJADE_JAZZ_PATH"
  source_origin=git-checkout
}

if [ "$UPDATE_REPOS" = "1" ]; then
  # The pin is a commit. A tag name cannot establish the revision of HEAD.
  latest_release_tag="$(git ls-remote --exit-code "$LIBJADE_REPO_URL" HEAD |
    awk '$2 == "HEAD" {print $1}')"
  if ! [[ "$latest_release_tag" =~ ^[0-9a-f]{40}$ ]] ||
      [ "$latest_release_tag" != "$LIBJADE_RELEASE_TAG" ]; then
    echo "libjade pin differs from upstream HEAD: pin=$LIBJADE_RELEASE_TAG HEAD=$latest_release_tag" >&2
    exit 2
  fi
  # Reuse a matching checkout without fetching again. Verify all three file
  # hashes below for both local and fresh sources.
  if [ -f "$source_kem_dir/$LIBJADE_ASSEMBLY_NAME" ] &&
      [ -f "$source_header_dir/mlkem768.h" ] && [ -f "$source_jazz" ] &&
      [ "$(git -C "$LIBJADE_DIST_ROOT" rev-parse HEAD 2>/dev/null)" = "$latest_release_tag" ]; then
    source_commit="$latest_release_tag"
    source_origin=local-verified-head
  else
    checkout_source
  fi
  latest_release_audit=pass
  comparator_update=pass
elif [ ! -f "$LIBJADE_KEM_DIR/$LIBJADE_ASSEMBLY_NAME" ]; then
  comparator_update=downloaded-pinned
  checkout_source
else
  comparator_update=skipped
fi

assembly="$source_kem_dir/$LIBJADE_ASSEMBLY_NAME"
header="$source_header_dir/mlkem768.h"
jazz="$source_jazz"
for source_file in "$assembly" "$header" "$jazz"; do
  if [ ! -f "$source_file" ]; then
    echo "libjade release source not found: $source_file" >&2
    exit 2
  fi
done

verify_sha256() {
  local file="$1"
  local expected="$2"
  local label="$3"
  local actual

  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "invalid expected $label SHA-256: $expected" >&2
    exit 2
  fi
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "$label SHA-256 mismatch: expected=$expected actual=$actual" >&2
    exit 2
  fi
}

verify_sha256 "$assembly" "$LIBJADE_EXPECTED_ASSEMBLY_SHA256" assembly
verify_sha256 "$header" "$LIBJADE_EXPECTED_HEADER_SHA256" header
verify_sha256 "$jazz" "$LIBJADE_EXPECTED_JAZZ_SHA256" jazz

expect_marker_once() {
  local marker="$1"
  local count

  count="$(awk -v target="$marker" '$0 == target { count++ } END { print count + 0 }' \
    "$assembly")"
  if [ "$count" -ne 1 ]; then
    echo "expected one libjade assembly marker, found $count: $marker" >&2
    exit 2
  fi
}

expect_marker_once $'\t.text'
for entry in jade_kem_mlkem_mlkem768_amd64_avx2_keypair_derand \
    jade_kem_mlkem_mlkem768_amd64_avx2_enc_derand \
    jade_kem_mlkem_mlkem768_amd64_avx2_dec; do
  expect_marker_once "$entry:"
done
random_call_count="$(awk '
  $1 == "call" && $2 == "__jasmin_syscall_randombytes__" { count++ }
  END { print count + 0 }
' "$assembly")"
if [ "$random_call_count" -ne 0 ]; then
  echo "unexpected libjade random-wrapper calls in a derand-only source: $random_call_count" >&2
  exit 2
fi
constant_reference_count="$(awk '
  BEGIN {
    allowed["leaq"] = 1
    allowed["movq"] = 1
    allowed["vbroadcasti128"] = 1
    allowed["vmovdqu"] = 1
    allowed["vpbroadcastb"] = 1
    allowed["vpbroadcastd"] = 1
    allowed["vpbroadcastq"] = 1
    allowed["vpbroadcastw"] = 1
  }
  /^[[:space:]]*\.data[[:space:]]*$/ { in_data = 1 }
  !in_data && /glob_data/ {
    line = $0
    sub(/^[[:space:]]+/, "", line)
    split(line, fields, /[[:space:]]+/)
    if (!(fields[1] in allowed) ||
        $0 ~ /,[[:space:]]*glob_data/ || $0 !~ /,/) {
      print "possible write to libjade constant pool: " NR ":" $0 > "/dev/stderr"
      bad = 1
    }
    count++
  }
  END {
    if (bad || count == 0) exit 2
    print count
  }
' "$assembly")"

split_assembly="$work_dir/kyber_kyber768_avx2.split.s"
awk '
  /^[[:space:]]*\.text[[:space:]]*$/ {
    print "\t.section\t.text.libjade_dec,\"ax\",@progbits"
    next
  }
  $0 == "jade_kem_mlkem_mlkem768_amd64_avx2_keypair_derand:" {
    print "\t.section\t.text.libjade_keypair_derand,\"ax\",@progbits"
  }
  $0 == "jade_kem_mlkem_mlkem768_amd64_avx2_enc_derand:" {
    print "\t.section\t.text.libjade_enc_derand,\"ax\",@progbits"
  }
  $0 == "jade_kem_mlkem_mlkem768_amd64_avx2_dec:" {
    print "\t.section\t.text.libjade_core,\"ax\",@progbits"
  }
  /^[[:space:]]*\.data[[:space:]]*$/ {
    print "\t.section\t.rodata.libjade,\"a\",@progbits"
    next
  }
  { print }
  END { print "\t.section\t.note.GNU-stack,\"\",@progbits" }
' "$assembly" > "$split_assembly"

awk '
  !/^[[:space:]]*\.text[[:space:]]*$/ &&
  !/^[[:space:]]*\.data[[:space:]]*$/
' "$assembly" \
  > "$work_dir/original-nonsection.txt"
awk '
  !/^[[:space:]]*\.section[[:space:]]+\.text\.libjade_/ &&
  !/^[[:space:]]*\.section[[:space:]]+\.rodata\.libjade/ &&
  !/^[[:space:]]*\.section[[:space:]]+\.note\.GNU-stack/
' "$split_assembly" > "$work_dir/split-nonsection.txt"
if ! cmp -s "$work_dir/original-nonsection.txt" \
    "$work_dir/split-nonsection.txt"; then
  echo "libjade section normalization changed non-section assembly lines" >&2
  exit 2
fi

read -r -a libjade_cflags_arr <<< "$LIBJADE_HARNESS_CFLAGS"
normalization_cflags="-ffunction-sections -fdata-sections -fno-stack-protector"
normalization_cflags+=" -fno-unwind-tables -fno-asynchronous-unwind-tables"
normalization_cflags+=" -Wa,--noexecstack"
read -r -a normalization_cflags_arr <<< "$normalization_cflags"

"$C_COMPILER" -c "$split_assembly" -o "$work_dir/libjade.o"
"$C_COMPILER" "${libjade_cflags_arr[@]}" \
  "${normalization_cflags_arr[@]}" -std=c11 \
  -I"$ROOT_DIR/scripts" -I"$source_header_dir" \
  -c "$ROOT_DIR/scripts/goal_size_libjade_mlkem_adapter.c" \
  -o "$work_dir/adapter.o"

"$C_COMPILER" -r -nostdlib "$work_dir/adapter.o" "$work_dir/libjade.o" \
  -o "$work_dir/product-raw.o" \
  -Wl,--gc-sections \
  -Wl,--undefined=goal_mlkem768_keypair_derand \
  -Wl,--undefined=goal_mlkem768_encaps_derand \
  -Wl,--undefined=goal_mlkem768_decaps

if readelf -SW "$work_dir/product-raw.o" |
    rg -n '\.text\.libjade_(enc|keypair)_random'; then
  echo "libjade product retained a randomized wrapper section" >&2
  exit 2
fi
if readelf -Wr "$work_dir/product-raw.o" |
    rg -ni '__jasmin_syscall_randombytes__|getrandom|getentropy|urandom'; then
  echo "reachable libjade product code depends on an entropy source" >&2
  exit 2
fi

objcopy --strip-debug \
  --strip-symbol=__jasmin_syscall_randombytes__ \
  --keep-global-symbol=goal_mlkem768_keypair_derand \
  --keep-global-symbol=goal_mlkem768_encaps_derand \
  --keep-global-symbol=goal_mlkem768_decaps \
  --remove-section=.comment \
  --remove-section=.note.gnu.build-id \
  --remove-section=.llvm_addrsig \
  "$work_dir/product-raw.o" "$work_dir/product.o"

nm -g --defined-only "$work_dir/product.o" |
  awk 'NF { print $NF }' | sort > "$work_dir/actual-api.txt"
printf '%s\n' $REQUIRED_SYMBOLS | sort > "$work_dir/expected-api.txt"
if ! cmp -s "$work_dir/actual-api.txt" "$work_dir/expected-api.txt"; then
  echo "libjade product does not export exactly the three goal APIs" >&2
  cat "$work_dir/actual-api.txt" >&2
  exit 2
fi
api_count=3
undefined_symbol_count="$(nm -u "$work_dir/product.o" |
  awk 'NF { count++ } END { print count + 0 }')"
if [ "$undefined_symbol_count" -ne 0 ]; then
  nm -u "$work_dir/product.o" >&2
  echo "libjade product retained undefined symbols" >&2
  exit 2
fi
if nm -a "$work_dir/product.o" |
    rg -ni '__jasmin_syscall_randombytes__|jade_kem_(mlkem_mlkem768|kyber_kyber768)_amd64_avx2_(enc|keypair)$'; then
  echo "libjade product retained a randomized API or entropy symbol" >&2
  exit 2
fi
if nm -a "$work_dir/product.o" |
    rg -ni '(public_key|matrix|hash|secret_key)[[:alnum:]_]*cache|once_cell|lazy_static'; then
  echo "libjade product retained persistent cache metadata" >&2
  exit 2
fi
if readelf -SW "$work_dir/product.o" |
    rg -n '\.note\.GNU-stack.* X '; then
  echo "libjade product requests an executable stack" >&2
  exit 2
fi
if ! readelf -SW "$work_dir/product.o" |
    rg -n '\.rodata\.libjade.* A ' >/dev/null; then
  echo "libjade constant pool is not allocated read-only data" >&2
  exit 2
fi
if readelf -SW "$work_dir/product.o" |
    rg -n '\.rodata\.libjade.* W'; then
  echo "libjade constant pool remained writable" >&2
  exit 2
fi

objdump -d "$work_dir/product.o" > "$work_dir/disassembly.txt"
if rg -n '%zmm|%k[0-7]' "$work_dir/disassembly.txt" >/dev/null; then
  echo "AVX512 code detected in fixed-AVX2 libjade product" >&2
  exit 2
fi
if ! rg -n '%ymm' "$work_dir/disassembly.txt" >/dev/null; then
  echo "AVX2 evidence missing from libjade AVX2 product" >&2
  exit 2
fi

"$C_COMPILER" -O2 -std=c11 -I"$ROOT_DIR/scripts" \
  "$ROOT_DIR/scripts/goal_size_adapter_test.c" "$work_dir/product.o" \
  -Wl,-z,noexecstack -o "$work_dir/product_test"
"$work_dir/product_test"
if ! readelf -W -l "$work_dir/product_test" |
    awk '$1 == "GNU_STACK" && $0 !~ /E/ { found = 1 } END { exit !found }'; then
  echo "linked libjade smoke test has an executable stack" >&2
  exit 2
fi

mkdir -p "$(dirname "$OUTPUT")"
cp "$work_dir/product.o" "$OUTPUT"

printf "profile=%s\n" "$PROFILE"
printf "compiler=%s\n" "$C_COMPILER"
printf "compiler_version=%s\n" "$("$C_COMPILER" --version | sed -n '1p')"
printf "libjade_semantics=FIPS-203-ML-KEM-768\n"
printf "libjade_fixed_isa=avx2-bmi2-popcnt\n"
printf "libjade_repo_url=%s\n" "$LIBJADE_REPO_URL"
printf "libjade_release_tag=%s\n" "$LIBJADE_RELEASE_TAG"
printf "libjade_dist_url=%s\n" "$LIBJADE_DIST_URL"
printf "libjade_source_origin=%s\n" "$source_origin"
printf "libjade_source_commit=%s\n" "$source_commit"
printf "libjade_assembly_sha256=%s\n" "$LIBJADE_EXPECTED_ASSEMBLY_SHA256"
printf "libjade_header_sha256=%s\n" "$LIBJADE_EXPECTED_HEADER_SHA256"
printf "libjade_jazz_sha256=%s\n" "$LIBJADE_EXPECTED_JAZZ_SHA256"
printf "libjade_archive_sha256=not-downloaded\n"
printf "comparator_update=%s\n" "$comparator_update"
printf "latest_release_tag=%s\n" "$latest_release_tag"
printf "latest_release_audit=%s\n" "$latest_release_audit"
printf "libjade_adapter_cflags=%s\n" "$LIBJADE_HARNESS_CFLAGS"
printf "normalization_cflags=%s\n" "$normalization_cflags"
printf "assembly_random_call_count=%s\n" "$random_call_count"
printf "assembly_constant_reference_count=%s\n" "$constant_reference_count"
printf "assembly_nonsection_identity_audit=pass\n"
printf "constant_direct_store_audit=pass\n"
printf "constant_rodata_audit=pass\n"
printf "random_wrapper_gc_audit=pass\n"
printf "api_count=%s\n" "$api_count"
printf "undefined_symbol_count=%s\n" "$undefined_symbol_count"
printf "cache_audit=pass\n"
printf "reachable_entropy_audit=pass\n"
printf "noexec_stack_audit=pass\n"
printf "avx2_evidence_audit=pass\n"
printf "avx512_audit=pass\n"
printf "correctness_smoke=pass\n"
REQUIRED_SYMBOLS="$REQUIRED_SYMBOLS" \
  "$ROOT_DIR/scripts/measure_elf_footprint.sh" "$OUTPUT"
