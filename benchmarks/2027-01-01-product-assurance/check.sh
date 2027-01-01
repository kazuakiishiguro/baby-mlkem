#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Replay every report, including individual operations that missed the gate.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../.."
source scripts/benchmark_suites.sh
# The recorded exit code of one represents nine operation misses.
# Keep --reproduce separate from the actual performance gate.
if [[ ${1:-} == --reproduce ]]; then
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  code=0
  bash "$here/check.sh" > "$tmp" || code=$?
  [[ $code == 1 ]] || exit 2
  diff -u "$here/results.txt" "$tmp"
  awk '$5 == "PASS" || $5 == "FAIL" {
         n++; ok += ($5 == "PASS"); rt += ($2 == "roundtrip" && $5 == "PASS")
       }
       END {
         if (n != 176 || ok != 167 || rt != 44) exit 2
         printf "reproduced=%d passed=%d missed=%d roundtrips_passed=%d\n", n, ok, n-ok, rt
       }' "$tmp"
  exit 0
fi
[[ $# == 0 ]] || exit 2
status=0
for profile in native avx2; do
  for api in core checked; do
    binary=bench_productc
    options=()
    if [[ $api == checked ]]; then
      binary=bench_checkedc
      options+=(--checked)
    fi
    digest="$(awk -v file="$binary" '$2 == file && NF == 2 {print $1}' "$here/$profile-proof.log")"
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 2
    object="$(awk '$2 == "baby_mlkem768_product.o" && NF == 2 {print $1}' "$here/$profile-proof.log")"
    [[ $object =~ ^[0-9a-f]{64}$ ]] || exit 2
    awk -F '\t' -v profile="$profile" -v file="$binary" -v exe="$digest" -v obj="$object" '
      $1 == profile && $2 == "regular" && $3 == file {
        n++
        if ($10 != obj || $11 != exe) exit 2
      }
      END {if (n != 1) exit 2}
    ' "$here/coverage.tsv" || exit 2
    echo "profile=$profile api=$api sha256=$digest"
    python3 -B scripts/verify_goal_speed_report.py "$here/$profile-$api.log" \
      --expected-suites "$DEFAULT_BENCH_SUITES" --expected-profile "$profile" \
      --expected-local-sha256 "$digest" --min-runs 20 --min-warmups 4 "${options[@]}" || {
      code=$?
      if (( code != 1 )); then exit "$code"; fi
      status=1
    }
  done
  diff -u <(grep ' competitor_binary_sha256=' "$here/$profile-core.log") \
          <(grep ' competitor_binary_sha256=' "$here/$profile-checked.log") || exit 2
done
exit "$status"
