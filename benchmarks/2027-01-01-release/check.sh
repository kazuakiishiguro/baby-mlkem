#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# With --reproduce, compare every decision and paired statistic with the record.
# Without it, return the performance verifier's status, including any misses.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../.."
source scripts/benchmark_suites.sh
if [[ ${1:-} == --reproduce && $# == 1 ]]; then
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  code=0
  bash "$here/check.sh" > "$tmp" || code=$?
  [[ $code == 1 ]] || exit 2
  diff -u "$here/results.txt" "$tmp"
  for data in pairs concurrent; do
    python3 -B "$here/summary.py" "$here/$data.csv" > "$tmp"
    diff -u "$here/$data.txt" "$tmp"
  done
  echo "Recorded comparison results and release pairs reproduced."
  exit 0
fi
[[ $# == 0 ]] || exit 2
status=0
for profile in native avx2; do
  proof="$here/$profile-proof.log"
  object="$(awk '$2 == "baby_mlkem768_product.o" && NF == 2 {print $1}' "$proof")"
  [[ $object =~ ^[0-9a-f]{64}$ ]] || exit 2
  grep -Fxq "artifact_sha256=$object" "$proof" || exit 2
  grep -Eq "^regular cleanup=PASS .* object_sha256=$object$" "$proof" || exit 2
  for api in core checked; do
    binary=bench_productc
    options=()
    if [[ $api == checked ]]; then
      binary=bench_checkedc
      options+=(--checked)
    fi
    digest="$(awk -v file="$binary" '$2 == file && NF == 2 {print $1}' "$proof")"
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 2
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
