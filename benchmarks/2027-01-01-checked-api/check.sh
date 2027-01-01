#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Replay every report, including individual operations that missed the gate.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../.."
source scripts/benchmark_suites.sh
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
