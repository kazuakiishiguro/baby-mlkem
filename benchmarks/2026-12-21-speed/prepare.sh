#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Prepare the recorded checkouts in a new workspace. Nothing under /tmp is assumed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if (( $# != 1 )) || [[ ! -d "$1" ]]; then
  echo 'usage: prepare.sh EMPTY_DIRECTORY' >&2
  exit 2
fi
work="$(cd "$1" && pwd)"
if [[ -n "$(ls -A "$work")" ]]; then
  echo "Choose an empty directory for the benchmark sources" >&2
  exit 2
fi

while read -r name revision url; do
  dest="$work/$name"
  git clone --quiet --depth 1 "$url" "$dest"
  if [ "$(git -C "$dest" rev-parse HEAD)" != "$revision" ]; then
    git -C "$dest" fetch --quiet --depth 1 origin "$revision"
    git -C "$dest" switch --quiet --detach "$revision"
  fi
  test "$(git -C "$dest" rev-parse HEAD)" = "$revision"
done < "$here/revisions.txt"

mkdir "$work/libcrux" "$work/reports"
cp "$here/Cargo.lock" "$work/libcrux/"
{
  printf 'export KYBER_DIR=%q\n' "$work/kyber"
  printf 'export MLKEM_NATIVE_DIR=%q\n' "$work/mlkem-native"
  printf 'export PQCLEAN_DIR=%q\n' "$work/PQClean"
  printf 'export LIBOQS_DIR=%q\n' "$work/liboqs"
  printf 'export BORINGSSL_DIR=%q\n' "$work/boringssl"
  printf 'export LIBCRUX_BENCH_DIR=%q\n' "$work/libcrux"
  printf 'export LIBJADE_DIST_ROOT=%q\n' "$work/libjade-src"
  printf 'export BOTAN_DIR=%q\n' "$work/botan-mlkem"
  printf 'export OPENSSL_DIR=%q\n' "$work/openssl"
  printf 'export BENCH_REPORT_DIR=%q\n' "$work/reports"
} > "$work/paths.sh"
printf 'Run source %q in Bash to use this workspace.\n' "$work/paths.sh"
