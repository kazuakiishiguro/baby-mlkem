#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the same three revisions used by the archived x86 comparison.
set -euo pipefail
cd "$(dirname "$0")/.."
sources=.verify-work/arm-sources
revisions=benchmarks/2026-12-21-speed/revisions.txt
mkdir -p "$sources"
tmp=$(mktemp -d "$sources/.fetch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

for name in mlkem-native PQClean liboqs; do
  read -r sha url < <(awk -v name="$name" '$1 == name { print $2, $3 }' "$revisions")
  [[ "$sha" =~ ^[a-f0-9]{40}$ && "$url" == https://github.com/* ]] || exit 1
  dest="$sources/$name"
  if [[ ! -e "$dest" && ! -L "$dest" ]]; then
    echo "Fetching $name $sha"
    git init -q "$tmp/$name"
    git -C "$tmp/$name" fetch -q --depth=1 "$url" "$sha"
    git -C "$tmp/$name" checkout -q --detach "$sha"
    mv "$tmp/$name" "$dest"
  fi
  if [[ ! -d "$dest/.git" || "$(git -C "$dest" rev-parse HEAD)" != "$sha" ||
        -n "$(git -C "$dest" status --porcelain)" ]]; then
    echo "Expected a clean checkout of $sha at $dest. Leaving it intact." >&2
    exit 1
  fi
  echo "Ready: $name $sha"
done
