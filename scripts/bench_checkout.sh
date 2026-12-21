# SPDX-License-Identifier: Apache-2.0
KYBER_REPO_URL="${KYBER_REPO_URL:-https://github.com/pq-crystals/kyber.git}"
PQCLEAN_REPO_URL="${PQCLEAN_REPO_URL:-https://github.com/PQClean/PQClean.git}"
MLKEM_NATIVE_REPO_URL="${MLKEM_NATIVE_REPO_URL:-https://github.com/pq-code-package/mlkem-native.git}"
LIBOQS_REPO_URL="${LIBOQS_REPO_URL:-https://github.com/open-quantum-safe/liboqs.git}"
BORINGSSL_REPO_URL="${BORINGSSL_REPO_URL:-https://boringssl.googlesource.com/boringssl}"
BOTAN_REPO_URL="${BOTAN_REPO_URL:-https://github.com/randombit/botan.git}"
OPENSSL_REPO_URL="${OPENSSL_REPO_URL:-https://github.com/openssl/openssl.git}"

# A failed refresh must never be reported as a comparison with upstream HEAD.
bench_refresh_checkout() {
  local directory="$1" url="$2" allow_fallback="$3" fallback="${4:-}"
  local head
  head="$(git ls-remote --exit-code "$url" HEAD | awk '$2 == "HEAD" { print $1 }')" || return 1
  [[ "$head" =~ ^[a-f0-9]{40}$ ]] || return 1
  if [ -e "$directory/.git" ] &&
      git -C "$directory" diff --quiet && git -C "$directory" diff --cached --quiet &&
      git -C "$directory" pull --ff-only >/dev/null &&
      [ "$(git -C "$directory" rev-parse HEAD)" = "$head" ]; then
    printf '%s\n' "$directory"
    return
  fi
  if [ "$allow_fallback" != 1 ] || [ -z "$fallback" ]; then
    echo "Cannot verify current checkout at $directory" >&2
    return 1
  fi
  echo "Using a fresh shallow clone to verify upstream HEAD" >&2
  git clone --depth 1 "$url" "$fallback" >/dev/null || return 1
  if [ "$(git -C "$fallback" rev-parse HEAD)" != "$head" ]; then
    echo "Upstream HEAD changed during refresh" >&2
    return 1
  fi
  printf '%s\n' "$fallback"
}
