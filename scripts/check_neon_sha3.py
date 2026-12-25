# SPDX-License-Identifier: Apache-2.0
"""Check paired ARM SHA3 against single-stream ARM and scalar Keccak and an optional Lean trace."""

import argparse
import os
import platform
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORDS = 8 * 4 * 25 * 2

CHECK = r"""
#include <inttypes.h>
#include "baby-mlkem.c"

#if !defined(MLKEM_HAVE_ARM_SHA3)
#if defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
int main(void) {
#if defined(__linux__) && defined(HWCAP_SHA3) && defined(HWCAP_SHA512)
  /* On some virtual CPUs Clang omits SHA3 from -mcpu=native. The +sha3
     target also enables SHA2 and SHA512, so check all three first. */
  const unsigned long required = HWCAP_SHA2 | HWCAP_SHA3 | HWCAP_SHA512;
  if ((getauxval(AT_HWCAP) & required) == required) return 78;
#endif
  return 77;
}
#else
int main(void) {
  for (int fixture = 0; fixture < 8; ++fixture) {
    uint64_t single[2][25];
    uint64x2_t paired[25];
    for (int word = 0; word < 25; ++word) {
      uint64_t pair[2];
      for (int lane = 0; lane < 2; ++lane) {
        uint64_t index = fixture * 50 + word * 2 + lane + 1;
        pair[lane] = fixture ? index * UINT64_C(0x9e3779b97f4a7c15) : 0;
        single[lane][word] = pair[lane];
      }
      paired[word] = vld1q_u64(pair);
    }
    for (int perm = 0; perm < 4; ++perm) {
      keccakf2_neon(paired);
      keccakf(single[0]);
      keccakf(single[1]);
      for (int word = 0; word < 25; ++word) {
        uint64_t pair[2];
        vst1q_u64(pair, paired[word]);
        for (int lane = 0; lane < 2; ++lane) {
          if (pair[lane] != single[lane][word]) {
            fprintf(stderr, "fixture=%d permutation=%d word=%d lane=%d "
                    "neon=%" PRIu64 " single=%" PRIu64 "\n",
                    fixture, perm, word, lane, pair[lane], single[lane][word]);
            return 1;
          }
          printf("%" PRIu64 "\n", pair[lane]);
        }
      }
    }
  }
  return 0;
}
#endif
"""


def run_check(binary, arch, *extra):
    subprocess.run(
        [os.environ.get("CC", "clang"), "-std=c99", "-O3", arch,
         "-D_GNU_SOURCE", "-DBABY_MLKEM_DISABLE_INTERNAL_CACHES", "-UNDEBUG",
         *extra, "-x", "c", "-", "-o", binary],
        input=CHECK, text=True, cwd=ROOT, check=True,
    )
    return subprocess.run([binary], stdout=subprocess.PIPE, text=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path, help="Lean output, one decimal uint64 per line")
    args = parser.parse_args()
    if platform.machine().lower() not in ("arm64", "aarch64"):
        print("neon_sha3=SKIP reason=requires_arm64")
        return
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "check_neon_sha3"
        arch = "-mcpu=native"
        result = run_check(binary, arch)
        if result.returncode == 77:
            print("neon_sha3=SKIP ARM SHA3 backend is unavailable")
            return
        if result.returncode == 78:
            arch = "-march=armv8-a+sha3"
            print(f"neon_sha3_test_flags={arch} source=linux_hwcap")
            result = run_check(binary, arch)
        result.check_returncode()
        actual = result.stdout.splitlines()
        # Rebuild with the independent portable permutation as a second oracle.
        portable = run_check(binary, arch, "-DMLKEM_SCALAR_KECCAKF")
        portable.check_returncode()
        if actual != portable.stdout.splitlines():
            raise SystemExit("native and portable Keccak traces differ")

    if len(actual) != WORDS:
        raise SystemExit(f"expected {WORDS} NEON words, got {len(actual)}")
    if args.trace:
        expected = args.trace.read_text(encoding="ascii").splitlines()
        if len(expected) != WORDS:
            raise SystemExit(f"expected {WORDS} Lean words, got {len(expected)}")
        for i, (got, want) in enumerate(zip(actual, expected)):
            if got != want:
                raise SystemExit(
                    f"fixture={i // 200} permutation={i // 50 % 4} word={i // 2 % 25} "
                    f"lane={i % 2} neon={got} lean={want!r}"
                )
        print(f"neon_sha3_trace=PASS words={WORDS}")
    print(f"neon_sha3=PASS fixtures=8 permutations_per_fixture=4 words={WORDS}")


if __name__ == "__main__":
    main()
