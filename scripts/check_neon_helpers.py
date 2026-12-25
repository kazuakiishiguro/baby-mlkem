# SPDX-License-Identifier: Apache-2.0
"""Run the ARM64 NEON helpers against independent scalar integer specifications."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHECK = r"""
#include "baby-mlkem.c"

#if !defined(MLKEM_HAVE_NEON) || defined(NDEBUG)
#error "Run on ARM64 with NEON and assertions enabled"
#endif

static void check(const char *name, int x, int z, int got, int expected) {
  if (got != expected) {
    fprintf(stderr, "%s x=%d z=%d got=%d expected=%d\n", name, x, z, got, expected);
    exit(EXIT_FAILURE);
  }
}

/* C division truncates toward zero. The integer model uses floor. */
static int round15(int n) {
  n += 16384;
  return n / 32768 - (n % 32768 < 0);
}

static int factor_spec(int z) {
  return 10 * z - round15(5138 * z);
}

static int residue(int x) {
  int r = x % Q;
  return r < 0 ? r + Q : r;
}

static int16x8_t consecutive(int first) {
  int16_t lanes[8];
  for (int i = 0; i < 8; ++i) lanes[i] = first + i;
  return vld1q_s16(lanes);
}

static void check_products(int z) {
  int16x8_t root = vdupq_n_s16(z);
  int16x8_t factor = neon_factor(root);
  int f = factor_spec(z);
  for (int first = -8 * Q; first < 8 * Q; first += 8) {
    int16x8_t t = neon_mul(consecutive(first), root, factor);
    int16_t product[8], canonical[8];
    vst1q_s16(product, t);
    vst1q_s16(canonical, neon_canonical(t));
    for (int i = 0; i < 8; ++i) {
      int x = first + i;
      /* Compare signed values before any reduction or narrowing. */
      check("mul", x, z, product[i], x * z - round15(x * f) * Q);
      check("canonical(mul)", x, z, canonical[i], residue(x * z));
    }
  }
}

/* The largest accumulator contains six products of 12-bit values. */
static void check_reduction32(void) {
  const int limit = 6 * 4095 * 4095;
  const int64_t scale = INT64_C(1) << 31;
  for (int base = -limit; base <= limit; base += 4) {
    int first = base <= limit - 3 ? base : limit - 3;
    int32_t lanes[4] = {first, first + 1, first + 2, first + 3};
    vst1q_s32(lanes, neon_reduce_i32(vld1q_s32(lanes)));
    for (int i = 0; i < 4; ++i) {
      int x = first + i;
      int64_t n = (int64_t)x * 645084 + scale / 2;
      int m = (int)(n / scale) - (n % scale < 0);
      check("reduce32", x, 0, lanes[i], x - m * Q);
    }
  }
}

static int fixture(int n, int i) {
  switch (n) {
    case 0: return 0;
    case 1: return Q - 1;
    case 2: return (i & 1) ? 0 : Q - 1;
    case 3: return i;
    case 4: return i == 0;
    case 5: return i == N - 1 ? Q - 1 : 0;
    default: return ((i + n) * (i + n) * (i + n) + 701 * n * i + 17 * n) % Q;
  }
}

static void compare_trace(void) {
  for (int inv = 0; inv < 2; inv++) {
    for (int n = 0; n < 12; n++) {
      poly256 tmp, final;
      for (int i = 0; i < N; i++) tmp[i] = final[i] = fixture(n, i);
      if (inv) ntt_inv_neon(final);
      else ntt_neon(final);
      for (int s = 0; s <= 7; s++) {
        if (s < 7) {
          int len = inv ? 2 << s : 128 >> s;
          if (len < 8) neon_short_stage(tmp, len, inv);
          else neon_wide_stage(tmp, len, inv);
        }
        for (int i = 0; i < N; i++) {
          int want;
          int got = s < 7 ? tmp[i] : final[i];
          if (scanf("%d", &want) != 1 || got != want) {
            fprintf(stderr, "trace mismatch inv=%d fixture=%d stage=%d i=%d\n",
                    inv, n, s, i);
            exit(EXIT_FAILURE);
          }
        }
      }
    }
  }
  char extra;
  if (scanf(" %c", &extra) != EOF || ferror(stdin)) exit(EXIT_FAILURE);
  puts("neon_trace=PASS words=49152");
}

int main(int argc, char **argv) {
  ensure_ntt_roots();
  if (argc == 2 && strcmp(argv[1], "--trace") == 0) compare_trace();
  check_reduction32();
  /* Overlap the last group so every lane is in [0,Q). */
  for (int base = 0; base < Q; base += 8) {
    int first = base + 8 <= Q ? base : Q - 8;
    int16_t factors[8];
    vst1q_s16(factors, neon_factor(consecutive(first)));
    for (int i = 0; i < 8; ++i)
      check("factor", 0, first + i, factors[i], factor_spec(first + i));
  }
  for (int first = INT16_MIN; first <= INT16_MAX; first += 8) {
    int16x8_t v = consecutive(first);
    int16x8_t c = neon_center(v);
    int16_t centered[8], canonical[8], direct[8];
    vst1q_s16(centered, c);
    vst1q_s16(canonical, neon_canonical(c));
    vst1q_s16(direct, neon_canonical(v));
    for (int i = 0; i < 8; ++i) {
      int x = first + i, r = residue(x);
      check("center", x, 0, centered[i], r > Q / 2 ? r - Q : r);
      check("canonical(center)", x, 0, canonical[i], r);
      if (-Q < x && x < Q) check("canonical", x, 0, direct[i], r);
    }
  }
  size_t roots = sizeof ZETA / sizeof ZETA[0];
  for (size_t k = 0; k < roots; ++k) check_products(ZETA[k]);
  check_products(3303);  /* Inverse NTT scale. */
  printf("neon_helpers=PASS factors=%d center=65536 reduce32=201228301 products=%zu\n",
         Q, (roots + 1) * 16 * Q);
  return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path, help="compare with Lean's signed stage trace")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "check_neon_helpers"
        subprocess.run(
            [os.environ.get("CC", "clang"), "-std=c99", "-O3", "-D_GNU_SOURCE",
             "-DBABY_MLKEM_DISABLE_INTERNAL_CACHES", "-UNDEBUG", "-x", "c",
             "-", "-o", binary],
            input=CHECK, text=True, cwd=ROOT, check=True,
        )
        if args.trace:
            with args.trace.open("rb") as stream:
                subprocess.run([binary, "--trace"], stdin=stream, check=True)
        else:
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    main()
