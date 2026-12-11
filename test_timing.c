/* SPDX-License-Identifier: Apache-2.0 */

/* Two dudect-style timing tests on decapsulation.
 *
 * 1. Early-exit test: two ciphertexts that differ in the first byte and in the
 *    last byte.  If the comparison stopped at the first difference, the first
 *    class would be measurably faster.  Both classes are rejected (they are not
 *    the re-encryption of the decrypted message), so the rejection path runs in
 *    both cases; only the position of the difference changes.
 * 2. Valid against invalid: a real ciphertext against one with a flipped bit.
 *
 * Samples are taken in random order, the slowest 10 % are dropped (as dudect
 * does), and Welch's t-test is reported.  |t| < 4.5 means no evidence of a
 * timing difference at this sample size.
 */

#include "baby_mlkem_api.h"

#include <stdint.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__) || defined(__i386__)
static inline uint64_t tick(void) {
  uint32_t lo, hi;
  __asm__ __volatile__("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
  return ((uint64_t)hi << 32) | lo;
}
#else
#error "this test measures x86 cycle counts"
#endif

#define SAMPLES 200000

static uint64_t xs;
static uint32_t rnd(void) {
  xs ^= xs << 13;
  xs ^= xs >> 7;
  xs ^= xs << 17;
  return (uint32_t)(xs >> 32);
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

/* Drop the slowest 10 % of a class and report the Welch t statistic. */
static double welch_t(uint64_t *a, uint64_t *b, int n) {
  int keep = n - n / 10;
  double ma = 0, mb = 0, va = 0, vb = 0;
  qsort(a, (size_t)n, sizeof(uint64_t), cmp_u64);
  qsort(b, (size_t)n, sizeof(uint64_t), cmp_u64);
  for (int i = 0; i < keep; i++) {
    ma += (double)a[i];
    mb += (double)b[i];
  }
  ma /= keep;
  mb /= keep;
  for (int i = 0; i < keep; i++) {
    va += ((double)a[i] - ma) * ((double)a[i] - ma);
    vb += ((double)b[i] - mb) * ((double)b[i] - mb);
  }
  va /= keep - 1;
  vb /= keep - 1;
  return (ma - mb) / sqrt((va / keep) + (vb / keep));
}

int main(void) {
  static uint8_t ek[1184], dk[2400], ct[1088], ss[32], ct2[1088];
  static uint8_t coins[64], m[32];
  static uint64_t ta[SAMPLES], tb[SAMPLES];

  for (size_t i = 0; i < sizeof(coins); i++) coins[i] = (uint8_t)(7 * i + 3);
  for (size_t i = 0; i < sizeof(m); i++) m[i] = (uint8_t)(5 * i + 1);
  xs = 0x9e3779b97f4a7c15ull;

  baby_mlkem768_keypair_derand(ek, dk, coins);
  baby_mlkem768_encaps_derand(ct, ss, ek, m);

  /* Warm up and make sure the timings are not dominated by the first call. */
  for (int i = 0; i < 100; i++) baby_mlkem768_decaps(ss, ct, dk);

  /* Test 1: difference in the first byte against the last byte. */
  {
    memcpy(ct2, ct, sizeof(ct));
    for (int i = 0; i < SAMPLES; i++) {
      int which = (int)(rnd() & 1u);
      uint8_t *c = which ? ct : ct2;
      c[which ? 1087 : 0] ^= 0x01;
      uint64_t t0 = tick();
      baby_mlkem768_decaps(ss, c, dk);
      uint64_t t1 = tick();
      (which ? tb : ta)[i] = t1 - t0;
      c[which ? 1087 : 0] ^= 0x01;
    }
    printf("early-exit (first byte vs last byte): t = %+.2f\n", welch_t(ta, tb, SAMPLES));
  }

  /* Test 2: valid against invalid. */
  {
    memcpy(ct2, ct, sizeof(ct));
    ct2[0] ^= 0x01;
    for (int i = 0; i < SAMPLES; i++) {
      int which = (int)(rnd() & 1u);
      uint64_t t0 = tick();
      baby_mlkem768_decaps(ss, which ? ct : ct2, dk);
      uint64_t t1 = tick();
      (which ? ta : tb)[i] = t1 - t0;
    }
    printf("valid vs invalid: t = %+.2f\n", welch_t(ta, tb, SAMPLES));
  }
  return 0;
}
