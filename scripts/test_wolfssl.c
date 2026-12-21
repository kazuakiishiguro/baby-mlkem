/* SPDX-License-Identifier: Apache-2.0 */

/* Only the smoke executable is linked with --wrap. Check that each ML-KEM
 * operation actually reached the expected wolfCrypt assembly entry point. */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#include <stdio.h>
#include <string.h>

#include "goal_size_adapter.h"
#include "acvp_mlkem768_vectors.h"

#define LINK_NAME_(name, suffix) name##suffix
#define LINK_PAIR(name, suffix) LINK_NAME_(name, suffix)
#define LINK_NAME(name) LINK_PAIR(name, WOLFSSL_ASM)
static unsigned keygen_calls, encaps_calls, decaps_calls;

extern __typeof__(mlkem_keygen_avx2) LINK_NAME(__real_mlkem_keygen_);
extern __typeof__(mlkem_encapsulate_avx2) LINK_NAME(__real_mlkem_encapsulate_);
extern __typeof__(mlkem_decapsulate_avx2) LINK_NAME(__real_mlkem_decapsulate_);

void LINK_NAME(__wrap_mlkem_keygen_)(sword16 *s, sword16 *t, sword16 *e,
                                     const sword16 *a, int k) {
  ++keygen_calls;
  LINK_NAME(__real_mlkem_keygen_)(s, t, e, a, k);
}

void LINK_NAME(__wrap_mlkem_encapsulate_)(
    const sword16 *pub, sword16 *u, sword16 *v, const sword16 *at,
    sword16 *y, const sword16 *e1, const sword16 *e2,
    const sword16 *m, int k) {
  ++encaps_calls;
  LINK_NAME(__real_mlkem_encapsulate_)(pub, u, v, at, y, e1, e2, m, k);
}

void LINK_NAME(__wrap_mlkem_decapsulate_)(const sword16 *s, sword16 *w,
                                          sword16 *u, const sword16 *v, int k) {
  ++decaps_calls;
  LINK_NAME(__real_mlkem_decapsulate_)(s, w, u, v, k);
}

static void decode(uint8_t *out, const char *hex, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    unsigned hi = hex[2 * i], lo = hex[2 * i + 1];
    hi = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
    lo = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
static int check_vectors(void) {
  uint8_t ek[GOAL_MLKEM768_PUBLIC_KEY_BYTES], dk[GOAL_MLKEM768_SECRET_KEY_BYTES];
  uint8_t ct[GOAL_MLKEM768_CIPHERTEXT_BYTES], ss[GOAL_MLKEM768_SHARED_SECRET_BYTES];
  uint8_t coins[GOAL_MLKEM768_KEYPAIR_COINS_BYTES], expected[sizeof(dk)];
  for (size_t i = 0; i < COUNT(acvp_keygen_cases); ++i) {
    decode(coins, acvp_keygen_cases[i][0], 32);
    decode(coins + 32, acvp_keygen_cases[i][1], 32);
    decode(expected, acvp_keygen_cases[i][2], sizeof(ek));
    if (goal_mlkem768_keypair_derand(ek, dk, coins) ||
        memcmp(ek, expected, sizeof(ek))) {
      return 1;
    }
    decode(expected, acvp_keygen_cases[i][3], sizeof(dk));
    if (memcmp(dk, expected, sizeof(dk))) {
      return 1;
    }
  }
  for (size_t i = 0; i < COUNT(acvp_encaps_cases); ++i) {
    decode(ek, acvp_encaps_cases[i][0], sizeof(ek));
    decode(coins, acvp_encaps_cases[i][1], 32);
    decode(expected, acvp_encaps_cases[i][2], sizeof(ct));
    if (goal_mlkem768_encaps_derand(ct, ss, ek, coins) ||
        memcmp(ct, expected, sizeof(ct))) {
      return 1;
    }
    decode(expected, acvp_encaps_cases[i][3], sizeof(ss));
    if (memcmp(ss, expected, sizeof(ss))) {
      return 1;
    }
  }
  for (size_t i = 0; i < COUNT(acvp_decaps_cases); ++i) {
    decode(dk, acvp_decaps_cases[i][0], sizeof(dk));
    decode(ct, acvp_decaps_cases[i][1], sizeof(ct));
    decode(expected, acvp_decaps_cases[i][2], sizeof(ss));
    if (goal_mlkem768_decaps(ss, ct, dk) || memcmp(ss, expected, sizeof(ss))) {
      return 1;
    }
  }
  return 0;
}

int check_roundtrip(void);
int wolfssl_harness(int argc, char **argv) {
  (void)argc;
  (void)argv;
  if (check_roundtrip() != 0 || check_vectors() != 0) {
    fprintf(stderr, "wolfSSL ML-KEM-768 smoke test or ACVP mismatch\n");
    return 1;
  }
  if (!keygen_calls || !encaps_calls || !decaps_calls) {
    fprintf(stderr, "wolfSSL assembly dispatch mismatch (%u/%u/%u)\n",
            keygen_calls, encaps_calls, decaps_calls);
    return 1;
  }
  printf("wolfssl_acvp=pass\nwolfssl_correctness_smoke=pass\n");
  return 0;
}
