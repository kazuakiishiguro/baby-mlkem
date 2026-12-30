/* SPDX-License-Identifier: Apache-2.0 */

/* Concurrent smoke test for the product API.  Build the product artifact with
   -DBABY_MLKEM_DISABLE_INTERNAL_CACHES (the product build does) and with
   threads enabled for the workspace, then link this file with -pthread. */

#include "baby_mlkem_api.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef THREADS
#define THREADS 4
#endif
#ifndef ITERS
#define ITERS 100
#endif

static int failures;

static void *worker(void *arg) {
  long id = (long)arg;
  uint8_t coins[BABY_MLKEM768_KEYPAIR_COINS_BYTES];
  uint8_t m[BABY_MLKEM768_ENCAPS_COINS_BYTES];
  int roundtrip_failures = 0;

  for (size_t i = 0; i < sizeof(coins); i++) {
    coins[i] = (uint8_t)(i * 7u + (uint8_t)id);
  }
  for (size_t i = 0; i < sizeof(m); i++) {
    m[i] = (uint8_t)(i * 3u + 1u + (uint8_t)id);
  }
  for (int it = 0; it < ITERS; it++) {
    uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES];
    uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES];
    uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES];
    uint8_t ss_enc[BABY_MLKEM768_SHARED_SECRET_BYTES];
    uint8_t ss_dec[BABY_MLKEM768_SHARED_SECRET_BYTES];

    baby_mlkem768_keypair_derand(ek, dk, coins);
    if (!baby_mlkem768_encaps_derand_checked(ct, ss_enc, ek, sizeof(ek),
                                             m, sizeof(m)) ||
        !baby_mlkem768_decaps_checked(ss_dec, ct, sizeof(ct), dk, sizeof(dk)) ||
        memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0) {
      roundtrip_failures++;
    }
    baby_mlkem768_clear(dk, sizeof(dk));
    baby_mlkem768_clear(ss_enc, sizeof(ss_enc));
    baby_mlkem768_clear(ss_dec, sizeof(ss_dec));
  }
  baby_mlkem768_clear(coins, sizeof(coins));
  baby_mlkem768_clear(m, sizeof(m));
  if (roundtrip_failures) {
    __atomic_add_fetch(&failures, roundtrip_failures, __ATOMIC_RELAXED);
  }
  return NULL;
}

int main(void) {
  pthread_t threads[THREADS];

  for (long i = 0; i < THREADS; i++) {
    if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) {
      fprintf(stderr, "pthread_create failed\n");
      return 1;
    }
  }
  for (int i = 0; i < THREADS; i++) {
    pthread_join(threads[i], NULL);
  }
  if (failures) {
    fprintf(stderr, "concurrent roundtrip failures: %d\n", failures);
    return 1;
  }
  printf("OK: %d threads x %d roundtrips\n", THREADS, ITERS);
  return 0;
}
