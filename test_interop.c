/* SPDX-License-Identifier: Apache-2.0 */

/* Interoperability with the vendored PQClean ML-KEM-768 (clean C).
 *
 * The FIPS 203 key and ciphertext encodings are shared, so a key pair and a
 * ciphertext produced by one implementation must be accepted by the other:
 *
 * 1. this implementation generates the key pair and encapsulates; PQClean
 *    decapsulates and must get the same shared secret;
 * 2. PQClean generates the key pair and encapsulates; this implementation
 *    decapsulates and must get the same shared secret.
 */

#include "baby_mlkem_api.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss,
                                          const uint8_t *pk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct,
                                          const uint8_t *sk);

int main(void) {
  uint8_t ek[1184], dk[2400], ct[1088];
  uint8_t ss_ours[32], ss_theirs[32];
  uint8_t coins[64], m[32];

  for (size_t i = 0; i < sizeof(coins); i++) coins[i] = (uint8_t)(11 * i + 5);
  for (size_t i = 0; i < sizeof(m); i++) m[i] = (uint8_t)(3 * i + 7);

  /* 1. ours -> PQClean */
  baby_mlkem768_keypair_derand(ek, dk, coins);
  baby_mlkem768_encaps_derand(ct, ss_ours, ek, m);
  if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss_theirs, ct, dk) != 0 ||
      memcmp(ss_ours, ss_theirs, sizeof(ss_ours)) != 0) {
    fprintf(stderr, "interop: PQClean rejected a ciphertext from this implementation\n");
    return 1;
  }
  printf("interop: this implementation -> PQClean decapsulation OK\n");

  /* 2. PQClean -> ours */
  if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(ek, dk) != 0 ||
      PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss_theirs, ek) != 0) {
    fprintf(stderr, "interop: PQClean key generation or encapsulation failed\n");
    return 1;
  }
  baby_mlkem768_decaps(ss_ours, ct, dk);
  if (memcmp(ss_ours, ss_theirs, sizeof(ss_ours)) != 0) {
    fprintf(stderr, "interop: this implementation rejected a PQClean ciphertext\n");
    return 1;
  }
  printf("interop: PQClean encapsulation -> this implementation OK\n");
  return 0;
}
