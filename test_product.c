/* SPDX-License-Identifier: Apache-2.0 */

#include "baby_mlkem_api.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  uint8_t keypair_coins[BABY_MLKEM768_KEYPAIR_COINS_BYTES];
  uint8_t encaps_coins[BABY_MLKEM768_ENCAPS_COINS_BYTES];
  uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES];
  uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES];
  uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES];
  uint8_t valid_ss[BABY_MLKEM768_SHARED_SECRET_BYTES];
  uint8_t decaps_ss[BABY_MLKEM768_SHARED_SECRET_BYTES];
  uint8_t invalid_ss[BABY_MLKEM768_SHARED_SECRET_BYTES];

  for (size_t i = 0; i < sizeof(keypair_coins); i++) {
    keypair_coins[i] = (uint8_t)(3 * i + 1);
  }
  for (size_t i = 0; i < sizeof(encaps_coins); i++) {
    encaps_coins[i] = (uint8_t)(5 * i + 7);
  }

  baby_mlkem768_keypair_derand(ek, dk, keypair_coins);
  baby_mlkem768_encaps_derand(ct, valid_ss, ek, encaps_coins);
  baby_mlkem768_decaps(decaps_ss, ct, dk);

  /* First 32 bytes of SHA3-512(m || SHA3-256(ek)), computed using hashlib. */
  static const uint8_t expected_valid[32] = {
    0xf5, 0x8a, 0x53, 0xba, 0x61, 0x8e, 0xa4, 0x48,
    0xb5, 0x50, 0x7a, 0xee, 0xdc, 0x35, 0xe6, 0xfe,
    0xea, 0xa7, 0xdd, 0xc1, 0x2e, 0x60, 0x97, 0xd0,
    0x4e, 0xca, 0x62, 0xf9, 0x36, 0x63, 0x2b, 0xcd,
  };
  if (memcmp(valid_ss, expected_valid, sizeof(valid_ss)) != 0 ||
      memcmp(decaps_ss, expected_valid, sizeof(decaps_ss)) != 0) {
    fprintf(stderr, "product API roundtrip mismatch\n");
    return 1;
  }

  ct[17] ^= 0x80;
  /* Independently computed with Python hashlib using the fixed coins above
   * and the modified ciphertext. SHAKE256(z || c, 32) is FIPS 203 J. */
  static const uint8_t expected_rejection[32] = {
    0x5e, 0x3a, 0x1f, 0x51, 0x78, 0x97, 0x66, 0x99,
    0xc2, 0xe4, 0x03, 0x2e, 0x4f, 0xa5, 0x95, 0x46,
    0xf7, 0x8b, 0xb7, 0x74, 0xf2, 0x25, 0xda, 0x68,
    0x25, 0x3b, 0x7f, 0x22, 0xaf, 0xfc, 0xea, 0x6a,
  };
  baby_mlkem768_decaps(invalid_ss, ct, dk);
  if (memcmp(expected_rejection, invalid_ss, sizeof(invalid_ss)) != 0) {
    fprintf(stderr, "product API implicit rejection mismatch\n");
    return 1;
  }

  ct[17] ^= 0x80;
  baby_mlkem768_decaps(decaps_ss, ct, dk);
  if (memcmp(valid_ss, decaps_ss, sizeof(valid_ss)) != 0) {
    fprintf(stderr, "product API roundtrip after rejection mismatch\n");
    return 1;
  }

  return 0;
}
