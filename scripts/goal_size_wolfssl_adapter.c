/* SPDX-License-Identifier: Apache-2.0 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_port.h>

#include <stdlib.h>
#include <string.h>

#include "goal_size_adapter.h"

#if !defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_MLKEM_CACHE_A)
#error "Expected Intel assembly and no persistent ML-KEM matrix cache"
#endif

_Static_assert(WC_ML_KEM_768_PUBLIC_KEY_SIZE == GOAL_MLKEM768_PUBLIC_KEY_BYTES,
               "ML-KEM-768 public key size");
_Static_assert(WC_ML_KEM_768_PRIVATE_KEY_SIZE == GOAL_MLKEM768_SECRET_KEY_BYTES,
               "ML-KEM-768 expanded private key size");
_Static_assert(WC_ML_KEM_768_CIPHER_TEXT_SIZE == GOAL_MLKEM768_CIPHERTEXT_BYTES,
               "ML-KEM-768 ciphertext size");

static int finish_key(MlKemKey *key, int status) {
  int cleanup = wc_MlKemKey_Free(key);
  return status != 0 ? status : cleanup;
}

int goal_mlkem768_keypair_derand(uint8_t *ek, uint8_t *dk,
                                 const uint8_t *coins) {
  MlKemKey key;
  int rc = wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, INVALID_DEVID);
  if (rc != 0) {
    return rc;
  }
  rc = wc_MlKemKey_MakeKeyWithRandom(&key, coins,
                                      GOAL_MLKEM768_KEYPAIR_COINS_BYTES);
  if (rc == 0) {
    rc = wc_MlKemKey_EncodePrivateKey(&key, dk, GOAL_MLKEM768_SECRET_KEY_BYTES);
  }
  if (rc == 0) {
    /* FIPS 203 dk = dk_PKE || ek || H(ek) || z. Encode ek only once. */
    const size_t offset = GOAL_MLKEM768_SECRET_KEY_BYTES -
                          GOAL_MLKEM768_PUBLIC_KEY_BYTES - 32 - 32;
    memcpy(ek, dk + offset, GOAL_MLKEM768_PUBLIC_KEY_BYTES);
  }
  return finish_key(&key, rc);
}

int goal_mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *ek,
                                const uint8_t *coins) {
  MlKemKey key;
  int rc = wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, INVALID_DEVID);
  if (rc != 0) {
    return rc;
  }
  rc = wc_MlKemKey_DecodePublicKey(&key, ek, GOAL_MLKEM768_PUBLIC_KEY_BYTES);
  if (rc == 0) {
    rc = wc_MlKemKey_EncapsulateWithRandom(&key, ct, ss, coins,
                                           GOAL_MLKEM768_ENCAPS_COINS_BYTES);
  }
  return finish_key(&key, rc);
}

int goal_mlkem768_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *dk) {
  MlKemKey key;
  int rc = wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, INVALID_DEVID);
  if (rc != 0) {
    return rc;
  }
  rc = wc_MlKemKey_DecodePrivateKey(&key, dk, GOAL_MLKEM768_SECRET_KEY_BYTES);
  if (rc == 0) {
    rc = wc_MlKemKey_Decapsulate(&key, ss, ct, GOAL_MLKEM768_CIPHERTEXT_BYTES);
  }
  return finish_key(&key, rc);
}

/* Initialize the library once. Key initialization, parsing, and freeing are
 * inside each timed call, as required by the wire-format interface. */
int wolfssl_harness(int argc, char **argv);

int main(int argc, char **argv) {
  if (wolfCrypt_Init() != 0) {
    return EXIT_FAILURE;
  }
  int rc = wolfssl_harness(argc, argv);
  return wolfCrypt_Cleanup() == 0 ? rc : EXIT_FAILURE;
}
