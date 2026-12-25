/* SPDX-License-Identifier: Apache-2.0 */

/* With OpenSSL 3.5 or later on the compiler's search path, after make product:
 * cc -I. scripts/test_openssl_interop.c scripts/goal_size_openssl_adapter.c \
 *    baby_mlkem768_product.o -lcrypto -o test_openssl_interop
 */

#include "baby_mlkem_api.h"
#include "goal_size_adapter.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char *check_case(size_t n) {
  uint8_t coins[BABY_MLKEM768_KEYPAIR_COINS_BYTES];
  uint8_t msg[BABY_MLKEM768_ENCAPS_COINS_BYTES];
  uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES], ossl_ek[sizeof(ek)];
  uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES], ossl_dk[sizeof(dk)];
  uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES], ossl_ct[sizeof(ct)];
  uint8_t ss[BABY_MLKEM768_SHARED_SECRET_BYTES], ossl_ss[sizeof(ss)];
  uint8_t recovered[sizeof(ss)];

  for (size_t i = 0; i < sizeof(coins); i++) {
    coins[i] = (uint8_t)(11 * i + n);
  }
  for (size_t i = 0; i < sizeof(msg); i++) {
    msg[i] = (uint8_t)(7 * i + 5 * n);
  }

  baby_mlkem768_keypair_derand(ek, dk, coins);
  if (goal_mlkem768_keypair_derand(ossl_ek, ossl_dk, coins) != 0) {
    return "OpenSSL key generation failed";
  }
  if (memcmp(ek, ossl_ek, sizeof(ek)) || memcmp(dk, ossl_dk, sizeof(dk))) {
    return "serialized key mismatch";
  }

  /* Each implementation encapsulates to the other's public key. */
  baby_mlkem768_encaps_derand(ct, ss, ossl_ek, msg);
  if (goal_mlkem768_encaps_derand(ossl_ct, ossl_ss, ek, msg) != 0) {
    return "OpenSSL encapsulation failed";
  }
  if (memcmp(ct, ossl_ct, sizeof(ct)) || memcmp(ss, ossl_ss, sizeof(ss))) {
    return "deterministic encapsulation mismatch";
  }

  baby_mlkem768_decaps(recovered, ossl_ct, dk);
  if (memcmp(recovered, ossl_ss, sizeof(ss)) != 0) {
    return "baby-mlkem could not decapsulate the OpenSSL ciphertext";
  }
  if (goal_mlkem768_decaps(recovered, ct, ossl_dk) != 0 ||
      memcmp(recovered, ss, sizeof(ss)) != 0) {
    return "OpenSSL could not decapsulate the baby-mlkem ciphertext";
  }

  /* Both implementations must derive the same rejection secret. */
  ct[(13 * n) % sizeof(ct)] ^= (uint8_t)(1u << (n % 8));
  baby_mlkem768_decaps(recovered, ct, dk);
  if (goal_mlkem768_decaps(ossl_ss, ct, ossl_dk) != 0 ||
      memcmp(recovered, ossl_ss, sizeof(ss)) != 0 ||
      memcmp(recovered, ss, sizeof(ss)) == 0) {
    return "implicit rejection mismatch";
  }
  return NULL;
}

int main(void) {
  const size_t cases = 64;
  for (size_t n = 0; n < cases; n++) {
    const char *error = check_case(n);
    if (error != NULL) {
      fprintf(stderr, "OpenSSL interop case %zu: %s\n", n, error);
      return 1;
    }
  }
  printf("OpenSSL ML-KEM-768 interop: %zu cases passed\n", cases);
  return 0;
}
