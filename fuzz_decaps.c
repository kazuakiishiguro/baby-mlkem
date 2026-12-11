/* SPDX-License-Identifier: Apache-2.0 */

/* libFuzzer harness for the decapsulation entry point.
 *
 * The public API has a fixed ciphertext length, but the internal function takes
 * one, so the harness fuzzes both the bytes and the length (including lengths
 * that take the generic rejection path instead of the fixed-size fast path).
 * The key pair is fixed, so every input runs the full re-encryption.
 */

#include "baby-mlkem.c"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int ready;
  static uint8_t dk[2400]; /* BABY_MLKEM768_SECRET_KEY_BYTES */
  static uint8_t ek[1184]; /* BABY_MLKEM768_PUBLIC_KEY_BYTES */
  static const uint8_t coins[64] = {1, 2, 3, 4};

  if (!ready) {
    uint8_t coins64[64];
    memcpy(coins64, coins, sizeof(coins64));
    mlkem_keygen_derand(coins64, ek, dk);
    ready = 1;
  }
  if (size > (1u << 16)) {
    return 0;
  }
  {
    uint8_t *c = (uint8_t *)malloc(size ? size : 1);
    uint8_t out[32];
    if (!c) {
      return 0;
    }
    memcpy(c, data, size);
    mlkem_decaps(c, size, dk, out);
    free(c);
  }
  return 0;
}
