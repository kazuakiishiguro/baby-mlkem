/* SPDX-License-Identifier: Apache-2.0 */

/* Run the same benchmark object and error checks for all implementations. */
#include "baby_mlkem_api.h"
#include "goal_size_adapter.h"

int goal_mlkem768_keypair_derand(uint8_t *ek, uint8_t *dk,
                                 const uint8_t *coins) {
  baby_mlkem768_keypair_derand(ek, dk, coins);
  return 0;
}

int goal_mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *ek,
                                const uint8_t *coins) {
  baby_mlkem768_encaps_derand(ct, ss, ek, coins);
  return 0;
}

int goal_mlkem768_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *dk) {
  baby_mlkem768_decaps(ss, ct, dk);
  return 0;
}
