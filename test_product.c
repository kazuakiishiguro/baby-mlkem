/* SPDX-License-Identifier: Apache-2.0 */

#include "baby_mlkem_api.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Include both KEM vectors and the independent key-validation vectors. */
#include "acvp_mlkem768_vectors.h"
#define BABY_MLKEM_ACVP_KEY_CHECKS
#include "acvp_mlkem768_vectors.h"

#define CHECK(expr) do {                                                   \
  if (!(expr)) {                                                           \
    fprintf(stderr, "product check failed at line %d: %s\n", __LINE__, #expr); \
    return 1;                                                              \
  }                                                                        \
} while (0)

static int all_zero(const uint8_t *p, size_t len) {
  for (size_t i = 0; i < len; i++) if (p[i] != 0) return 0;
  return 1;
}

static int read_hex(uint8_t *out, size_t bytes, const char *hex) {
  if (strlen(hex) != 2 * bytes) return 0;
  for (size_t j = 0; j < bytes; j++) {
    unsigned value;
    if (sscanf(hex + 2 * j, "%2x", &value) != 1) return 0;
    out[j] = (uint8_t)value;
  }
  return 1;
}

/* Exercise the linked implementation even when the C core is absent. */
static int check_acvp_kem(void) {
  uint8_t ek[1184], dk[2400], coins[64], ct[1088], ss[32], expected[2400];
  for (size_t i = 0; i < sizeof(acvp_keygen_cases) / sizeof(*acvp_keygen_cases); i++) {
    const char *const *v = acvp_keygen_cases[i];
    CHECK(read_hex(coins, 32, v[0]) && read_hex(coins + 32, 32, v[1]));
    baby_mlkem768_keypair_derand(ek, dk, coins);
    CHECK(read_hex(expected, sizeof(ek), v[2]) && !memcmp(ek, expected, sizeof(ek)));
    CHECK(read_hex(expected, sizeof(dk), v[3]) && !memcmp(dk, expected, sizeof(dk)));
  }
  for (size_t i = 0; i < sizeof(acvp_encaps_cases) / sizeof(*acvp_encaps_cases); i++) {
    const char *const *v = acvp_encaps_cases[i];
    CHECK(read_hex(ek, sizeof(ek), v[0]) && read_hex(coins, 32, v[1]));
    CHECK(baby_mlkem768_encaps_derand_checked(ct, ss, ek, sizeof(ek), coins, 32));
    CHECK(read_hex(expected, sizeof(ct), v[2]) && !memcmp(ct, expected, sizeof(ct)));
    CHECK(read_hex(expected, sizeof(ss), v[3]) && !memcmp(ss, expected, sizeof(ss)));
  }
  for (size_t i = 0; i < sizeof(acvp_decaps_cases) / sizeof(*acvp_decaps_cases); i++) {
    const char *const *v = acvp_decaps_cases[i];
    CHECK(read_hex(dk, sizeof(dk), v[0]) && read_hex(ct, sizeof(ct), v[1]));
    CHECK(baby_mlkem768_decaps_checked(ss, ct, sizeof(ct), dk, sizeof(dk)));
    CHECK(read_hex(expected, sizeof(ss), v[2]) && !memcmp(ss, expected, sizeof(ss)));
  }
  return 0;
}

static int check_acvp_keys(const struct acvp_key_check *cases, size_t count,
                           size_t bytes, int (*validate)(const uint8_t *, size_t)) {
  uint8_t key[BABY_MLKEM768_SECRET_KEY_BYTES];
  CHECK(count == 10 && bytes <= sizeof(key));
  for (size_t i = 0; i < count; i++) {
    CHECK(read_hex(key, bytes, cases[i].hex));
    int valid = validate(key, bytes);
    baby_mlkem768_clear(key, bytes);
    CHECK(all_zero(key, bytes));
    if (valid != cases[i].valid) {
      fprintf(stderr, "ACVP key check failed for tcId %d\n", cases[i].id);
      return 1;
    }
  }
  return 0;
}

static int test_validation(void) {
  CHECK(check_acvp_keys(acvp_ek_checks, sizeof(acvp_ek_checks) / sizeof(*acvp_ek_checks),
                        BABY_MLKEM768_PUBLIC_KEY_BYTES, baby_mlkem768_validate_ek) == 0);
  CHECK(check_acvp_keys(acvp_dk_checks, sizeof(acvp_dk_checks) / sizeof(*acvp_dk_checks),
                        BABY_MLKEM768_SECRET_KEY_BYTES, baby_mlkem768_validate_dk) == 0);

  /* Set each packed coefficient to q-1, q, and the largest 12-bit value.
   * The seed at the end of ek is unrestricted. */
  uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES] = {0};
  memset(ek + sizeof(ek) - 32, 0xff, 32);
  for (size_t i = 0; i < 768; i++) {
    uint8_t *pair = ek + 3 * (i / 2);
    static const uint32_t values[] = {3328, 3329, 4095};
    for (size_t j = 0; j < 3; j++) {
      uint32_t packed = values[j] << (12 * (i % 2));
      for (size_t k = 0; k < 3; k++) pair[k] = (uint8_t)(packed >> (8 * k));
      CHECK(baby_mlkem768_validate_ek(ek, sizeof(ek)) == (j == 0));
    }
    memset(pair, 0, 3);
  }
  CHECK(!baby_mlkem768_validate_ek(NULL, sizeof(ek)));
  CHECK(!baby_mlkem768_validate_dk(NULL, BABY_MLKEM768_SECRET_KEY_BYTES));
  CHECK(!baby_mlkem768_validate_ek(ek, sizeof(ek) - 1));
  CHECK(!baby_mlkem768_validate_ek(ek, sizeof(ek) + 1));
  CHECK(!baby_mlkem768_validate_dk(ek, BABY_MLKEM768_SECRET_KEY_BYTES - 1));
  CHECK(!baby_mlkem768_validate_dk(ek, BABY_MLKEM768_SECRET_KEY_BYTES + 1));
  return 0;
}

static int test_clear(void) {
  uint8_t buf[35];
  memset(buf, 0xa5, sizeof(buf));
  baby_mlkem768_clear(NULL, 0);
  baby_mlkem768_clear(NULL, sizeof(buf));
  baby_mlkem768_clear(buf, 0);
  for (size_t i = 0; i < sizeof(buf); i++) CHECK(buf[i] == 0xa5);
  baby_mlkem768_clear(buf + 1, sizeof(buf) - 2);
  CHECK(buf[0] == 0xa5 && buf[sizeof(buf) - 1] == 0xa5);
  CHECK(all_zero(buf + 1, sizeof(buf) - 2));
  return 0;
}

/* Hold all other inputs valid and refill every output before each call. */
static int test_input_errors(const uint8_t *ek, const uint8_t *coins,
                             const uint8_t *ct, const uint8_t *dk) {
  const size_t ek_len = BABY_MLKEM768_PUBLIC_KEY_BYTES;
  const size_t coins_len = BABY_MLKEM768_ENCAPS_COINS_BYTES;
  const size_t ct_len = BABY_MLKEM768_CIPHERTEXT_BYTES;
  const size_t dk_len = BABY_MLKEM768_SECRET_KEY_BYTES;
  uint8_t out[BABY_MLKEM768_CIPHERTEXT_BYTES], ss[BABY_MLKEM768_SHARED_SECRET_BYTES];
  const struct {
    const uint8_t *key;
    size_t key_len;
    const uint8_t *input;
    size_t input_len;
  } enc_errors[] = {
    {NULL, ek_len, coins, coins_len}, {ek, ek_len, NULL, coins_len},
    {ek, ek_len - 1, coins, coins_len}, {ek, ek_len + 1, coins, coins_len},
    {ek, ek_len, coins, coins_len - 1}, {ek, ek_len, coins, coins_len + 1},
  }, dec_errors[] = {
    {NULL, dk_len, ct, ct_len}, {dk, dk_len, NULL, ct_len},
    {dk, dk_len - 1, ct, ct_len}, {dk, dk_len + 1, ct, ct_len},
    {dk, dk_len, ct, ct_len - 1}, {dk, dk_len, ct, ct_len + 1},
  };
  for (size_t i = 0; i < sizeof(enc_errors) / sizeof(*enc_errors); i++) {
    memset(out, 0xa5, sizeof(out));
    memset(ss, 0xa5, sizeof(ss));
    CHECK(!baby_mlkem768_encaps_derand_checked(out, ss, enc_errors[i].key,
          enc_errors[i].key_len, enc_errors[i].input, enc_errors[i].input_len));
    CHECK(all_zero(out, sizeof(out)) && all_zero(ss, sizeof(ss)));
  }
  for (size_t i = 0; i < sizeof(dec_errors) / sizeof(*dec_errors); i++) {
    memset(ss, 0xa5, sizeof(ss));
    CHECK(!baby_mlkem768_decaps_checked(ss, dec_errors[i].input,
          dec_errors[i].input_len, dec_errors[i].key, dec_errors[i].key_len));
    CHECK(all_zero(ss, sizeof(ss)));
  }
  memset(ss, 0xa5, sizeof(ss));
  CHECK(!baby_mlkem768_encaps_derand_checked(NULL, ss, ek, ek_len, coins, coins_len));
  CHECK(all_zero(ss, sizeof(ss)));
  memset(out, 0xa5, sizeof(out));
  CHECK(!baby_mlkem768_encaps_derand_checked(out, NULL, ek, ek_len, coins, coins_len));
  CHECK(all_zero(out, sizeof(out)));
  CHECK(!baby_mlkem768_decaps_checked(NULL, ct, ct_len, dk, dk_len));
  return 0;
}

int main(void) {
  CHECK(test_clear() == 0);
  CHECK(test_validation() == 0);
  CHECK(check_acvp_kem() == 0);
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
  CHECK(baby_mlkem768_decaps_checked(decaps_ss, ct, sizeof(ct), dk, sizeof(dk)));
  CHECK(memcmp(decaps_ss, expected_rejection, sizeof(decaps_ss)) == 0);

  ct[17] ^= 0x80;
  baby_mlkem768_decaps(decaps_ss, ct, dk);
  if (memcmp(valid_ss, decaps_ss, sizeof(valid_ss)) != 0) {
    fprintf(stderr, "product API roundtrip after rejection mismatch\n");
    return 1;
  }

  CHECK(baby_mlkem768_encaps_derand_checked(ct, valid_ss, ek, sizeof(ek),
                                           encaps_coins, sizeof(encaps_coins)));
  CHECK(baby_mlkem768_decaps_checked(decaps_ss, ct, sizeof(ct), dk, sizeof(dk)));
  CHECK(memcmp(valid_ss, expected_valid, sizeof(valid_ss)) == 0);
  CHECK(memcmp(decaps_ss, expected_valid, sizeof(decaps_ss)) == 0);

  /* Only H(ek) is checked in dk. The first private byte and z are outside
   * the hash input, and neither is used for a decapsulation while altered. */
  dk[0] ^= 1;
  dk[sizeof(dk) - 1] ^= 1;
  CHECK(baby_mlkem768_validate_dk(dk, sizeof(dk)));
  dk[0] ^= 1;
  dk[sizeof(dk) - 1] ^= 1;
  for (size_t i = sizeof(dk) - 64; i < sizeof(dk) - 32; i++) {
    dk[i] ^= 1;
    CHECK(!baby_mlkem768_validate_dk(dk, sizeof(dk)));
    memset(decaps_ss, 0xa5, sizeof(decaps_ss));
    CHECK(!baby_mlkem768_decaps_checked(decaps_ss, ct, sizeof(ct), dk, sizeof(dk)));
    CHECK(all_zero(decaps_ss, sizeof(decaps_ss)));
    dk[i] ^= 1;
  }
  dk[sizeof(dk) - 65] ^= 1;
  CHECK(!baby_mlkem768_validate_dk(dk, sizeof(dk)));
  dk[sizeof(dk) - 65] ^= 1;
  CHECK(test_input_errors(ek, encaps_coins, ct, dk) == 0);
  memset(ct, 0xa5, sizeof(ct));
  memset(valid_ss, 0xa5, sizeof(valid_ss));
  ek[0] = ek[1] = 0xff;
  CHECK(!baby_mlkem768_encaps_derand_checked(ct, valid_ss, ek, sizeof(ek),
                                            encaps_coins, sizeof(encaps_coins)));
  CHECK(all_zero(ct, sizeof(ct)) && all_zero(valid_ss, sizeof(valid_ss)));
  baby_mlkem768_clear(keypair_coins, sizeof(keypair_coins));
  baby_mlkem768_clear(encaps_coins, sizeof(encaps_coins));
  baby_mlkem768_clear(dk, sizeof(dk));
  baby_mlkem768_clear(invalid_ss, sizeof(invalid_ss));
  puts("product API: ACVP KEM vectors, 20 key checks, 768 coefficient positions and checked KEM passed");
  return 0;
}
