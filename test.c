/* SPDX-License-Identifier: Apache-2.0 */

#include <stddef.h>

static void check_wipe(const char *name, const void *ptr, size_t len);
#define MLKEM_AFTER_WIPE check_wipe
#include "baby-mlkem.c"

/* Test-only observer. Inspect each object while it is still in scope. */
struct wipe_record {
  const char *name;
  size_t length;
  int remaining;
};

static struct wipe_record *expected_wipes;

static void check_wipe(const char *name, const void *ptr, size_t len) {
  if (!expected_wipes) return;
  const unsigned char *bytes = ptr;
  for (size_t i = 0; i < len; i++) {
    if (bytes[i] != 0) {
      fprintf(stderr, "incomplete cleanup of %s\n", name);
      exit(1);
    }
  }
  for (struct wipe_record *r = expected_wipes; r->name; r++) {
    if (strcmp(r->name, name) == 0 && r->length == len) {
      if (--r->remaining < 0) {
        fprintf(stderr, "unexpected extra cleanup of %s\n", name);
        exit(1);
      }
    }
  }
}

static void require_wipes(void) {
  for (struct wipe_record *r = expected_wipes; r->name; r++) {
    if (r->remaining != 0) {
      fprintf(stderr, "missing cleanup of %s (%zu bytes)\n", r->name, r->length);
      exit(1);
    }
  }
  expected_wipes = NULL;
}

void test_randombytes() {
  size_t outlen = 16;
  uint8_t buffer1[outlen];
  uint8_t buffer2[outlen];
  randombytes(buffer1, outlen);
  randombytes(buffer2, outlen);

  for (size_t i = 0; i < outlen; i++) {
    assert(buffer1[i] >= 0 && buffer1[i] <= 255);
    assert(buffer2[i] >= 0 && buffer2[i] <= 255);
  }

  assert(!(memcmp(buffer1, buffer2, outlen) == 0));
}

typedef void (*sha3_func)(const uint8_t*, size_t, uint8_t*);
typedef void (*shake_func)(const uint8_t*, size_t, uint8_t*, size_t);

typedef enum {
  SHA3,
  SHAKE
} func_mode;

typedef struct {
  const char *input;
  size_t input_len;
  const uint8_t *expected;
} test_vec;

// helpers
static void run_test_vec(
    void *func_ptr,
    func_mode mode,
    const test_vec *test_vecs,
    size_t num_vecs,
    size_t digest_size
) {
  for (size_t i = 0; i < num_vecs; i++) {
    uint8_t output[64];
    memset(output, 0, sizeof(output));
    if (mode == SHA3) {
      sha3_func f = (sha3_func)func_ptr;
      f((const uint8_t*)test_vecs[i].input, test_vecs[i].input_len, output);
    } else {
      shake_func f = (shake_func)func_ptr;
      f((const uint8_t*)test_vecs[i].input, test_vecs[i].input_len, output, digest_size);      
    }
    assert(memcmp(output, test_vecs[i].expected, digest_size) == 0);
  }
}

static void run_large_input_test(
    void *func_ptr,
    func_mode mode,
    size_t large_size,
    uint8_t fill_byte,
    const uint8_t* expected,
    size_t digest_size
) {
  uint8_t* input = (uint8_t*)malloc(large_size);
  if (!input) {
    fprintf(stderr, "Memory allocation failed\n");
    return;
  }
  memset(input, fill_byte, large_size);

  uint8_t output[64];
  if (mode == SHA3) {
    sha3_func f = (sha3_func)func_ptr;
    f(input, large_size, output);
  } else {
    shake_func f = (shake_func)func_ptr;
    f(input, large_size, output, digest_size);
  }
  assert(memcmp(output, expected, digest_size) == 0);

  free(input);
}

static void run_repeated_string_test(
    void (*sha3_func)(const uint8_t*, size_t, uint8_t*),
    const char* base_str,
    size_t repeat_count,
    const uint8_t* expected,
    size_t digest_size
){
  size_t base_len = strlen(base_str);
  size_t total_len = base_len * repeat_count;

  uint8_t* input = (uint8_t*)malloc(total_len);
  if (!input) {
    fprintf(stderr, "Memory allocation failed\n");
    return;
  }

  for (size_t i = 0; i < repeat_count; i++) {
    memcpy(input + i * base_len, base_str, base_len);
  }

  uint8_t output[64];
  sha3_func(input, total_len, output);
  assert(memcmp(output, expected, digest_size) == 0);
  free(input);
}

/**
 * All test vectors from:
 * https://www.di-mgt.com.au/sha_testvectors.html
 * https://core.tcl-lang.org/tcltls/file?name=tests/test_vectors/Hash/SHAKE128.txt
 */
static const uint8_t sha3_256_0[] = {
  0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
  0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
  0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
  0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
};

static const uint8_t sha3_256_abc[] = {
  0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
  0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
  0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
  0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32,
};

static const uint8_t sha3_256_long1[] = {
  0x41, 0xc0, 0xdb, 0xa2, 0xa9, 0xd6, 0x24, 0x08,
  0x49, 0x10, 0x03, 0x76, 0xa8, 0x23, 0x5e, 0x2c,
  0x82, 0xe1, 0xb9, 0x99, 0x8a, 0x99, 0x9e, 0x21,
  0xdb, 0x32, 0xdd, 0x97, 0x49, 0x6d, 0x33, 0x76,
};

static const uint8_t sha3_256_long2[] = {
  0x91, 0x6f, 0x60, 0x61, 0xfe, 0x87, 0x97, 0x41,
  0xca, 0x64, 0x69, 0xb4, 0x39, 0x71, 0xdf, 0xdb,
  0x28, 0xb1, 0xa3, 0x2d, 0xc3, 0x6c, 0xb3, 0x25,
  0x4e, 0x81, 0x2b, 0xe2, 0x7a, 0xad, 0x1d, 0x18,
};

static const uint8_t sha3_512_0[] = {
  0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5,
  0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75, 0x6e,
  0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59,
  0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c, 0x80, 0xa6,
  0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c,
  0x11, 0xe3, 0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58,
  0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
  0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26,
};

static const uint8_t sha3_512_abc[] =  {
  0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a,
  0x56, 0x93, 0xcd, 0x92, 0x4b, 0x6b, 0x09, 0x6e,
  0x08, 0xf6, 0x21, 0x82, 0x74, 0x44, 0xf7, 0x0d,
  0x88, 0x4f, 0x5d, 0x02, 0x40, 0xd2, 0x71, 0x2e,
  0x10, 0xe1, 0x16, 0xe9, 0x19, 0x2a, 0xf3, 0xc9,
  0x1a, 0x7e, 0xc5, 0x76, 0x47, 0xe3, 0x93, 0x40,
  0x57, 0x34, 0x0b, 0x4c, 0xf4, 0x08, 0xd5, 0xa5,
  0x65, 0x92, 0xf8, 0x27, 0x4e, 0xec, 0x53, 0xf0,
};

static const uint8_t sha3_512_long1[] = {
  0x04, 0xa3, 0x71, 0xe8, 0x4e, 0xcf, 0xb5, 0xb8,
  0xb7, 0x7c, 0xb4, 0x86, 0x10, 0xfc, 0xa8, 0x18,
  0x2d, 0xd4, 0x57, 0xce, 0x6f, 0x32, 0x6a, 0x0f,
  0xd3, 0xd7, 0xec, 0x2f, 0x1e, 0x91, 0x63, 0x6d,
  0xee, 0x69, 0x1f, 0xbe, 0x0c, 0x98, 0x53, 0x02,
  0xba, 0x1b, 0x0d, 0x8d, 0xc7, 0x8c, 0x08, 0x63,
  0x46, 0xb5, 0x33, 0xb4, 0x9c, 0x03, 0x0d, 0x99,
  0xa2, 0x7d, 0xaf, 0x11, 0x39, 0xd6, 0xe7, 0x5e,
};

static const uint8_t sha3_512_long2[] = {
  0xaf, 0xeb, 0xb2, 0xef, 0x54, 0x2e, 0x65, 0x79,
  0xc5, 0x0c, 0xad, 0x06, 0xd2, 0xe5, 0x78, 0xf9,
  0xf8, 0xdd, 0x68, 0x81, 0xd7, 0xdc, 0x82, 0x4d,
  0x26, 0x36, 0x0f, 0xee, 0xbf, 0x18, 0xa4, 0xfa,
  0x73, 0xe3, 0x26, 0x11, 0x22, 0x94, 0x8e, 0xfc,
  0xfd, 0x49, 0x2e, 0x74, 0xe8, 0x2e, 0x21, 0x89,
  0xed, 0x0f, 0xb4, 0x40, 0xd1, 0x87, 0xf3, 0x82,
  0x27, 0x0c, 0xb4, 0x55, 0xf2, 0x1d, 0xd1, 0x85,
};

static const uint8_t sha3_shake_128_0[] = {
  0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d,
  0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e,
  0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88,
  0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66, 0xef, 0x26,
};

static const uint8_t sha3_shake_128_lazy_dog[] = {
  0xf4, 0x20, 0x2e, 0x3c, 0x58, 0x52, 0xf9, 0x18,
  0x2a, 0x04, 0x30, 0xfd, 0x81, 0x44, 0xf0, 0xa7,
  0x4b, 0x95, 0xe7, 0x41, 0x7e, 0xca, 0xe1, 0x7d,
  0xb0, 0xf8, 0xcf, 0xee, 0xd0, 0xe3, 0xe6, 0x6e,
};

static const uint8_t sha3_shake_256_0[] = {
  0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
  0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
  0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
  0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f,
  0xd7, 0x5d, 0xc4, 0xdd, 0xd8, 0xc0, 0xf2, 0x00,
  0xcb, 0x05, 0x01, 0x9d, 0x67, 0xb5, 0x92, 0xf6,
  0xfc, 0x82, 0x1c, 0x49, 0x47, 0x9a, 0xb4, 0x86,
  0x40, 0x29, 0x2e, 0xac, 0xb3, 0xb7, 0xc4, 0xbe,
};

static const uint8_t sha3_shake_256_lazy_dog[] = {
  0x2f, 0x67, 0x13, 0x43, 0xd9, 0xb2, 0xe1, 0x60,
  0x4d, 0xc9, 0xdc, 0xf0, 0x75, 0x3e, 0x5f, 0xe1,
  0x5c, 0x7c, 0x64, 0xa0, 0xd2, 0x83, 0xcb, 0xbf,
  0x72, 0x2d, 0x41, 0x1a, 0x0e, 0x36, 0xf6, 0xca,
  0x1d, 0x01, 0xd1, 0x36, 0x9a, 0x23, 0x53, 0x9c,
  0xd8, 0x0f, 0x7c, 0x05, 0x4b, 0x6e, 0x5d, 0xaf,
  0x9c, 0x96, 0x2c, 0xad, 0x5b, 0x8e, 0xd5, 0xbd,
  0x11, 0x99, 0x8b, 0x40, 0xd5, 0x73, 0x44, 0x42,
};

void test_sha3_256() {
  test_vec vec[] = {
    { "", 0, sha3_256_0 },
    { "abc", 3, sha3_256_abc },
    { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, sha3_256_long1 },
    { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, sha3_256_long2}
  };

  run_test_vec(sha3_256, SHA3, vec, sizeof(vec)/sizeof(vec[0]), 32);

  // extremely large input tests
  static const uint8_t expected1[32] = {
    0x5c, 0x88, 0x75, 0xae, 0x47, 0x4a, 0x36, 0x34,
    0xba, 0x4f, 0xd5, 0x5e, 0xc8, 0x5b, 0xff, 0xd6,
    0x61, 0xf3, 0x2a, 0xca, 0x75, 0xc6, 0xd6, 0x99,
    0xd0, 0xcd, 0xcb, 0x6c, 0x11, 0x58, 0x91, 0xc1
  };
  run_large_input_test(sha3_256, SHA3, 1000000, 0x61, expected1, 32);

  static const uint8_t expected2[32] = {
    0xec, 0xbb, 0xc4, 0x2c, 0xbf, 0x29, 0x66, 0x03,
    0xac, 0xb2, 0xc6, 0xbc, 0x04, 0x10, 0xef, 0x43,
    0x78, 0xba, 0xfb, 0x24, 0xb7, 0x10, 0x35, 0x7f,
    0x12, 0xdf, 0x60, 0x77, 0x58, 0xb3, 0x3e, 0x2b
  };
  run_repeated_string_test(
      sha3_256,
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno",
      16777216,
      expected2,
      32);
}

void test_sha3_512() {
  test_vec vec[] = {
    { "", 0, sha3_512_0 },
    { "abc", 3, sha3_512_abc },
    { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, sha3_512_long1 },
    { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, sha3_512_long2}
  };

  run_test_vec(sha3_512, SHA3, vec, sizeof(vec)/sizeof(vec[0]), 64);

  // extremely large input tests
  const uint8_t expected1[64] = {
    0x3c, 0x3a, 0x87, 0x6d, 0xa1, 0x40, 0x34, 0xab,
    0x60, 0x62, 0x7c, 0x07, 0x7b, 0xb9, 0x8f, 0x7e,
    0x12, 0x0a, 0x2a, 0x53, 0x70, 0x21, 0x2d, 0xff,
    0xb3, 0x38, 0x5a, 0x18, 0xd4, 0xf3, 0x88, 0x59,
    0xed, 0x31, 0x1d, 0x0a, 0x9d, 0x51, 0x41, 0xce,
    0x9c, 0xc5, 0xc6, 0x6e, 0xe6, 0x89, 0xb2, 0x66,
    0xa8, 0xaa, 0x18, 0xac, 0xe8, 0x28, 0x2a, 0x0e,
    0x0d, 0xb5, 0x96, 0xc9, 0x0b, 0x0a, 0x7b, 0x87,
  };
  run_large_input_test(sha3_512, SHA3, 1000000, 0x61, expected1, 64);

  const uint8_t expected2[64] = {
    0x23, 0x5f, 0xfd, 0x53, 0x50, 0x4e, 0xf8, 0x36,
    0xa1, 0x34, 0x2b, 0x48, 0x8f, 0x48, 0x3b, 0x39,
    0x6e, 0xab, 0xbf, 0xe6, 0x42, 0xcf, 0x78, 0xee,
    0x0d, 0x31, 0xfe, 0xec, 0x78, 0x8b, 0x23, 0xd0,
    0xd1, 0x8d, 0x5c, 0x33, 0x95, 0x50, 0xdd, 0x59,
    0x58, 0xa5, 0x00, 0xd4, 0xb9, 0x53, 0x63, 0xda,
    0x1b, 0x5f, 0xa1, 0x8a, 0xff, 0xc1, 0xba, 0xb2,
    0x29, 0x2d, 0xc6, 0x3b, 0x7d, 0x85, 0x09, 0x7c,
  };
  run_repeated_string_test(
      sha3_512,
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno",
      16777216,
      expected2,
      64);
}

void test_shake128() {
  const test_vec vec[] = {
    { "", 0, sha3_shake_128_0 },
    { "The quick brown fox jumps over the lazy dog", 43, sha3_shake_128_lazy_dog },
  };
  run_test_vec(shake128, SHAKE, vec, sizeof(vec)/sizeof(vec[0]), 32);

  const uint8_t expected[32] = {
    0x13, 0x1a, 0xb8, 0xd2, 0xb5, 0x94, 0x94, 0x6b,
    0x9c, 0x81, 0x33, 0x3f, 0x9b, 0xb6, 0xe0, 0xce,
    0x75, 0xc3, 0xb9, 0x31, 0x04, 0xfa, 0x34, 0x69,
    0xd3, 0x91, 0x74, 0x57, 0x38, 0x5d, 0xa0, 0x37,
  };
  run_large_input_test(shake128, SHAKE, 200, 0xa3, expected, 32);
}

void test_shake256() {
  const test_vec vec[] = {
    { "", 0, sha3_shake_256_0 },
    { "The quick brown fox jumps over the lazy dog", 43, sha3_shake_256_lazy_dog },
  };
  run_test_vec(shake256, SHAKE, vec, sizeof(vec)/sizeof(vec[0]), 64);

  const uint8_t expected[64] = {
    0xcd, 0x8a, 0x92, 0x0e, 0xd1, 0x41, 0xaa, 0x04,
    0x07, 0xa2, 0x2d, 0x59, 0x28, 0x86, 0x52, 0xe9,
    0xd9, 0xf1, 0xa7, 0xee, 0x0c, 0x1e, 0x7c, 0x1c,
    0xa6, 0x99, 0x42, 0x4d, 0xa8, 0x4a, 0x90, 0x4d,
    0x2d, 0x70, 0x0c, 0xaa, 0xe7, 0x39, 0x6e, 0xce,
    0x96, 0x60, 0x44, 0x40, 0x57, 0x7d, 0xa4, 0xf3,
    0xaa, 0x22, 0xae, 0xb8, 0x85, 0x7f, 0x96, 0x1c,
    0x4c, 0xd8, 0xe0, 0x6f, 0x0a, 0xe6, 0x61, 0x0b,
  };
  run_large_input_test(shake256, SHAKE, 200, 0xa3, expected, 64);
}

static uint16_t test_bitrev7_value(uint16_t value) {
  uint16_t reversed = 0;
  for (int bit = 0; bit < 7; bit++) {
    reversed = (uint16_t)((reversed << 1) | ((value >> bit) & 1u));
  }
  return reversed;
}

static uint16_t test_modexp_value(uint16_t base, uint16_t exponent) {
  uint32_t result = 1;
  uint32_t current = base;
  while (exponent != 0) {
    if ((exponent & 1u) != 0) {
      result = (result * current) % Q;
    }
    current = (current * current) % Q;
    exponent >>= 1;
  }
  return (uint16_t)result;
}

void test_ntt_roots() {
  ensure_ntt_roots();
  for (uint16_t i = 0; i < 128; i++) {
    uint16_t exponent = test_bitrev7_value(i);
    assert(ZETA[i] == test_modexp_value(17, exponent));
    assert(GAMMA[i] == test_modexp_value(17, (uint16_t)(2 * exponent + 1)));
  }
}

void test_poly256_add() {
  poly256 a = {0};
  poly256 b = {0};
  poly256 expected = {0};
  poly256 out;

  // with zero arrays
  poly256_add(a, b, out);
  for (int i = 0; i < N; i++) {
    assert(out[i] == expected[i]);
  }

  // with simple addition/modulo operation
  for (int i = 0; i < N; i++) {
    a[i] = i;
    b[i] = i;
    expected[i] = (a[i] + b[i]) % Q;
  }
  poly256_add(a, b, out);
  for (int i = 0; i < N; i++) {
    assert(out[i] == expected[i]);
  }

  // with maximum values
  for (int i = 0; i < N; i++) {
    a[i] = Q - 1;
    b[i] = 1;
    expected[i] = 0;  // overflow case: (Q - 1 + 1) % Q = 0
  }
  poly256_add(a, b, out);
  for (int i = 0; i < N; i++) {
    assert(out[i] == expected[i]);
  }

  // with negative results
  for (int i = 0; i < N; i++) {
    a[i] = -1;
    b[i] = 1;
    expected[i] = 0;  // (-1 + 1) % Q = 0
  }
  poly256_add(a, b, out);
  for (int i = 0; i < N; i++) {
    assert(out[i] == expected[i]);
  }
}

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    !defined(__clang__)
static MLKEM_NOINLINE void
test_ntt_head_mont_lazy_raw_avx512_reference(poly256 f) {
  int k = 0;
  for (int log2len = 7; log2len > 4; log2len--) {
    int length = 1 << log2len;
    for (int start = 0; start < N; start += 2 * length) {
      __m512i zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[k];
      __m512i zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[k++];
      for (int j = 0; j < length; j += 32) {
        __m512i a = _mm512_loadu_si512((const void *)(f + start + j));
        __m512i b =
            _mm512_loadu_si512((const void *)(f + start + length + j));
        __m512i t =
            ntt_mont_mul_precomp_i16x32_avx512(b, zeta_lo, zeta_hi);
        _mm512_storeu_si512((void *)(f + start + j),
                            _mm512_add_epi16(a, t));
        _mm512_storeu_si512((void *)(f + start + length + j),
                            _mm512_sub_epi16(a, t));
      }
    }
  }

  for (int start = 0; start < N; start += 32) {
    __m256i zeta_lo =
        _mm512_castsi512_si256(ZETA_NTT_HEAD_MONT_LO_AVX512[k]);
    __m256i zeta_hi =
        _mm512_castsi512_si256(ZETA_NTT_HEAD_MONT_HI_AVX512[k++]);
    __m256i a = _mm256_loadu_si256((const __m256i *)(f + start));
    __m256i b = _mm256_loadu_si256((const __m256i *)(f + start + 16));
    __m256i t = ntt_mont_mul_precomp_i16x16(b, zeta_lo, zeta_hi);
    _mm256_storeu_si256((__m256i *)(f + start), _mm256_add_epi16(a, t));
    _mm256_storeu_si256((__m256i *)(f + start + 16),
                        _mm256_sub_epi16(a, t));
  }
}

static uint64_t test_ntt_head_next_u64(uint64_t *state) {
  uint64_t x = *state;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static void test_gcc_avx512_ntt_head_fusion(void) {
  poly256 expected;
  poly256 actual;
  uint64_t state = UINT64_C(0x6e74742d68656164);

  for (unsigned fixture = 0; fixture < 4096; fixture++) {
    for (int i = 0; i < N; i++) {
      int16_t value;
      switch (fixture) {
        case 0:
          value = 0;
          break;
        case 1:
          value = Q - 1;
          break;
        case 2:
          value = (int16_t)(i % Q);
          break;
        case 3:
          value = (i & 1) ? Q - 1 : 0;
          break;
        case 4:
          value = (int16_t)(i % 5 - 2);
          break;
        case 5:
          value = (i & 1) ? 2 : -2;
          break;
        default: {
          uint64_t random = test_ntt_head_next_u64(&state);
          value = (fixture & 1)
              ? (int16_t)((int)(random % 5) - 2)
              : (int16_t)(random % Q);
          break;
        }
      }
      expected[i] = value;
      actual[i] = value;
    }

    test_ntt_head_mont_lazy_raw_avx512_reference(expected);
    ntt_head_mont_lazy_raw_avx512(actual);
    for (int i = 0; i < N; i++) {
      assert(actual[i] == expected[i]);
      assert(actual[i] > -5 * Q);
      assert(actual[i] < 5 * Q);
    }
  }
}
#endif

#if defined(__AVX2__) || defined(MLKEM_HAVE_NEON)
static uint64_t test_ntt_tail_next_u64(uint64_t *state) {
  uint64_t x = *state;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static MLKEM_NOINLINE void test_ntt_scalar_reference(const poly256 in,
                                                     poly256 out) {
  memcpy(out, in, sizeof(poly256));
  int k = 1;
  for (int log2len = 7; log2len > 0; log2len--) {
    int length = 1 << log2len;
    for (int start = 0; start < N; start += 2 * length) {
      uint16_t zeta = ZETA[k++];
      for (int j = 0; j < length; j++) {
        int idx = start + j;
        int t = (zeta * out[idx + length]) % Q;
        int a = out[idx];
        out[idx + length] = (int16_t)((a + Q - t) % Q);
        out[idx] = (int16_t)((a + t) % Q);
      }
    }
  }
}

#if defined(__AVX2__)
static void check_x86_ntt_stages(const poly256 source) {
  poly256 head, before_l1, tail;
  memcpy(head, source, sizeof head);
#if defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_head_mont_lazy_raw_avx512(head);
  memcpy(before_l1, head, sizeof before_l1);
#if defined(__clang__)
  ntt_tail_before_l1_mont_lazy_raw_avx512(before_l1);
#else
  ntt_tail_mont_lazy_raw_avx2(before_l1, 0);
#endif
  memcpy(tail, head, sizeof tail);
  ntt_tail_mont_lazy_raw_avx512(tail);
#else
  ntt_head_mont_lazy_raw_avx2(head);
  memcpy(before_l1, head, sizeof before_l1);
  ntt_tail_mont_lazy_raw_avx2(before_l1, 0);
  memcpy(tail, head, sizeof tail);
  ntt_tail_mont_lazy_raw_avx2(tail, 1);
#endif
  const int16_t *observed[] = {[4] = head, [6] = before_l1, [7] = tail};

  /* Keep the scalar sums wide and the exact signed Montgomery representative.
   * A comparison modulo Q alone would miss changes to the lazy ranges. */
  int32_t ref[N];
  for (int i = 0; i < N; i++) ref[i] = source[i];
  int k = 1;
  for (int s = 1; s <= 7; s++) {
    int d = N >> s;
    for (int start = 0; start < N; start += 2 * d) {
      int hi = (int)((ZETA[k++] * 65536u) % Q);
      if (hi > Q / 2) hi -= Q;
      for (int j = start; j < start + d; j++) {
        int32_t product = ref[j + d] * hi;
        int32_t low = (uint16_t)((int64_t)product * -3327);
        if (low > INT16_MAX) low -= 65536;
        int32_t t = (product - low * Q) / 65536;
        ref[j + d] = ref[j] - t;
        ref[j] += t;
      }
    }
    for (int i = 0; i < N; i++) {
      assert(-(Q - 1) * s <= ref[i] && ref[i] <= (Q - 1) * (s + 1));
      if (observed[s]) assert(observed[s][i] == ref[i]);
    }
  }
}
#endif

#if defined(__AVX512F__) && defined(__AVX512BW__)
static void test_avx512_ntt_canonicalize(void) {
  poly256 values;
  for (int start = INT16_MIN; start <= INT16_MAX; start += N) {
    for (int i = 0; i < N; i++) values[i] = (int16_t)(start + i);
    ntt_canonicalize_signed_avx512(values);
    for (int i = 0; i < N; i++)
      assert(values[i] == ((start + i) % Q + Q) % Q);
  }
}

static void test_avx512_ntt_tail_fusion(void) {
  poly256 source;
  uint64_t state = UINT64_C(0x6e74742d7461696c);

  ensure_ntt_roots();
  for (unsigned fixture = 0; fixture < 4096; fixture++) {
    for (int i = 0; i < N; i++) {
      int16_t value;
      switch (fixture) {
        case 0:
          value = 0;
          break;
        case 1:
          value = Q - 1;
          break;
        case 2:
          value = (int16_t)(i % Q);
          break;
        case 3:
          value = (i & 1) ? Q - 1 : 0;
          break;
        case 4:
          value = (int16_t)(i % 5 - 2);
          break;
        case 5:
          value = (i & 1) ? 2 : -2;
          break;
        default: {
          uint64_t random = test_ntt_tail_next_u64(&state);
          value = (fixture & 1)
              ? (int16_t)((int)(random % 5) - 2)
              : (int16_t)(random % Q);
          break;
        }
      }
      source[i] = value;
    }

    check_x86_ntt_stages(source);
  }
}
#elif defined(__AVX2__)
/* Check the actual vectors after initialization, including the inverse
 * constants that Clang reuses in reverse group order for the forward tail. */
static void test_ntt_mont_vector(__m256i lo, __m256i hi, int first,
                                 int repeat, int reverse) {
  int16_t low[16], high[16];
  memcpy(low, &lo, sizeof low);
  memcpy(high, &hi, sizeof high);
  for (int lane = 0; lane < 16; lane++) {
    int index = first + (reverse ? 15 - lane : lane) / repeat;
    int expected = (int)((ZETA[index] * 65536u) % Q);
    if (expected > Q / 2) expected -= Q;
    assert(high[lane] == expected);
    assert((uint16_t)low[lane] == (uint16_t)(expected * -3327));
  }
}

static void test_avx2_ntt_mont_factors(void) {
  ensure_ntt_roots();
  /* The GCC tables are initialized at runtime. Check their ordinary roots
   * independently of the bitrev7 and modexp helpers used at initialization. */
  int root = 1;
  for (int exponent = 0; exponent < 128; exponent++) {
    int index = 0;
    for (int bit = 0; bit < 7; bit++)
      index = (index << 1) | ((exponent >> bit) & 1);
    assert(ZETA[index] == root);
    root = (root * 17) % Q;
  }
  for (int i = 0; i < 15; i++) {
    test_ntt_mont_vector(ZETA_NTT_HEAD_MONT_LO[i], ZETA_NTT_HEAD_MONT_HI[i],
                         1 + i, 16, 0);
  }
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
  const int reverse = 1;
#else
  const int reverse = 0;
#endif
  for (int level = 0; level < 3; level++) {
    int repeat = 8 >> level;
    for (int block = 0; block < 8; block++) {
      int first = (16 << level) + block * (16 / repeat);
      test_ntt_mont_vector(MLKEM_NTT_TAIL_MONT_LO(level, block),
                           MLKEM_NTT_TAIL_MONT_HI(level, block),
                           first, repeat, reverse);
    }
  }
}

/* Check all four packed products against the scalar pair formula, including
 * the largest 12-bit wire coefficient. Each right lane visits all residues. */
static void test_avx2_encrypt_products(void) {
  poly256 a[K][K], t[K], b[K], u[K], v;
  uint64_t state = UINT64_C(0x6d6f6e742d646f74);
  ensure_ntt_roots();
  for (int fixture = 0; fixture < Q; fixture++) {
    for (int j = 0; j < K; j++) {
      for (int i = 0; i < N; i++) {
        b[j][i] = (int16_t)((fixture + i * 17 + j * 29) % Q);
        for (int row = 0; row < K; row++) {
          a[row][j][i] = fixture == 0 ? Q - 1 :
              (int16_t)(test_ntt_tail_next_u64(&state) % Q);
        }
        t[j][i] = fixture == 0 ? 4095 :
            (int16_t)(test_ntt_tail_next_u64(&state) & 4095);
      }
    }
    ntt_mul_acc4_madd_avx2(a, t, b, u, v);
    for (int row = 0; row <= K; row++) {
      poly256 expected = {0};
      for (int j = 0; j < K; j++) {
        ntt_mul_add(row == K ? t[j] : a[row][j], b[j], expected);
      }
      assert(memcmp(expected, row == K ? v : u[row], sizeof expected) == 0);
    }
  }
}

static void test_avx2_ntt_canonicalize(void) {
  poly256 values, reduced;
  for (int start = INT16_MIN; start <= INT16_MAX; start += N) {
    for (int i = 0; i < N; i++) values[i] = (int16_t)(start + i);
    /* The inverse can postpone reduction for three levels only if this
     * operation restores the bound, including for negative multiples of Q. */
    for (int i = 0; i < N; i += 16) {
      __m256i x = _mm256_loadu_si256((const __m256i *)(values + i));
      _mm256_storeu_si256((__m256i *)(reduced + i), ntt_barrett_reduce_i16x16(x));
    }
    ntt_canonicalize_signed_avx2(values);
    for (int i = 0; i < N; i++) {
      int r = (start + i) % Q;
      assert(values[i] == (r < 0 ? r + Q : r));
      assert(0 <= reduced[i] && reduced[i] <= Q);
      assert(reduced[i] % Q == values[i]);
    }
  }
}
#endif

static void check_simd_ntt(const poly256 source) {
  poly256 expected, actual;
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
#if defined(__AVX2__)
  check_x86_ntt_stages(source);
#endif
  /* Exercise the lazy inverse on canonical boundary values directly. */
  ntt_inv(source, actual);
  for (int i = 0; i < N; i++) assert(0 <= actual[i] && actual[i] < Q);
  test_ntt_scalar_reference(actual, expected);
  assert(memcmp(expected, source, sizeof expected) == 0);
#endif
  test_ntt_scalar_reference(source, expected);
  ntt(source, actual);
  for (int i = 0; i < N; i++) assert(0 <= actual[i] && actual[i] < Q);
  assert(memcmp(actual, expected, sizeof actual) == 0);
  memcpy(actual, source, sizeof actual);
  ntt(actual, actual);
  assert(memcmp(actual, expected, sizeof actual) == 0);
}

static void test_simd_ntt_against_scalar(void) {
  poly256 source = {0};
  uint64_t state = UINT64_C(0x6e74742d66756c6c);
  ensure_ntt_roots();
  for (int i = 0; i < N; i++) {
    source[i] = 1;
    check_simd_ntt(source);
    source[i] = 0;
  }
  for (unsigned fixture = 0; fixture < 1024; fixture++) {
    for (int i = 0; i < N; i++) {
      switch (fixture) {
        case 0:
          source[i] = 0;
          break;
        case 1:
          source[i] = Q - 1;
          break;
        case 2:
          source[i] = (int16_t)(i % Q);
          break;
        case 3:
          source[i] = (i & 1) ? Q - 1 : 0;
          break;
        default:
          source[i] = (int16_t)(test_ntt_tail_next_u64(&state) % Q);
          break;
      }
    }

    check_simd_ntt(source);
  }
}
#endif

#if defined(MLKEM_HAVE_NEON)
static void test_neon_arithmetic(void) {
  ensure_ntt_roots();
  for (int x = INT16_MIN; x <= INT16_MAX; x += 8) {
    int16_t v[8];
    for (int j = 0; j < 8; j++) v[j] = (int16_t)(x + j);
    vst1q_s16(v, neon_canonical(neon_center(vld1q_s16(v))));
    for (int j = 0; j < 8; j++) assert(v[j] == ((x + j) % Q + Q) % Q);
  }
  /* Check the actual multiplier and signed bound for every root and
   * every possible lazy operand, including the inverse scale. */
  for (int k = 0; k < 128; k++) {
    int z = k == 0 ? 3303 : ZETA[k];
    int16x8_t root = vdupq_n_s16((int16_t)z);
    int16x8_t factor = neon_factor(root);
    for (int x = -8 * Q; x < 8 * Q; x += 8) {
      int16_t v[8];
      for (int j = 0; j < 8; j++) v[j] = (int16_t)(x + j);
      vst1q_s16(v, neon_mul(vld1q_s16(v), root, factor));
      for (int j = 0; j < 8; j++) {
        assert(-Q < v[j] && v[j] < Q);
        assert((v[j] - (x + j) * z) % Q == 0);
      }
    }
  }

  uint64_t state = UINT64_C(0x6e656f6e646f7433);
  for (int n = 0; n < 1024; n++) {
    poly256 a[K], b[K], expected = {0}, actual;
    for (int j = 0; j < K; j++) {
      for (int i = 0; i < N; i++) {
        a[j][i] = n == 0 ? 4095 : (int16_t)(test_ntt_tail_next_u64(&state) & 4095);
        b[j][i] = n == 0 ? 4095 : (int16_t)(test_ntt_tail_next_u64(&state) & 4095);
      }
      ntt_mul_add(a[j], b[j], expected);
    }
    ntt_mul_acc3(a[0], b[0], a[1], b[1], a[2], b[2], actual);
    assert(memcmp(actual, expected, sizeof actual) == 0);
  }
}

static void test_neon_cbd(void) {
  uint8_t data[128];
  poly256 actual;
  for (int n = 0; n < 256; n++) {
    for (int i = 0; i < 128; i++) data[i] = (uint8_t)(i + n);
    sample_poly_cbd_eta2_bytes(data, actual);
    for (int i = 0; i < N; i++) {
      int x = data[i / 2] >> (4 * (i & 1));
      int a = (x & 1) + ((x >> 1) & 1);
      int b = ((x >> 2) & 1) + ((x >> 3) & 1);
      assert(actual[i] == (a + Q - b) % Q);
    }
  }
}
#endif

#if defined(MLKEM_HAVE_ARM_SHA3)
static void test_neon_shake_pairs(void) {
  /* Seeds 01...01 and 02...02 require a fourth SHAKE128 block in
   * opposite lanes of the (0,2), (1,0) pair. */
  for (int n = 0; n < 64; n++) {
    uint8_t seed[32], prf[128];
    poly256 matrix[K][K], pair[2], expected;
    memset(seed, n, sizeof seed);
    sample_matrix(seed, matrix);
    for (int i = 0; i < K; i++) {
      for (int j = 0; j < K; j++) {
        sample_ntt(seed, i, j, expected);
        assert(memcmp(matrix[i][j], expected, sizeof expected) == 0);
      }
      sample_noise_pair_neon(seed, i, pair[0], pair[1]);
      for (int lane = 0; lane < 2; lane++) {
        mlkem_prf(2, seed, sizeof seed, (uint8_t)(i + lane * K), prf);
        sample_poly_cbd_eta2_bytes(prf, expected);
        assert(memcmp(pair[lane], expected, sizeof expected) == 0);
      }
    }
  }
}
#endif

void test_ntts() {
  poly256 a,b, ntt_res, poly_res;
  for (int i = 0; i < N; i++){
    a[i] = (int16_t)i;
    b[i] = (int16_t)(1024 + i);
  }
  /* test ntt_inv(ntt(a)+ntt(b)) == a+b */
  static poly256 an, bn, sum;
  ntt(a, an);
  ntt(b, bn);
  ntt_add(an, bn, sum);
  ntt_inv(sum, ntt_res);
  poly256_add(a, b, poly_res);
  for (int i = 0; i < N; i++) {
    assert(ntt_res[i] == poly_res[i]);
  }
}

#if defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL)
static void test_sha3_256_1184_avx512vl(void) {
  uint8_t input[1184];
  uint8_t copied[1184];
  uint8_t reference[32];
  uint8_t actual[32];
  uint8_t copy_hash[32];
#if defined(__GNUC__) && !defined(__clang__)
  uint8_t suffix_hash[32];
  __m256i suffix_state4[25];
#endif

  for (unsigned fixture = 0; fixture < 256; fixture++) {
    if (fixture == 0) {
      memset(input, 0, sizeof(input));
    } else if (fixture == 1) {
      memset(input, 0xff, sizeof(input));
    } else if (fixture == 2) {
      for (size_t i = 0; i < sizeof(input); i++) {
        input[i] = (uint8_t)i;
      }
    } else if (fixture == 3) {
      for (size_t i = 0; i < sizeof(input); i++) {
        input[i] = (i & 1u) ? 0xff : 0x00;
      }
    } else {
      uint64_t x = UINT64_C(0x1184000000000000) + fixture;
      for (size_t i = 0; i < sizeof(input); i++) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x *= UINT64_C(0x2545f4914f6cdd1d);
        input[i] = (uint8_t)(x >> 56);
      }
    }

    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, input, sizeof(input));
    keccak_finalize(&ctx, 0x06);
    keccak_squeeze(&ctx, reference, sizeof(reference));
    mlkem_sha3_256_1184_avx512vl(input, actual);
    assert(memcmp(reference, actual, sizeof(reference)) == 0);
    memset(copied, 0xa5, sizeof(copied));
    memset(copy_hash, 0xa5, sizeof(copy_hash));
    sha3_256_copy_1184(copied, input, copy_hash);
    assert(memcmp(input, copied, sizeof(input)) == 0);
    assert(memcmp(reference, copy_hash, sizeof(reference)) == 0);
#if defined(__GNUC__) && !defined(__clang__)
    uint64_t prefix_state[25] = {0};
    for (int block = 0; block < 3; block++) {
      const uint8_t *p = input + (size_t)block * 136;
      for (int lane = 0; lane < 17; lane++) {
        prefix_state[lane] ^= load64_le(p + 8 * lane);
      }
      keccakf(prefix_state);
    }
    for (int lane = 0; lane < 25; lane++) {
      suffix_state4[lane] = _mm256_set_epi64x(
          (long long)~prefix_state[lane], (long long)fixture,
          (long long)lane, (long long)prefix_state[lane]);
    }
    mlkem_sha3_256_1184_suffix6_avx512vl(
        suffix_state4, input + 3 * 136, suffix_hash);
    assert(memcmp(reference, suffix_hash, sizeof(reference)) == 0);
#endif
  }
}
#endif

static void test_sample_ntt() {
  for (int idx = 0; idx < 5; idx++) {
    uint8_t seed[35];
    randombytes(seed, 32);

    int i = rand() % 256;
    int j = rand() % 256;

    int16_t out[256];
    sample_ntt(seed, i, j, out);

    for (int k = 0; k < 256; k++) {
      assert(out[k] >= 0);
      assert(out[k] < Q);
    }
  }
}

#if defined(__AVX2__) || defined(MLKEM_HAVE_NEON)
static uint64_t test_sample_ntt_parse_next_u64(uint64_t *state) {
  uint64_t x = *state;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static void test_sample_ntt_pack_pair(uint8_t out[3], unsigned d0,
                                      unsigned d1) {
  out[0] = (uint8_t)d0;
  out[1] = (uint8_t)((d0 >> 8) | (d1 << 4));
  out[2] = (uint8_t)(d1 >> 4);
}

static int test_sample_ntt_parse_scalar(const uint8_t *stream,
                                        size_t stream_len, poly256 out,
                                        int count) {
  for (size_t pos = 0; pos + 3 <= stream_len && count < N; pos += 3) {
    unsigned d0 = (unsigned)stream[pos] |
                  (((unsigned)stream[pos + 1] & 0x0fu) << 8);
    unsigned d1 = ((unsigned)stream[pos + 1] >> 4) |
                  ((unsigned)stream[pos + 2] << 4);
    if (d0 < Q) out[count++] = (int16_t)d0;
    if (d1 < Q && count < N) out[count++] = (int16_t)d1;
  }
  return count;
}

typedef struct {
  uint64_t before[4];
  poly256 values;
  uint64_t after[4];
} test_sample_ntt_parse_buffer;

static void test_sample_ntt_parse_case(const uint8_t *stream,
                                       size_t stream_len, int initial_count) {
  test_sample_ntt_parse_buffer expected;
  test_sample_ntt_parse_buffer actual;
  memset(&expected, 0xa5, sizeof(expected));
  memset(&actual, 0xa5, sizeof(actual));

  int expected_count = test_sample_ntt_parse_scalar(
      stream, stream_len, expected.values, initial_count);
  int actual_count = sample_ntt_parse_stream(
      stream, stream_len, actual.values, initial_count);

  assert(actual_count == expected_count);
  assert(memcmp(actual.before, expected.before, sizeof(actual.before)) == 0);
  assert(memcmp(actual.after, expected.after, sizeof(actual.after)) == 0);
  assert(memcmp(actual.values, expected.values,
                (size_t)actual_count * sizeof(actual.values[0])) == 0);
}

#if defined(__AVX2__)
/* The first Keccak lane belongs to H(pk). Each other lane produces
 * exactly 21 words per rate, including a final unpaired word. */
static void test_hash_matrix_x3_store_block(void) {
  uint64_t stream[3][63] = {{0}};
  __m256i st[25];

  for (int block = 0; block < 3; block++) {
    for (int word = 0; word < 25; word++) {
      uint64_t tag = (uint64_t)(block * 100 + word);
      st[word] = _mm256_set_epi64x(3000 + tag, 2000 + tag, 1000 + tag, tag);
    }
    hash_matrix_x3_store_block(stream, block, st);
  }
  for (int lane = 0; lane < 3; lane++) {
    for (int i = 0; i < 63; i++) {
      uint64_t expected = (uint64_t)((lane + 1) * 1000 + (i / 21) * 100 + i % 21);
      assert(stream[lane][i] == expected);
    }
  }
}

static void test_hash_matrix_x3_avx2(void) {
  uint8_t ek[1184], hash[32], expected[32];
  const uint8_t *rho = ek + K * 384;
  poly256 matrix[K][K], entry;
  for (int n = 0; n < 256; n++) {
    for (size_t i = 0; i < sizeof ek; i++) ek[i] = (uint8_t)(i * 37 + n);
    struct wipe_record wipes[] = {{"scratch", 30 * sizeof(__m256i), 1}, {0}};
    expected_wipes = wipes;
    sha3_256_sample_matrix_x3_avx2(ek, rho, matrix, hash);
    require_wipes();

    sha3_256(ek, sizeof ek, expected);
    assert(memcmp(hash, expected, sizeof hash) == 0);
    for (int row = 0; row < K; row++) {
      for (int col = 0; col < K; col++) {
        sample_ntt(rho, row, col, entry);
        assert(memcmp(matrix[row][col], entry, sizeof entry) == 0);
      }
    }
  }
}

#endif

#if defined(MLKEM_HAVE_ARM_SHA3)
/* One stream absorbs exactly nine blocks, even if any of the three
 * independent matrix streams needs a fourth block. Exercise both modes
 * against the separate hash and matrix routines with nonuniform inputs. */
static void test_neon_matrix_hash(void) {
  unsigned refills = 0;
  for (int n = 0; n < 256; n++) {
    uint8_t ek[1184], zct[32 + 1088], want[32], got[32];
    uint8_t input[34], stream[504];
    poly256 matrix[K][K], actual[K][K], tmp;
    for (size_t i = 0; i < sizeof ek; i++) ek[i] = (uint8_t)(i * 37 + n);
    for (size_t i = 0; i < sizeof zct; i++) zct[i] = (uint8_t)(i * 73 + n * 3);
    memcpy(input, ek + K * 384, 32);
    input[32] = 2;
    for (int col = 0; col < K; col++) {
      input[33] = (uint8_t)col;
      shake128(input, sizeof input, stream, sizeof stream);
      if (test_sample_ntt_parse_scalar(stream, sizeof stream, tmp, 0) < N)
        refills |= 1u << col;
    }
    sample_matrix(ek + K * 384, matrix);
    sample_matrix_hash_neon(ek + K * 384, ek, NULL, actual, got);
    sha3_256(ek, sizeof ek, want);
    assert(memcmp(got, want, sizeof want) == 0);
    assert(memcmp(actual, matrix, sizeof matrix) == 0);

    sample_matrix_hash_neon(ek + K * 384, zct + 32, zct, actual, got);
    shake256(zct, sizeof zct, want, sizeof want);
    assert(memcmp(got, want, sizeof want) == 0);
    assert(memcmp(actual, matrix, sizeof matrix) == 0);
  }
  assert(refills == 7);
}
#endif

static void test_sample_ntt_parse_stream_simd(void) {
  static const size_t stream_lengths[] = {
      0, 1, 2, 3, 5, 6, 11, 12, 15, 16, 23, 24, 25, 47, 48, 55, 56, 59, 60,
      167, 168, 169, 503, 504};
  static const int initial_counts[] = {
      0, 1, 7, 8, 223, 224, 225, 239, 240, 241, 247, 248, 249, 255, 256};
  uint8_t stream[504];
  uint64_t state = UINT64_C(0x72656a656374696f);

#if defined(__AVX2__)
  for (unsigned mask = 0; mask < 256; mask++) {
    unsigned pos = 0;
    for (unsigned i = 0; i < 8; i++) {
      if (mask & (1u << i)) {
        assert(sample_ntt_parse_idx_avx2[mask][pos] == 2 * i);
        pos++;
      }
    }
    for (; pos < 8; pos++) assert(sample_ntt_parse_idx_avx2[mask][pos] == 0xff);
    /* Exercise the narrow loop and each of the four mask bytes of the
     * wide loop independently, including the last legal output store. */
    for (unsigned group = 0; group < 4; group++) {
      uint8_t block[56] = {0};
      for (unsigned i = 0; i < 32; i += 2) {
        unsigned bits = (i / 8 == group ? mask : 0x5a) >> (i % 8);
        test_sample_ntt_pack_pair(block + 3 * (i / 2),
                                  bits & 1 ? i : Q, bits & 2 ? i + 1 : Q);
      }
      test_sample_ntt_parse_case(block, sizeof(block), N - 32);
      if (group == 0) test_sample_ntt_parse_case(block, 16, N - 8);
    }
  }
#endif
#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
  /* Both overlapping loads must preserve the accepted lane order for
   * every mask, even at the last full store of the output buffer. */
  for (unsigned mask = 0; mask < 256; mask++) {
    uint8_t block[24];
    for (int j = 0; j < 16; j += 2) {
      unsigned bits = mask >> (j % 8);
      test_sample_ntt_pack_pair(block + 3 * (j / 2),
                                bits & 1 ? j : Q, bits & 2 ? j + 1 : Q);
    }
    test_sample_ntt_parse_case(block, sizeof block, N - 16);
  }
#endif
  for (unsigned fixture = 0; fixture < 4096; fixture++) {
    if (fixture == 0) {
      memset(stream, 0, sizeof(stream));
    } else if (fixture == 1) {
      memset(stream, 0xff, sizeof(stream));
    } else if (fixture == 2) {
      for (size_t pair = 0; pair < sizeof(stream) / 3; pair++) {
        static const unsigned boundary[] = {Q - 1, Q, 0, 0xfff};
        test_sample_ntt_pack_pair(stream + 3 * pair,
                                  boundary[pair & 3u],
                                  boundary[(pair + 1) & 3u]);
      }
    } else if (fixture == 3) {
      for (size_t pair = 0; pair < sizeof(stream) / 3; pair++) {
        test_sample_ntt_pack_pair(stream + 3 * pair,
                                  (unsigned)(pair * 73u) & 0xfffu,
                                  (unsigned)(pair * 151u + 1u) & 0xfffu);
      }
    } else {
      for (size_t i = 0; i < sizeof(stream); i++) {
        stream[i] = (uint8_t)test_sample_ntt_parse_next_u64(&state);
      }
    }

    test_sample_ntt_parse_case(stream, sizeof(stream), 0);
    if (fixture < 1024) {
      for (size_t len = 0;
           len < sizeof(stream_lengths) / sizeof(stream_lengths[0]); len++) {
        for (size_t count = 0;
             count < sizeof(initial_counts) / sizeof(initial_counts[0]);
             count++) {
          test_sample_ntt_parse_case(
              stream, stream_lengths[len], initial_counts[count]);
        }
      }
    }
  }
}
#endif

#if defined(__AVX2__)
static void test_matrix_refills(void) {
  /* Derive each matrix entry directly from SHAKE128 and scalar parsing.
   * Require at least one real fourth block in every matrix position. */
  unsigned refills = 0;
  for (unsigned n = 0; n < 256; n++) {
    uint8_t input[34], blocks[4 * 168];
    poly256 matrix[K][K], want;
    memset(input, n, 32);
    sample_matrix(input, matrix);
    for (int i = 0; i < K; i++) {
      for (int j = 0; j < K; j++) {
        input[32] = (uint8_t)i;
        input[33] = (uint8_t)j;
        shake128(input, sizeof input, blocks, sizeof blocks);
        int count = test_sample_ntt_parse_scalar(blocks, 504, want, 0);
        if (count < N) {
          refills |= 1u << (i * K + j);
          count = test_sample_ntt_parse_scalar(blocks + 504, 168, want, count);
        }
        assert(count == N);
        assert(memcmp(matrix[i][j], want, sizeof want) == 0);
      }
    }
  }
  assert(refills == (1u << (K * K)) - 1);
}
#endif

#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
static void test_repeated_refills(const uint8_t stream[8][504],
                                  const __m512i st[25]) {
  test_sample_ntt_parse_buffer got[8], want[8];
  int16_t *out[8];
  int count[8];
  memset(got, 0xa5, sizeof got);
  memcpy(want, got, sizeof got);
  for (int lane = 0; lane < 8; lane++) {
    uint64_t state[25];
    for (int word = 0; word < 25; word++) {
      uint64_t v[8];
      memcpy(v, &st[word], sizeof v);
      state[word] = v[lane];
    }
    /* With at most 112 coefficients per block the low cursors force
     * multiple iterations. The last lane must remain untouched. */
    out[lane] = got[lane].values;
    int cursor = count[lane] = lane == 7 ? N : lane * 40;
    while (cursor < N) {
      keccakf(state);
      cursor = test_sample_ntt_parse_scalar((const uint8_t *)state, 168,
                                            want[lane].values, cursor);
    }
  }
  sample_ntt8_refill_lanes(stream, st, out, count);
  for (int lane = 0; lane < 8; lane++) assert(count[lane] == N);
  assert(memcmp(got, want, sizeof got) == 0);
}

static void test_keccakf8_matrix_asm(void) {
  int saw_refill = 0;

  for (unsigned fixture = 0; fixture < 64; fixture++) {
    uint8_t seed[32];
    __m512i want_st[25];
    __m512i got_st[25];
    uint8_t want_stream[8][504];
    uint8_t got_stream[8][504];
    poly256 got_matrix[K][K];
    poly256 want_poly;

    for (unsigned i = 0; i < sizeof(seed); i++) {
      seed[i] = (uint8_t)(fixture * 73u + i * 29u + (i >> 1));
    }
    for (int lane = 0; lane < 25; lane++) {
      want_st[lane] = _mm512_setzero_si512();
    }
    want_st[0] = _mm512_set1_epi64((long long)load64_le(seed + 0));
    want_st[1] = _mm512_set1_epi64((long long)load64_le(seed + 8));
    want_st[2] = _mm512_set1_epi64((long long)load64_le(seed + 16));
    want_st[3] = _mm512_set1_epi64((long long)load64_le(seed + 24));
    want_st[4] = _mm512_set_epi64(
        0x1f0102LL, 0x1f0002LL, 0x1f0201LL, 0x1f0101LL,
        0x1f0001LL, 0x1f0200LL, 0x1f0100LL, 0x1f0000LL);
    want_st[20] = _mm512_set1_epi64((long long)(0x80ULL << 56));
    for (int block = 0; block < 3; block++) {
      keccakf8(want_st);
      sample_ntt8_store_block(want_stream, (size_t)block * 168, want_st);
    }

    mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512(
        seed, got_st, got_stream);
    assert(memcmp(got_st + 21, want_st + 21,
                  4 * sizeof(got_st[0])) == 0);
    assert(memcmp(got_stream, want_stream, sizeof(got_stream)) == 0);
    if (fixture == 0) test_repeated_refills(got_stream, want_st);
    for (int lane = 0; lane < 8; lane++) {
      if (sample_ntt_parse_stream(got_stream[lane], sizeof(got_stream[lane]),
                                  want_poly, 0) < N) {
        saw_refill = 1;
      }
    }

    sample_matrix(seed, got_matrix);
    for (int row = 0; row < K; row++) {
      for (int col = 0; col < K; col++) {
        sample_ntt(seed, row, col, want_poly);
        assert(memcmp(got_matrix[row][col], want_poly,
                      sizeof(want_poly)) == 0);
      }
    }
  }
  assert(saw_refill);
}
#endif

#if defined(__AVX2__)
static void test_sample_ntt_cmpgt_epi16_avx2(void) {
  int16_t input[16];
  int16_t got[16];
  const __m256i bound = _mm256_set1_epi16(Q);

  for (int base = 0; base < 4096; base += 16) {
    for (int lane = 0; lane < 16; lane++) {
      input[lane] = (int16_t)(base + lane);
    }
    __m256i values = _mm256_loadu_si256((const __m256i *)(const void *)input);
    __m256i result = sample_ntt_cmpgt_epi16_avx2(bound, values);
    _mm256_storeu_si256((__m256i *)(void *)got, result);
    for (int lane = 0; lane < 16; lane++) {
      assert(got[lane] == (input[lane] < Q ? -1 : 0));
    }
  }
}
#endif

#if defined(__AVX2__) && defined(__AVX512F__)
static uint64_t test_eta2x7_next_u64(uint64_t *state) {
  uint64_t x = *state;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static void test_sample_poly_cbd_eta2_scalar(const uint8_t data[128],
                                             poly256 out) {
  for (int i = 0; i < N / 8; i++) {
    uint32_t t = load32_le(data + 4 * i);
    uint32_t d = t & UINT32_C(0x55555555);
    d += (t >> 1) & UINT32_C(0x55555555);
    for (int j = 0; j < 8; j++) {
      int a = (int)((d >> (4 * j)) & 3u);
      int b = (int)((d >> (4 * j + 2)) & 3u);
      int value = a - b;
      out[8 * i + j] = (int16_t)(value < 0 ? value + Q : value);
    }
  }
}

static void test_avx512_encrypt_prf_cbd_eta2x7(void) {
  uint8_t seed[32];
  uint8_t stream[64 * ETA2];
  poly256 got[7];
  poly256 expected;
  uint64_t state = UINT64_C(0x6574613278372d32);

  for (unsigned fixture = 0; fixture < 4096; fixture++) {
    for (size_t i = 0; i < sizeof(seed); i++) {
      switch (fixture) {
        case 0:
          seed[i] = 0;
          break;
        case 1:
          seed[i] = UINT8_MAX;
          break;
        case 2:
          seed[i] = (uint8_t)i;
          break;
        case 3:
          seed[i] = (uint8_t)(UINT8_MAX - i);
          break;
        default:
          seed[i] = (uint8_t)test_eta2x7_next_u64(&state);
          break;
      }
    }

    mlkem_encrypt_prf_cbd_eta2_32(seed, got[0], got[1], got[2], got[3],
                                  got[4], got[5], got[6]);
    for (int output = 0; output < 7; output++) {
      mlkem_prf(ETA2, seed, sizeof(seed), (uint8_t)output, stream);
      test_sample_poly_cbd_eta2_scalar(stream, expected);
      if (memcmp(got[output], expected, sizeof(expected)) != 0) {
        fprintf(stderr,
                "AVX-512 x7 PRF/CBD mismatch at fixture %u output %d\n",
                fixture, output);
        exit(EXIT_FAILURE);
      }
    }
  }
}
#if defined(__clang__)
static void test_keccakf8_sparse_eta2x7_final16(void) {
  const uint64_t final_pad = UINT64_C(0x80) << 56;
  uint64_t rng = UINT64_C(0x78372d66696e616c);

  for (unsigned fixture = 0; fixture < 256; fixture++) {
    uint8_t seed[32];
    uint8_t nonce[8];
    uint64_t expected[8][25] = {{0}};
    __m512i got[16];

    for (size_t i = 0; i < sizeof(seed); i++) {
      if (fixture == 0) {
        seed[i] = 0;
      } else if (fixture == 1) {
        seed[i] = UINT8_MAX;
      } else {
        seed[i] = (uint8_t)test_eta2x7_next_u64(&rng);
      }
    }
    for (size_t lane = 0; lane < sizeof(nonce); lane++) {
      nonce[lane] = (uint8_t)(fixture * 29u + lane * 71u);
      for (int word = 0; word < 4; word++) {
        expected[lane][word] = load64_le(seed + 8 * word);
      }
      expected[lane][4] = (uint64_t)nonce[lane] | (UINT64_C(0x1f) << 8);
      expected[lane][16] = final_pad;
      keccakf(expected[lane]);
    }

    keccakf8_sparse_eta2x7_32(seed, nonce, got);
    for (int word = 0; word < 16; word++) {
      uint64_t lanes[8];
      _mm512_storeu_si512((void *)lanes, got[word]);
      for (int lane = 0; lane < 8; lane++) {
        if (lanes[lane] != expected[lane][word]) {
          fprintf(stderr,
                  "Clang sparse x7 final16 mismatch at fixture %u word %d lane %d\n",
                  fixture, word, lane);
          exit(EXIT_FAILURE);
        }
      }
    }
  }
}
#endif

#endif

#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
/* Sweep every input in each lane, including 12-bit values above Q.
 * Exact-length buffers let ASan catch overreads at the final vector. */
static void test_neon_codec(int d) {
  const int limit = d == 12 ? 4096 : Q;
  uint8_t packed[N * d / 8], expected[N * d / 8];
  uint16_t values[N];
  poly256 input, decoded;
  for (int offset = 0; offset < limit; offset++) {
    for (int i = 0; i < N; i++) {
      int x = (offset + i * 37) % limit;
      input[i] = (int16_t)x;
      values[i] = d == 12 ? x : (((x << d) + Q / 2) / Q) & ((1 << d) - 1);
    }
    byte_encode_u16(d, values, expected);
    if (d == 12) byte_encode(d, input, packed);
    else if (d == 10) compress_encode_poly_d10_neon(input, packed);
    else compress_encode_poly_d4_neon(input, packed);
    assert(memcmp(packed, expected, sizeof packed) == 0);
    if (d == 12) byte_decode(d, packed, decoded);
    else decompress_decode_poly(d, packed, decoded);
    for (int i = 0; i < N; i++) {
      int want = d == 12 ? values[i] : (values[i] * Q + (1 << (d - 1))) >> d;
      assert(decoded[i] == want);
    }
  }
}
#endif

static void test_byte_encode() {
  /* Check the packed byte order independently of the decoder. Exercise
   * every 12-bit value and guard both ends of the unaligned output. */
  for (int start = 0; start < 4096; start += N) {
    poly256 f;
    uint8_t buf[384 + 2];
    memset(buf, 0xa5, sizeof buf);
    for (int i = 0; i < N; i++) f[i] = (int16_t)(start + i);
    byte_encode(12, f, buf + 1);
    assert(buf[0] == 0xa5 && buf[385] == 0xa5);
    for (int j = 0; j < N / 2; j++) {
      uint32_t v = f[2 * j] | ((uint32_t)f[2 * j + 1] << 12);
      for (int k = 0; k < 3; k++)
        assert(buf[1 + 3 * j + k] == (uint8_t)(v >> (8 * k)));
    }
  }

  {
    poly256 f, f_decoded;
    memset(f, 0, sizeof(f));
    for (int i = 0; i < N/2; i++) {
      f[i] = 1;
    }
    uint8_t out[32];
    memset(out, 0, sizeof(out));

    byte_encode(1, f, out);
    byte_decode(1, out, f_decoded);

    for(int i=0; i<N; i++){
      /* Because d=1, we only care about (f[i] & 1). But let's assume f[i] was 0 or 1 anyway. */
      assert(f_decoded[i] == (f[i] & 1));
    }
  }

  {
    poly256 f, f_decoded;
    memset(f, 0, sizeof(f));
    /* fill random values in [0..4095] */
    for(int i=0; i<N; i++){
      f[i] = rand() & 0xFFF;  /* 12 bits of randomness */
    }

    /* output array has 256 * 12 bits => 3072 bits => 384 bytes */
    uint8_t out[384];
    memset(out, 0, sizeof(out));

    byte_encode(12, f, out);
    byte_decode(12, out, f_decoded);

    for(int i=0; i<N; i++){
      /* Because d=12, we only care about the lower 12 bits.
         But we stored that in f[i] anyway, so just compare directly. */
      assert( (f_decoded[i] & 0xFFF) == (f[i] & 0xFFF) );
    }
  }
}

void test_kpke() {
  /* Keygen with a known seed */
  uint8_t seed[32] = {
    'S','E','E','D','S','E','E','D','S','E','E','D','S','E','E','D',
    'S','E','E','D','S','E','E','D','S','E','E','D','S','E','E','D'
  };
  uint8_t ek_pke[K * 384 + 32];
  uint8_t dk_pke[K * 384];
  kpke_keygen(seed, ek_pke, dk_pke);

  /* Message + ephemeral randomness */
  const char *msg_str = "This is a demonstration message.";
  size_t msg_len = strlen(msg_str);
  uint8_t msg[64];
  memset(msg,0,sizeof(msg));
  memcpy(msg,msg_str,msg_len);

  uint8_t r[32] = {
    'R','A','N','D','R','A','N','D','R','A','N','D','R','A','N','D',
    'R','A','N','D','R','A','N','D','X','X','X','X','X','X','X','X'
  };

  /* Encrypt */
  uint8_t ct[4096];
  size_t ct_len = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  kpke_encrypt(ek_pke, msg, 32, r, 32, ct, 0);

  /* Decrypt */
  uint8_t decrypted[64];
  size_t dlen = 0;
  kpke_decrypt(dk_pke, ct, ct_len, decrypted, &dlen);
  printf("Original:  %s\n", msg_str);
  printf("Decrypted: %.*s\n", 32, decrypted);
  assert(memcmp(msg, decrypted, 32) == 0); //Added assertion
}

void test_mlkem() {
  uint8_t ek[K*384+32];
  uint8_t dk[768*K+96];
  mlkem_keygen(NULL, NULL, ek, dk);

  uint8_t k1[32], c[4096];
  size_t clen=0;
  mlkem_encaps(ek, NULL, k1, c, &clen);
  uint8_t k2[32];
  mlkem_decaps(c, clen, dk, k2);
  assert(memcmp(k1,k2,32)==0);
}

/* NIST ACVP ML-KEM-768 keyGen internalProjection vector. */


/* The fused SIMD recovery helpers are what decapsulation calls on AVX2 and
   AVX-512; check every coefficient in every lane position, not just bit zero of
   the message. */
static void test_recover_bits_helpers(void) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  for (int x = 0; x < Q; x++) {
    __m512i v = _mm512_set1_epi16((int16_t)x);
    uint32_t bits = ntt_recover_bits_i16x32_avx512(v);
    int expected = ((2 * x + (Q / 2)) / Q) & 1;
    if (bits != (expected ? 0xffffffffu : 0u)) {
      fprintf(stderr, "recover_bits_avx512(%d) = %08x\n", x, bits);
      exit(1);
    }
  }
#elif defined(__AVX2__)
  for (int x = 0; x < Q; x++) {
    __m256i v = _mm256_set1_epi32(x);
    uint8_t bits = recover_bits_i32x8_avx2(v);
    int expected = ((2 * x + (Q / 2)) / Q) & 1;
    if (bits != (expected ? 0xffu : 0u)) {
      fprintf(stderr, "recover_bits_avx2(%d) = %02x\n", x, bits);
      exit(1);
    }
  }
#endif
}


/* FIPS 203 ACVP vectors (NIST ACVP-Server, ML-KEM-768 internalProjection):
   key generation from d || z, encapsulation from m, and decapsulation
   including the implicit-rejection cases.  The vectors are generated into
   acvp_mlkem768_vectors.h by scripts/generate_acvp_vectors.py. */
#include "acvp_mlkem768_vectors.h"

static void hex_to_bytes(uint8_t *out, const char *hex, size_t len) {
  for (size_t i = 0; i < len; i++) {
    unsigned hi = (unsigned)(hex[2 * i] <= '9' ? hex[2 * i] - '0'
                                               : (hex[2 * i] | 32) - 'a' + 10);
    unsigned lo = (unsigned)(hex[2 * i + 1] <= '9' ? hex[2 * i + 1] - '0'
                                                   : (hex[2 * i + 1] | 32) - 'a' + 10);
    out[i] = (uint8_t)((hi << 4) | lo);
  }
}

static void test_acvp_vectors(void) {
  uint8_t ek[1184], dk[2400], ct[1088], ss[32], want[2400], coins[64];
  enum { KG = sizeof(acvp_keygen_cases) / sizeof(acvp_keygen_cases[0]),
         EN = sizeof(acvp_encaps_cases) / sizeof(acvp_encaps_cases[0]),
         DE = sizeof(acvp_decaps_cases) / sizeof(acvp_decaps_cases[0]) };

  for (size_t i = 0; i < KG; i++) {
    hex_to_bytes(coins, acvp_keygen_cases[i][0], 32);      /* d */
    hex_to_bytes(coins + 32, acvp_keygen_cases[i][1], 32); /* z */
    mlkem_keygen_derand(coins, ek, dk);
    hex_to_bytes(want, acvp_keygen_cases[i][2], sizeof(ek));
    if (memcmp(ek, want, sizeof(ek)) != 0) {
      fprintf(stderr, "ACVP keygen %zu: public key mismatch\n", i);
      exit(1);
    }
    hex_to_bytes(want, acvp_keygen_cases[i][3], sizeof(dk));
    if (memcmp(dk, want, sizeof(dk)) != 0) {
      fprintf(stderr, "ACVP keygen %zu: secret key mismatch\n", i);
      exit(1);
    }
  }
  for (size_t i = 0; i < EN; i++) {
    hex_to_bytes(ek, acvp_encaps_cases[i][0], sizeof(ek));
    hex_to_bytes(coins, acvp_encaps_cases[i][1], 32); /* m */
    mlkem_encaps_derand(ek, coins, ss, ct, NULL);
    hex_to_bytes(want, acvp_encaps_cases[i][2], sizeof(ct));
    if (memcmp(ct, want, sizeof(ct)) != 0) {
      fprintf(stderr, "ACVP encaps %zu: ciphertext mismatch\n", i);
      exit(1);
    }
    hex_to_bytes(want, acvp_encaps_cases[i][3], 32);
    if (memcmp(ss, want, 32) != 0) {
      fprintf(stderr, "ACVP encaps %zu: shared secret mismatch\n", i);
      exit(1);
    }
  }
  for (size_t i = 0; i < DE; i++) {
    hex_to_bytes(dk, acvp_decaps_cases[i][0], sizeof(dk));
    hex_to_bytes(ct, acvp_decaps_cases[i][1], sizeof(ct));
    mlkem_decaps(ct, sizeof(ct), dk, ss);
    hex_to_bytes(want, acvp_decaps_cases[i][2], 32);
    if (memcmp(ss, want, 32) != 0) {
      fprintf(stderr, "ACVP decaps %zu: shared secret mismatch\n", i);
      exit(1);
    }
  }
  printf("ACVP: %d keygen, %d encaps, %d decaps cases match\n", KG, EN, DE);
}

/* FIPS 203 4.2.1: Compress_1(x) = 1 exactly for 833 <= x <= 2496, i.e. for
   every coefficient the message recovery must reproduce
   ((2x + 1664) / 3329) & 1.  This walks all 3329 values in all three code
   paths (scalar, AVX2, AVX-512) that the build enables. */
static void test_recover_message_boundary(void) {
  poly256 w;
  uint8_t bits[32];
  for (int x = 0; x < Q; x++) {
    for (int i = 0; i < N; i++) w[i] = 0;
    w[0] = (int16_t)x;
    mlkem_recover_message(w, bits);
    int expected = ((2 * x + (Q / 2)) / Q) & 1;
    int got = bits[0] & 1;
    if (got != expected) {
      fprintf(stderr,
              "recover_message(%d) = %d, FIPS 203 says %d\n", x, got, expected);
      exit(1);
    }
  }
  printf("recover_message: all %d coefficients match Compress_1\n", Q);
}

static void test_rejection_selection(void) {
  uint8_t a[1088] = {0}, b[1088] = {0};
  uint8_t k[32], j[32], result[32];
  for (size_t i = 0; i < sizeof(k); i++) {
    k[i] = (uint8_t)(i * 7);
    j[i] = (uint8_t)~k[i];
  }
  for (size_t pos = 0; pos <= sizeof(a); pos++) {
    if (pos < sizeof(a)) b[pos] = (uint8_t)(1u << (pos % 8));
    uint32_t diff = mlkem_ct_diff(a, b, sizeof(a));
    mlkem_ct_select(result, k, j, mlkem_ct_mask(diff));
    if (memcmp(result, pos == sizeof(a) ? k : j, sizeof(result))) {
      fprintf(stderr, "implicit rejection selection mismatch at %zu\n", pos);
      exit(1);
    }
    if (pos < sizeof(a)) b[pos] = 0;
  }
  puts("implicit rejection selection passed for equality and all 1088 positions");
}

#if defined(MLKEM_ENABLE_X86_DECISION_ASM)
/* Cover every ciphertext bit with nonzero, unaligned byte strings. */
static void test_x86_decision(void) {
  _Alignas(64) uint8_t a[1089], b[1091], k[33], j[35], out[34];
  for (size_t i = 0; i < 1088; i++) a[i + 1] = b[i + 3] = (uint8_t)(37 * i + 5);
  for (size_t i = 0; i < 32; i++) {
    k[i + 1] = (uint8_t)(13 * i + 7);
    j[i + 3] = (uint8_t)(19 * i + 3);
  }
  for (size_t bit = 0; bit <= 1088 * 8; bit++) {
    int mismatch = bit < 1088 * 8;
    if (mismatch) b[3 + bit / 8] ^= (uint8_t)(1u << (bit % 8));
    memset(out, 0xa5, sizeof(out));
    mlkem_decide_x86(a + 1, b + 3, k + 1, j + 3, out + 1);
    if (out[0] != 0xa5 || out[33] != 0xa5 ||
        memcmp(out + 1, mismatch ? j + 3 : k + 1, 32)) {
      fprintf(stderr, "x86 decision or output boundary mismatch at bit %zu\n", bit);
      exit(1);
    }
    if (mismatch) b[3 + bit / 8] = a[1 + bit / 8];
  }
  puts("x86 decision passed for equality and all 8704 bit positions");
}
#endif

static void test_cleanse(void) {
  uint8_t buf[1538];
  static const size_t lengths[] = {0, 1, 32, 33, 64, 128, 200, 512, 1088, 1536};
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
    memset(buf, 0xa5, sizeof(buf));
    mlkem_cleanse(buf + 1, lengths[i]);
    for (size_t j = 0; j < sizeof(buf); j++) {
      if (buf[j] != (j > 0 && j <= lengths[i] ? 0 : 0xa5)) {
        fprintf(stderr, "cleanse mismatch for length %zu at %zu\n", lengths[i], j);
        exit(1);
      }
    }
  }
  puts("cleanse cleared the requested ranges and preserved guard bytes");
}

static void test_rejection_cleanup(void) {
  static const size_t lengths[] = {0, 103, 104, 105, 1087, 1088, 1089};
  uint8_t input[32 + 1089], got[32], want[32];
  for (size_t i = 0; i < sizeof(input); i++) input[i] = (uint8_t)(i * 13 + 7);
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
    size_t len = lengths[i];
    struct wipe_record fixed[] = {{"st", 25 * sizeof(uint64_t), 1}, {0}};
    struct wipe_record variable[] = {{"ctx", sizeof(keccak_ctx), 1}, {0}};
    shake256(input, 32 + len, want, sizeof(want));
    expected_wipes = len == 1088 ? fixed : variable;
    mlkem_rejection_key(input, input + 32, len, got);
    require_wipes();
    if (memcmp(got, want, sizeof(got)) != 0) {
      fprintf(stderr, "rejection derivation mismatch at length %zu\n", len);
      exit(1);
    }
  }
}

static void test_kem_cleanup(void) {
#if !defined(USE_PQCLEAN_AVX2_BACKEND) && !defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  uint8_t coins[64] = {1}, ek[1184], dk[2400], ct[1088], ss[32];
  struct wipe_record keygen[] = {
    {"domain_seed", 33, 1}, {"ghash", 64, 1}, {"shat", 1536, 1},
    {"ehat", 1536, 1}, {0}
  };
  struct wipe_record encaps[] = {
    {"key_copy", 32, 1}, {"ghash", 64, 1}, {"inbuf", 64, 1}, {"rhat", 1536, 1},
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && defined(__GNUC__)
    {"e1_i8", 768, 1}, {"e2_i8", 256, 1},
#else
    {"e1", 1536, 1}, {"e2", 512, 1},
#endif
    {"u", 1536, 1}, {"v", 512, 1}, {0}
  };
  int cached = MLKEM_INTERNAL_CACHES_ENABLED;
  mlkem_set_internal_caches_enabled(0);
  expected_wipes = keygen;
  mlkem_keygen_derand(coins, ek, dk);
  require_wipes();
  expected_wipes = encaps;
  mlkem_encaps_derand(ek, coins + 32, ss, ct, NULL);
  require_wipes();
  for (int i = 0; i < 2; i++) {
    struct wipe_record decaps[] = {
      {"shat", 1536, 1}, {"w", 512, 1}, {"mdash", 32, 1}, {"ghash", 64, 1},
      {"cdash", 1088, 1}, {"kbar", 32, 1},
#if !defined(MLKEM_ENABLE_X86_DECISION_ASM)
      {"diff", 4, 1},
#endif
#if defined(__AVX2__) && !defined(__AVX512F__)
      {"prepared_rhat", 1536, 1}, {"prepared_e1", 1536, 1}, {"prepared_e2", 512, 1},
#elif defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && defined(__GNUC__)
      {"rhat", 1536, 1}, {"e1_i8", 768, 1}, {"e2_i8", 256, 1},
#else
      {"rhat", 1536, 1}, {"e1", 1536, 1}, {"e2", 512, 1},
#endif
      {"reencryption_coins", 32, 1}, {"u", 1536, 2}, {"v", 512, 2}, {0}
    };
    expected_wipes = decaps;
    mlkem_decaps_ct(ct, dk, ss);
    require_wipes();
    ct[0] ^= 1;
  }
  mlkem_set_internal_caches_enabled(cached);
  puts("keygen, encapsulation and both decapsulation cases cleared scratch");
#endif
}

static void test_mlkem_fips203_keygen(void) {
  static const uint8_t d[32] = {
    0xe3, 0x4a, 0x70, 0x1c, 0x4c, 0x87, 0x58, 0x2f,
    0x42, 0x26, 0x4e, 0xe4, 0x22, 0xd3, 0xc6, 0x84,
    0xd9, 0x76, 0x11, 0xf2, 0x52, 0x3e, 0xfe, 0x0c,
    0x99, 0x8a, 0xf0, 0x50, 0x56, 0xd6, 0x93, 0xdc,
  };
  static const uint8_t z[32] = {
    0xa8, 0x57, 0x68, 0xf3, 0x48, 0x6b, 0xd3, 0x2a,
    0x01, 0xbf, 0x9a, 0x8f, 0x21, 0xea, 0x93, 0x8e,
    0x64, 0x8e, 0xae, 0x4e, 0x54, 0x48, 0xc3, 0x4c,
    0x3e, 0xb8, 0x88, 0x20, 0xb1, 0x59, 0xee, 0xdd,
  };
  static const uint8_t expected_ek_digest[16] = {
    0x4d, 0x7f, 0x73, 0x25, 0x50, 0x3c, 0x06, 0xf0,
    0xcb, 0xfa, 0xc8, 0xcd, 0x87, 0x44, 0x89, 0x4f,
  };
  uint8_t coins[64];
  uint8_t ek[K * 384 + 32];
  uint8_t dk[768 * K + 96];
  uint8_t ek_digest[16];
  uint8_t h[32];

  memcpy(coins, d, sizeof(d));
  memcpy(coins + sizeof(d), z, sizeof(z));
  mlkem_keygen_derand(coins, ek, dk);
  shake256(ek, sizeof(ek), ek_digest, sizeof(ek_digest));
  assert(memcmp(ek_digest, expected_ek_digest, sizeof(ek_digest)) == 0);

  assert(memcmp(dk + K * 384, ek, sizeof(ek)) == 0);
  pq_sha3_256(h, ek, sizeof(ek));
  assert(memcmp(dk + K * 384 + sizeof(ek), h, sizeof(h)) == 0);
  assert(memcmp(dk + sizeof(dk) - sizeof(z), z, sizeof(z)) == 0);
}

#if defined(__AVX2__) && defined(__AVX512F__) && !defined(__clang__)
static void test_keccakf8_sparse_32(void) {
  const uint64_t final_pad = UINT64_C(0x80) << 56;

  for (unsigned fixture = 0; fixture < 256; fixture++) {
    uint8_t seed[32];
    uint8_t mixed_seed[32];
    uint8_t nonce[8];

    for (size_t i = 0; i < sizeof(seed); i++) {
      seed[i] = (uint8_t)(fixture * 73u + i * 29u + (i >> 1));
      mixed_seed[i] = (uint8_t)(fixture * 37u + i * 61u + (i >> 2));
    }
    for (size_t i = 0; i < sizeof(nonce); i++) {
      nonce[i] = (uint8_t)(fixture + 17u * i);
    }

    for (int mode = 0; mode < 4; mode++) {
      uint64_t state[25][8] = {{0}};
      __m512i want[25];
      __m512i got[25];
      const uint8_t *nonce_arg = NULL;
      const uint8_t *mixed_arg = NULL;
      int output_words = 25;

      if (mode == 0) {
        for (int lane = 0; lane < 8; lane++) {
          for (int word = 0; word < 4; word++) {
            state[word][lane] = load64_le(seed + 8 * word);
          }
          state[4][lane] = (uint64_t)nonce[lane] | (UINT64_C(0x1f) << 8);
          state[16][lane] = final_pad;
        }
        nonce_arg = nonce;
        output_words = 16;
      } else if (mode == 1) {
        for (int lane = 0; lane < 7; lane++) {
          for (int word = 0; word < 4; word++) {
            state[word][lane] = load64_le(seed + 8 * word);
          }
          state[4][lane] = (uint64_t)nonce[lane] | (UINT64_C(0x1f) << 8);
          state[16][lane] = final_pad;
        }
        for (int word = 0; word < 4; word++) {
          state[word][7] = load64_le(mixed_seed + 8 * word);
        }
        state[4][7] = UINT64_C(0x1f0202);
        state[20][7] = final_pad;
        nonce_arg = nonce;
        mixed_arg = mixed_seed;
      } else if (mode == 2) {
        for (int lane = 0; lane < 6; lane++) {
          for (int word = 0; word < 4; word++) {
            state[word][lane] = load64_le(seed + 8 * word);
          }
          state[4][lane] = (uint64_t)lane | (UINT64_C(0x1f) << 8);
          state[16][lane] = final_pad;
        }
        for (int word = 0; word < 4; word++) {
          state[word][6] = load64_le(mixed_seed + 8 * word);
        }
        state[4][6] = UINT64_C(0x1f0202);
        state[20][6] = final_pad;
        mixed_arg = mixed_seed;
      } else {
        for (int lane = 0; lane < 8; lane++) {
          for (int word = 0; word < 4; word++) {
            state[word][lane] = load64_le(seed + 8 * word);
          }
          state[4][lane] = (uint64_t)(lane / 3) |
                           ((uint64_t)(lane % 3) << 8) |
                           (UINT64_C(0x1f) << 16);
          state[20][lane] = final_pad;
        }
      }

      for (int word = 0; word < 25; word++) {
        want[word] = _mm512_loadu_si512((const void *)state[word]);
        got[word] = _mm512_set1_epi64((long long)UINT64_C(0xa5a5a5a5a5a5a5a5));
      }
      keccakf8(want);
      keccakf8_sparse_32(seed, nonce_arg, mixed_arg, got);
      if (memcmp(got, want, (size_t)output_words * sizeof(got[0])) != 0) {
        fprintf(stderr, "GCC sparse x8 mismatch at fixture %u mode %d\n",
                fixture, mode);
        exit(EXIT_FAILURE);
      }
    }
  }
}
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
static void test_decaps_hash_tail_noise6_gcc_avx512(void) {
  const uint8_t nonce[8] = {0, 1, 2, 3, 4, 5, 6, 0};
  int saw_refill = 0;
  uint64_t fixture_state = UINT64_C(0x6465636170737834);

  for (unsigned fixture = 0; fixture < 4096; fixture++) {
    uint8_t in0[32];
    uint8_t in1[32];
    uint8_t rho[32];
    uint8_t input[64];
    uint8_t got_hash[64];
    uint8_t want_hash[64];
    poly256 got_tail;
    poly256 want_tail;
    poly256 got_r[3];
    poly256 want_r[3];
    poly256 canonical_r[3];
    poly256 producer_r[3];
    int8_t got_e[4][N];
    int8_t want_e[4][N];
    int8_t producer_e[4][N];

    for (size_t i = 0; i < 32; i++) {
      in0[i] = (uint8_t)test_eta2x7_next_u64(&fixture_state);
      in1[i] = (uint8_t)test_eta2x7_next_u64(&fixture_state);
      rho[i] = (uint8_t)test_eta2x7_next_u64(&fixture_state);
    }
    memcpy(input, in0, 32);
    memcpy(input + 32, in1, 32);
    sha3_512(input, sizeof(input), want_hash);
    sample_ntt(rho, 2, 2, want_tail);

    for (int output = 0; output < 7; output++) {
      uint8_t stream[64 * ETA2];
      poly256 canonical;

      mlkem_prf(ETA2, want_hash + 32, 32, (uint8_t)output, stream);
      test_sample_poly_cbd_eta2_scalar(stream, canonical);
      for (int coeff = 0; coeff < N; coeff++) {
        int centered = canonical[coeff];
        if (centered > Q / 2) centered -= Q;
        assert(centered >= -ETA2 && centered <= ETA2);
        if (output < 3) {
          canonical_r[output][coeff] = canonical[coeff];
          want_r[output][coeff] = (int16_t)centered;
        } else {
          want_e[output - 3][coeff] = (int8_t)centered;
        }
      }
    }

    mlkem_prf_cbd_eta2x3x4_i8_32(
        want_hash + 32, nonce, producer_r[0], producer_r[1], producer_r[2],
        producer_e[0], producer_e[1], producer_e[2], producer_e[3]);

    if (memcmp(producer_r, want_r, sizeof(producer_r)) != 0 ||
        memcmp(producer_e, want_e, sizeof(producer_e)) != 0) {
      fprintf(stderr, "GCC signed x7 PRF/CBD mismatch at fixture %u\n",
              fixture);
      exit(EXIT_FAILURE);
    }

    for (int output = 0; output < 3; output++) {
      poly256 signed_ntt;
      poly256 canonical_ntt;

      ntt(want_r[output], signed_ntt);
      ntt(canonical_r[output], canonical_ntt);
      if (memcmp(signed_ntt, canonical_ntt, sizeof(signed_ntt)) != 0) {
        fprintf(stderr, "GCC signed NTT mismatch at fixture %u output %d\n",
                fixture, output);
        exit(EXIT_FAILURE);
      }
    }

    sha3_512_sample_ntt_tail_noise6_gcc_avx512(
        in0, in1, rho, got_tail, got_hash, got_r[0], got_r[1], got_r[2],
        got_e[0], got_e[1], got_e[2], got_e[3]);

    if (memcmp(got_hash, want_hash, sizeof(got_hash)) != 0 ||
        memcmp(got_tail, want_tail, sizeof(got_tail)) != 0 ||
        memcmp(got_r, want_r, sizeof(got_r)) != 0 ||
        memcmp(got_e, want_e, sizeof(got_e)) != 0) {
      fprintf(stderr, "GCC decaps hash/tail/noise mismatch at fixture %u\n",
              fixture);
      exit(EXIT_FAILURE);
    }

    uint64_t tail_state[25] = {0};
    uint64_t first_rates[63];
    poly256 first_output;
    tail_state[0] = load64_le(rho + 0);
    tail_state[1] = load64_le(rho + 8);
    tail_state[2] = load64_le(rho + 16);
    tail_state[3] = load64_le(rho + 24);
    tail_state[4] = UINT64_C(0x1f0202);
    tail_state[20] = UINT64_C(0x80) << 56;
    for (int block = 0; block < 3; block++) {
      keccakf(tail_state);
      memcpy(first_rates + 21 * block, tail_state,
             21 * sizeof(tail_state[0]));
    }
    if (sample_ntt_parse_stream((const uint8_t *)first_rates,
                                sizeof(first_rates), first_output, 0) < N) {
      saw_refill = 1;
    }
  }
  assert(saw_refill);
}
#endif

int main(void) {
  test_randombytes();
  test_sha3_256();
#if defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL)
  test_sha3_256_1184_avx512vl();
#endif
  test_sha3_512();
  test_shake128();
  test_shake256();
  test_ntt_roots();
  test_poly256_add();
  test_sample_ntt();
#if defined(__AVX2__)
  test_matrix_refills();
#endif
#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
  test_keccakf8_matrix_asm();
#endif
#if defined(__AVX2__) && defined(__AVX512F__) && !defined(__clang__)
  test_keccakf8_sparse_32();
#endif
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__clang__)
  test_keccakf8_sparse_eta2x7_final16();
#endif
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  test_decaps_hash_tail_noise6_gcc_avx512();
#endif
#if defined(__AVX2__)
  test_hash_matrix_x3_store_block();
  test_hash_matrix_x3_avx2();
  test_sample_ntt_cmpgt_epi16_avx2();
#if defined(__AVX512F__)
  test_avx512_encrypt_prf_cbd_eta2x7();
#endif
#endif
  test_byte_encode();
#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
  test_neon_codec(12);
  test_neon_codec(10);
  test_neon_codec(4);
#endif
  test_kpke();
  test_mlkem();
  test_mlkem_fips203_keygen();
  test_recover_message_boundary();
  test_rejection_selection();
#if defined(MLKEM_ENABLE_X86_DECISION_ASM)
  test_x86_decision();
#endif
  test_cleanse();
  test_rejection_cleanup();
  test_kem_cleanup();
  test_acvp_vectors();
  test_recover_bits_helpers();
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    !defined(__clang__)
  test_gcc_avx512_ntt_head_fusion();
#endif
#if defined(__AVX2__)
#if defined(__AVX512F__) && defined(__AVX512BW__)
  test_avx512_ntt_tail_fusion();
  test_avx512_ntt_canonicalize();
#else
  test_avx2_ntt_mont_factors();
  test_avx2_ntt_canonicalize();
  test_avx2_encrypt_products();
#endif
#endif
#if defined(__AVX2__) || defined(MLKEM_HAVE_NEON)
  test_simd_ntt_against_scalar();
  test_sample_ntt_parse_stream_simd();
#endif
#if defined(MLKEM_HAVE_NEON)
  test_neon_arithmetic();
  test_neon_cbd();
#endif
#if defined(MLKEM_HAVE_ARM_SHA3)
  test_neon_shake_pairs();
  test_neon_matrix_hash();
#endif
  test_ntts();
  printf("OK\n");
}
