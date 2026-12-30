/* SPDX-License-Identifier: Apache-2.0 */

#include "baby_mlkem_api.h"

/* Direct builds of this translation unit use the same policy as make product. */
#ifndef BABY_MLKEM_DISABLE_INTERNAL_CACHES
#define BABY_MLKEM_DISABLE_INTERNAL_CACHES 1
#endif
#include "baby-mlkem.c"

/* Stop speculative use of a pointer before the API checks have resolved.
 * The memory clobber also orders the compiler's accesses. See SECURITY.md
 * for the CPU requirements and the limits of these boundary barriers. */
static MLKEM_ALWAYS_INLINE void mlkem_api_barrier(void) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__FILC__)
#if defined(__x86_64__) || (defined(__i386__) && defined(__SSE2__))
  __asm__ __volatile__("lfence" ::: "memory");
#elif defined(__aarch64__)
#if defined(__ARM_FEATURE_SB)
  __asm__ __volatile__("sb" ::: "memory");
#else
  __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
#endif
#endif
#endif
}

/* The size comparison links only the three operations common to all
 * comparators. Normal product builds always include the checked API. */
#ifndef BABY_MLKEM_BENCHMARK_CORE_ONLY
void baby_mlkem768_clear(void *buf, size_t len) {
  if (buf && len) {
    mlkem_api_barrier();
    mlkem_cleanse(buf, len);
  }
}

/* Share the modulus check with the checked entry point. */
#if defined(__clang__)
__attribute__((minsize))
#endif
MLKEM_NOINLINE int baby_mlkem768_validate_ek(const uint8_t *ek, size_t ek_len) {
  if (!ek || ek_len != BABY_MLKEM768_PUBLIC_KEY_BYTES) return 0;
  mlkem_api_barrier();

  /* ByteDecode_12 followed by ByteEncode_12 preserves the input exactly
   * when both unreduced 12-bit fields are below Q. Exclude rho. */
  uint32_t invalid = 0;
  for (size_t i = 0; i < K * 384; i += 3) {
    uint32_t lo = ek[i] | ((uint32_t)(ek[i + 1] & 15u) << 8);
    uint32_t hi = (ek[i + 1] >> 4) | ((uint32_t)ek[i + 2] << 4);
    invalid |= (uint32_t)(lo >= Q) | (uint32_t)(hi >= Q);
  }
  return (int)(1u ^ invalid);
}

int baby_mlkem768_validate_dk(const uint8_t *dk, size_t dk_len) {
  if (!dk || dk_len != BABY_MLKEM768_SECRET_KEY_BYTES) return 0;
  mlkem_api_barrier();

  /* dk = dk_PKE || ek || H(ek) || z. Only the embedded ek is hashed. */
  const uint8_t *ek = dk + K * 384;
  const uint8_t *stored = ek + BABY_MLKEM768_PUBLIC_KEY_BYTES;
  uint8_t digest[32];
  sha3_256(ek, BABY_MLKEM768_PUBLIC_KEY_BYTES, digest);
  uint32_t diff = mlkem_ct_diff(digest, stored, sizeof(digest));
  MLKEM_WIPE(digest);
  return (int)(1u ^ (mlkem_ct_mask(diff) & 1u));
}

int baby_mlkem768_encaps_derand_checked(
    uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES],
    uint8_t ss[BABY_MLKEM768_SHARED_SECRET_BYTES],
    const uint8_t *ek, size_t ek_len, const uint8_t *coins, size_t coins_len) {
  if (!ct || !ss || !coins || coins_len != BABY_MLKEM768_ENCAPS_COINS_BYTES ||
      !baby_mlkem768_validate_ek(ek, ek_len)) {
    baby_mlkem768_clear(ct, BABY_MLKEM768_CIPHERTEXT_BYTES);
    baby_mlkem768_clear(ss, BABY_MLKEM768_SHARED_SECRET_BYTES);
    return 0;
  }
  baby_mlkem768_encaps_derand(ct, ss, ek, coins);
  return 1;
}

int baby_mlkem768_decaps_checked(
    uint8_t ss[BABY_MLKEM768_SHARED_SECRET_BYTES],
    const uint8_t *ct, size_t ct_len, const uint8_t *dk, size_t dk_len) {
  if (!ss || !ct || ct_len != BABY_MLKEM768_CIPHERTEXT_BYTES ||
      !baby_mlkem768_validate_dk(dk, dk_len)) {
    baby_mlkem768_clear(ss, BABY_MLKEM768_SHARED_SECRET_BYTES);
    return 0;
  }
  baby_mlkem768_decaps(ss, ct, dk);
  return 1;
}
#endif

void baby_mlkem768_keypair_derand(
    uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES],
    uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES],
    const uint8_t coins[BABY_MLKEM768_KEYPAIR_COINS_BYTES]) {
  mlkem_api_barrier();
  mlkem_keygen_derand(coins, ek, dk);
}

void baby_mlkem768_encaps_derand(
    uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES],
    uint8_t ss[BABY_MLKEM768_SHARED_SECRET_BYTES],
    const uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES],
    const uint8_t coins[BABY_MLKEM768_ENCAPS_COINS_BYTES]) {
  mlkem_api_barrier();
  mlkem_encaps_derand(ek, coins, ss, ct, NULL);
}

void baby_mlkem768_decaps(
    uint8_t ss[BABY_MLKEM768_SHARED_SECRET_BYTES],
    const uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES],
    const uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES]) {
  mlkem_api_barrier();
  mlkem_decaps_ct(ct, dk, ss);
}
