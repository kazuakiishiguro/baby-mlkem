/* SPDX-License-Identifier: Apache-2.0 */

/*****************************************************************************
 * baby-mlkem.c - ML-KEM Toy Implementation
 *
 * Contains:
 *   1) Minimal Keccak-based SHA3/Shake
 *   2) ML-KEM K-PKE logic (NTT polynomials, etc.)
 *   3) A cross-platform randombytes() using getrandom on Linux and
 * arc4random_buf on macOS
 *
 * Compile:
 *   gcc -O3 -std=c11 baby-mlkem.c -o baby-mlkem
 *
 * Disclaimer:
 *   - This is reference code only, NOT for production!
 *   - Limited side-channel protections. See SECURITY.md for the scope.
 *****************************************************************************/
#include <assert.h>
#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON) && !defined(MLKEM_DISABLE_NEON)
#include <arm_neon.h>
#define MLKEM_HAVE_NEON 1
#if defined(__ARM_FEATURE_SHA3) && defined(__AARCH64EL__)
#define MLKEM_HAVE_ARM_SHA3 1
#endif
#endif
#if defined(__linux__)
#include <linux/random.h>
#endif
#include <stdint.h>

/* Scratch space that a call fills in.  The default build keeps it in plain
   statics: that is the smallest artifact and is single-threaded.  Building
   with -DMLKEM_THREAD_SAFE moves it to thread-local storage, so concurrent
   calls on the same process do not share it; combined with the internal caches
   being compiled out (the product build does that), that makes the artifact
   safe to call from several threads.  Freestanding builds and compilers
   without thread-local storage fall back to statics, and
   -DMLKEM_NO_THREAD_LOCAL forces that. */
#if !defined(MLKEM_THREAD_SAFE) || defined(MLKEM_NO_THREAD_LOCAL) || \
    (defined(__STDC_HOSTED__) && (__STDC_HOSTED__ == 0))
#define MLKEM_SCRATCH
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define MLKEM_SCRATCH _Thread_local
#elif defined(__GNUC__) || defined(__clang__)
#define MLKEM_SCRATCH __thread
#else
#define MLKEM_SCRATCH
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define MLKEM_NOINLINE __attribute__((noinline))
#define MLKEM_ALWAYS_INLINE inline __attribute__((always_inline))
#else
#define MLKEM_NOINLINE
#define MLKEM_ALWAYS_INLINE inline
#endif

/* Keep the zero stores observable even when the object's lifetime ends.
 * The compiler barrier has no hardware speculation or register semantics. */
static MLKEM_NOINLINE void mlkem_cleanse(void *ptr, size_t len) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__FILC__) && !defined(__wasm__)
  memset(ptr, 0, len);
  __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
  volatile unsigned char *p = (volatile unsigned char *)ptr;
  while (len != 0) {
    *p++ = 0;
    len--;
  }
#endif
}

/* Pass the actual object, never a pointer or an array parameter. */
#ifndef MLKEM_AFTER_WIPE
#define MLKEM_AFTER_WIPE(name, ptr, len) ((void)0)
#endif
#define MLKEM_WIPE_RANGE(name, ptr, len) do {             \
  mlkem_cleanse((ptr), (len));                            \
  MLKEM_AFTER_WIPE(name, (ptr), (len));                   \
} while (0)
#define MLKEM_WIPE(obj) MLKEM_WIPE_RANGE(#obj, &(obj), sizeof(obj))

/* Hide the range of a mask from optimizers that recognize selects. */
static MLKEM_ALWAYS_INLINE uint32_t mlkem_value_barrier(uint32_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__FILC__) && !defined(__wasm__)
  __asm__ __volatile__("" : "+r"(x));
  return x;
#else
  volatile uint32_t value = x;
  return value;
#endif
}

#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
/* Keep the AVX2-only parser and fixed helpers compact without touching other
 * compiler or ISA profiles. */
#define MLKEM_CLANG_AVX2_NOINLINE_MINSIZE \
  MLKEM_NOINLINE __attribute__((minsize))
#else
#define MLKEM_CLANG_AVX2_NOINLINE_MINSIZE
#endif

#if defined(USE_PQCLEAN_AVX2_BACKEND) || defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
/* PQClean FIPS202 symbols are renamed via Makefile defines. */
void pq_shake128(uint8_t *output, size_t outlen, const uint8_t *input,
                 size_t inlen);
void pq_shake256(uint8_t *output, size_t outlen, const uint8_t *input,
                 size_t inlen);
void pq_sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);
void pq_sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);
#else
#define pq_shake128(output, outlen, input, inlen) \
  shake128((input), (inlen), (output), (outlen))
#define pq_shake256(output, outlen, input, inlen) \
  shake256((input), (inlen), (output), (outlen))
#define pq_sha3_256(output, input, inlen) sha3_256((input), (inlen), (output))
#define pq_sha3_512(output, input, inlen) sha3_512((input), (inlen), (output))
#endif

#if defined(USE_PQCLEAN_AVX2_BACKEND)
int PQCLEAN_MLKEM768_AVX2_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk,
                                                     const uint8_t *coins);
int PQCLEAN_MLKEM768_AVX2_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss,
                                                const uint8_t *pk,
                                                const uint8_t *coins);
int PQCLEAN_MLKEM768_AVX2_crypto_kem_dec(uint8_t *ss, const uint8_t *ct,
                                         const uint8_t *sk);
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
int pqcrystals_kyber768_avx2_keypair_derand(uint8_t *pk, uint8_t *sk,
                                            const uint8_t *coins);
int pqcrystals_kyber768_avx2_enc_derand(uint8_t *ct, uint8_t *ss,
                                        const uint8_t *pk,
                                        const uint8_t *coins);
int pqcrystals_kyber768_avx2_dec(uint8_t *ss, const uint8_t *ct,
                                 const uint8_t *sk);
#endif

/**
 * =============================================================================
 * 1) Minimal randombytes() fallback from /dev/urandom
 * =============================================================================
 */
static void randombytes(uint8_t *out, size_t outlen) {
#if defined(__linux__)
  /* Use getrandom syscall on Linux */
  if (syscall(SYS_getrandom, out, outlen, 0) == -1) {
    perror("getrandom failed");
    exit(EXIT_FAILURE);
  }
#else
  /* Attempt to read from /dev/urandom (POSIX-like).
     For other OS, replace with your own RNG. */
  FILE *f = fopen("/dev/urandom", "rb");
  if (!f) {
    /* Secure fallback using arc4random_buf */
    arc4random_buf(out, outlen);
    return;
  }
  size_t ret = fread(out, 1, outlen, f);
  if (!ret) {
    fprintf(stderr, "fread() failed: %zu\n", ret);
    exit(EXIT_FAILURE);
  }
  fclose(f);
#endif
}

/**
 * =============================================================================
 * 2-1) Minimal Keccak-based SHA3 and Shake
 *    - Adapted from public domain code or the Keccak reference code
 *    - Provides: sha3_256(), sha3_512(), shake128(), shake256()
 *    - Reference:  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf
 * =============================================================================
 */
static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static inline uint64_t ROTL64(uint64_t x, int s) {
  return ((x << s) | (x >> (64 - s)));
}

static inline uint64_t load64_le(const uint8_t *x) {
  return ((uint64_t)x[0]) | ((uint64_t)x[1] << 8) |
         ((uint64_t)x[2] << 16) | ((uint64_t)x[3] << 24) |
         ((uint64_t)x[4] << 32) | ((uint64_t)x[5] << 40) |
         ((uint64_t)x[6] << 48) | ((uint64_t)x[7] << 56);
}

#if defined(__AVX2__)
static inline __m256i rotl64x4(__m256i x, int s) {
  return _mm256_or_si256(_mm256_slli_epi64(x, s),
                         _mm256_srli_epi64(x, 64 - s));
}

/* AVX2 lacks vector 64-bit rotate; byte-aligned rotates need one shuffle. */
static inline __m256i rotl64x4_8(__m256i x) {
#if defined(__AVX512VL__) && defined(__AVX512F__)
  return rotl64x4(x, 8);
#else
  const __m256i mask = _mm256_setr_epi8(
      7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14,
      23, 16, 17, 18, 19, 20, 21, 22, 31, 24, 25, 26, 27, 28, 29, 30);
  return _mm256_shuffle_epi8(x, mask);
#endif
}

static inline __m256i rotl64x4_56(__m256i x) {
#if defined(__AVX512VL__) && defined(__AVX512F__)
  return rotl64x4(x, 56);
#else
  const __m256i mask = _mm256_setr_epi8(
      1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8,
      17, 18, 19, 20, 21, 22, 23, 16, 25, 26, 27, 28, 29, 30, 31, 24);
  return _mm256_shuffle_epi8(x, mask);
#endif
}

#if defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
extern const __m256i MLKEM_AVX2_ROTL64_8_MASK
    __attribute__((visibility("hidden")));
extern const __m256i MLKEM_AVX2_ROTL64_56_MASK
    __attribute__((visibility("hidden")));
extern const __m256i MLKEM_AVX2_Q_I16
    __attribute__((visibility("hidden")));
extern const __m256i MLKEM_AVX2_Q_MINUS_1_I16
    __attribute__((visibility("hidden")));
extern const __m256i MLKEM_AVX2_BARRETT_I16
    __attribute__((visibility("hidden")));
#endif

static MLKEM_ALWAYS_INLINE __m256i rotl64x4_8_mode(__m256i x,
                                                    int shared_mask) {
#if defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
  if (shared_mask) {
    return _mm256_shuffle_epi8(x, MLKEM_AVX2_ROTL64_8_MASK);
  }
#else
  (void)shared_mask;
#endif
  return rotl64x4_8(x);
}

static MLKEM_ALWAYS_INLINE __m256i rotl64x4_56_mode(__m256i x,
                                                     int shared_mask) {
#if defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
  if (shared_mask) {
    return _mm256_shuffle_epi8(x, MLKEM_AVX2_ROTL64_56_MASK);
  }
#else
  (void)shared_mask;
#endif
  return rotl64x4_56(x);
}

static inline void keccak_xor_lanes16_avx2(uint64_t st[25],
                                           const uint8_t *in) {
  for (int lane = 0; lane < 16; lane += 4) {
    __m256i s = _mm256_loadu_si256((const __m256i *)(st + lane));
    __m256i x = _mm256_loadu_si256(
        (const __m256i *)(const void *)(in + 8 * lane));
    _mm256_storeu_si256((__m256i *)(st + lane), _mm256_xor_si256(s, x));
  }
}
#endif

#if defined(__AVX512F__)
static inline void keccak_xor_lanes16_avx512(uint64_t st[25],
                                             const uint8_t *in) {
  __m512i s0 = _mm512_loadu_si512((const void *)(st + 0));
  __m512i s1 = _mm512_loadu_si512((const void *)(st + 8));
  __m512i x0 = _mm512_loadu_si512((const void *)(in + 0));
  __m512i x1 = _mm512_loadu_si512((const void *)(in + 64));
  _mm512_storeu_si512((void *)(st + 0), _mm512_xor_si512(s0, x0));
  _mm512_storeu_si512((void *)(st + 8), _mm512_xor_si512(s1, x1));
}

static inline void keccak_xor_lanes12_avx512(uint64_t st[25],
                                             const uint8_t *in) {
  __m512i s0 = _mm512_loadu_si512((const void *)(st + 0));
  __m256i s1 = _mm256_loadu_si256((const __m256i *)(st + 8));
  __m512i x0 = _mm512_loadu_si512((const void *)(in + 0));
  __m256i x1 = _mm256_loadu_si256((const __m256i *)(const void *)(in + 64));
  _mm512_storeu_si512((void *)(st + 0), _mm512_xor_si512(s0, x0));
  _mm256_storeu_si256((__m256i *)(st + 8), _mm256_xor_si256(s1, x1));
}

#define rotl64x8(x, s) _mm512_rol_epi64((x), (s))
#endif

/* Keep the scalar path selectable for differential tests on ARM. */
#if !defined(__AVX2__) && \
    (!defined(MLKEM_HAVE_ARM_SHA3) || defined(MLKEM_SCALAR_KECCAKF))
/* The Keccak-f[1600] permutation on the state.
 * Two rounds are scheduled together to reduce scalar permutation overhead. */
static void keccakf(uint64_t state[25])
{
        int round;

        uint64_t Aba, Abe, Abi, Abo, Abu;
        uint64_t Aga, Age, Agi, Ago, Agu;
        uint64_t Aka, Ake, Aki, Ako, Aku;
        uint64_t Ama, Ame, Ami, Amo, Amu;
        uint64_t Asa, Ase, Asi, Aso, Asu;
        uint64_t BCa, BCe, BCi, BCo, BCu;
        uint64_t Da, De, Di, Do, Du;
        uint64_t Eba, Ebe, Ebi, Ebo, Ebu;
        uint64_t Ega, Ege, Egi, Ego, Egu;
        uint64_t Eka, Eke, Eki, Eko, Eku;
        uint64_t Ema, Eme, Emi, Emo, Emu;
        uint64_t Esa, Ese, Esi, Eso, Esu;

        //copyFromState(A, state)
        Aba = state[ 0];
        Abe = state[ 1];
        Abi = state[ 2];
        Abo = state[ 3];
        Abu = state[ 4];
        Aga = state[ 5];
        Age = state[ 6];
        Agi = state[ 7];
        Ago = state[ 8];
        Agu = state[ 9];
        Aka = state[10];
        Ake = state[11];
        Aki = state[12];
        Ako = state[13];
        Aku = state[14];
        Ama = state[15];
        Ame = state[16];
        Ami = state[17];
        Amo = state[18];
        Amu = state[19];
        Asa = state[20];
        Ase = state[21];
        Asi = state[22];
        Aso = state[23];
        Asu = state[24];

        for(round = 0; round < 24; round += 2) {
            //    prepareTheta
            BCa = Aba^Aga^Aka^Ama^Asa;
            BCe = Abe^Age^Ake^Ame^Ase;
            BCi = Abi^Agi^Aki^Ami^Asi;
            BCo = Abo^Ago^Ako^Amo^Aso;
            BCu = Abu^Agu^Aku^Amu^Asu;

            //thetaRhoPiChiIotaPrepareTheta(round, A, E)
            Da = BCu^ROTL64(BCe, 1);
            De = BCa^ROTL64(BCi, 1);
            Di = BCe^ROTL64(BCo, 1);
            Do = BCi^ROTL64(BCu, 1);
            Du = BCo^ROTL64(BCa, 1);

            Aba ^= Da;
            BCa = Aba;
            Age ^= De;
            BCe = ROTL64(Age, 44);
            Aki ^= Di;
            BCi = ROTL64(Aki, 43);
            Amo ^= Do;
            BCo = ROTL64(Amo, 21);
            Asu ^= Du;
            BCu = ROTL64(Asu, 14);
            Eba =   BCa ^((~BCe)&  BCi );
            Eba ^= (uint64_t)rc[round];
            Ebe =   BCe ^((~BCi)&  BCo );
            Ebi =   BCi ^((~BCo)&  BCu );
            Ebo =   BCo ^((~BCu)&  BCa );
            Ebu =   BCu ^((~BCa)&  BCe );

            Abo ^= Do;
            BCa = ROTL64(Abo, 28);
            Agu ^= Du;
            BCe = ROTL64(Agu, 20);
            Aka ^= Da;
            BCi = ROTL64(Aka,  3);
            Ame ^= De;
            BCo = ROTL64(Ame, 45);
            Asi ^= Di;
            BCu = ROTL64(Asi, 61);
            Ega =   BCa ^((~BCe)&  BCi );
            Ege =   BCe ^((~BCi)&  BCo );
            Egi =   BCi ^((~BCo)&  BCu );
            Ego =   BCo ^((~BCu)&  BCa );
            Egu =   BCu ^((~BCa)&  BCe );

            Abe ^= De;
            BCa = ROTL64(Abe,  1);
            Agi ^= Di;
            BCe = ROTL64(Agi,  6);
            Ako ^= Do;
            BCi = ROTL64(Ako, 25);
            Amu ^= Du;
            BCo = ROTL64(Amu,  8);
            Asa ^= Da;
            BCu = ROTL64(Asa, 18);
            Eka =   BCa ^((~BCe)&  BCi );
            Eke =   BCe ^((~BCi)&  BCo );
            Eki =   BCi ^((~BCo)&  BCu );
            Eko =   BCo ^((~BCu)&  BCa );
            Eku =   BCu ^((~BCa)&  BCe );

            Abu ^= Du;
            BCa = ROTL64(Abu, 27);
            Aga ^= Da;
            BCe = ROTL64(Aga, 36);
            Ake ^= De;
            BCi = ROTL64(Ake, 10);
            Ami ^= Di;
            BCo = ROTL64(Ami, 15);
            Aso ^= Do;
            BCu = ROTL64(Aso, 56);
            Ema =   BCa ^((~BCe)&  BCi );
            Eme =   BCe ^((~BCi)&  BCo );
            Emi =   BCi ^((~BCo)&  BCu );
            Emo =   BCo ^((~BCu)&  BCa );
            Emu =   BCu ^((~BCa)&  BCe );

            Abi ^= Di;
            BCa = ROTL64(Abi, 62);
            Ago ^= Do;
            BCe = ROTL64(Ago, 55);
            Aku ^= Du;
            BCi = ROTL64(Aku, 39);
            Ama ^= Da;
            BCo = ROTL64(Ama, 41);
            Ase ^= De;
            BCu = ROTL64(Ase,  2);
            Esa =   BCa ^((~BCe)&  BCi );
            Ese =   BCe ^((~BCi)&  BCo );
            Esi =   BCi ^((~BCo)&  BCu );
            Eso =   BCo ^((~BCu)&  BCa );
            Esu =   BCu ^((~BCa)&  BCe );

            //    prepareTheta
            BCa = Eba^Ega^Eka^Ema^Esa;
            BCe = Ebe^Ege^Eke^Eme^Ese;
            BCi = Ebi^Egi^Eki^Emi^Esi;
            BCo = Ebo^Ego^Eko^Emo^Eso;
            BCu = Ebu^Egu^Eku^Emu^Esu;

            //thetaRhoPiChiIotaPrepareTheta(round+1, E, A)
            Da = BCu^ROTL64(BCe, 1);
            De = BCa^ROTL64(BCi, 1);
            Di = BCe^ROTL64(BCo, 1);
            Do = BCi^ROTL64(BCu, 1);
            Du = BCo^ROTL64(BCa, 1);

            Eba ^= Da;
            BCa = Eba;
            Ege ^= De;
            BCe = ROTL64(Ege, 44);
            Eki ^= Di;
            BCi = ROTL64(Eki, 43);
            Emo ^= Do;
            BCo = ROTL64(Emo, 21);
            Esu ^= Du;
            BCu = ROTL64(Esu, 14);
            Aba =   BCa ^((~BCe)&  BCi );
            Aba ^= (uint64_t)rc[round+1];
            Abe =   BCe ^((~BCi)&  BCo );
            Abi =   BCi ^((~BCo)&  BCu );
            Abo =   BCo ^((~BCu)&  BCa );
            Abu =   BCu ^((~BCa)&  BCe );

            Ebo ^= Do;
            BCa = ROTL64(Ebo, 28);
            Egu ^= Du;
            BCe = ROTL64(Egu, 20);
            Eka ^= Da;
            BCi = ROTL64(Eka, 3);
            Eme ^= De;
            BCo = ROTL64(Eme, 45);
            Esi ^= Di;
            BCu = ROTL64(Esi, 61);
            Aga =   BCa ^((~BCe)&  BCi );
            Age =   BCe ^((~BCi)&  BCo );
            Agi =   BCi ^((~BCo)&  BCu );
            Ago =   BCo ^((~BCu)&  BCa );
            Agu =   BCu ^((~BCa)&  BCe );

            Ebe ^= De;
            BCa = ROTL64(Ebe, 1);
            Egi ^= Di;
            BCe = ROTL64(Egi, 6);
            Eko ^= Do;
            BCi = ROTL64(Eko, 25);
            Emu ^= Du;
            BCo = ROTL64(Emu, 8);
            Esa ^= Da;
            BCu = ROTL64(Esa, 18);
            Aka =   BCa ^((~BCe)&  BCi );
            Ake =   BCe ^((~BCi)&  BCo );
            Aki =   BCi ^((~BCo)&  BCu );
            Ako =   BCo ^((~BCu)&  BCa );
            Aku =   BCu ^((~BCa)&  BCe );

            Ebu ^= Du;
            BCa = ROTL64(Ebu, 27);
            Ega ^= Da;
            BCe = ROTL64(Ega, 36);
            Eke ^= De;
            BCi = ROTL64(Eke, 10);
            Emi ^= Di;
            BCo = ROTL64(Emi, 15);
            Eso ^= Do;
            BCu = ROTL64(Eso, 56);
            Ama =   BCa ^((~BCe)&  BCi );
            Ame =   BCe ^((~BCi)&  BCo );
            Ami =   BCi ^((~BCo)&  BCu );
            Amo =   BCo ^((~BCu)&  BCa );
            Amu =   BCu ^((~BCa)&  BCe );

            Ebi ^= Di;
            BCa = ROTL64(Ebi, 62);
            Ego ^= Do;
            BCe = ROTL64(Ego, 55);
            Eku ^= Du;
            BCi = ROTL64(Eku, 39);
            Ema ^= Da;
            BCo = ROTL64(Ema, 41);
            Ese ^= De;
            BCu = ROTL64(Ese, 2);
            Asa =   BCa ^((~BCe)&  BCi );
            Ase =   BCe ^((~BCi)&  BCo );
            Asi =   BCi ^((~BCo)&  BCu );
            Aso =   BCo ^((~BCu)&  BCa );
            Asu =   BCu ^((~BCa)&  BCe );
        }

        //copyToState(state, A)
        state[ 0] = Aba;
        state[ 1] = Abe;
        state[ 2] = Abi;
        state[ 3] = Abo;
        state[ 4] = Abu;
        state[ 5] = Aga;
        state[ 6] = Age;
        state[ 7] = Agi;
        state[ 8] = Ago;
        state[ 9] = Agu;
        state[10] = Aka;
        state[11] = Ake;
        state[12] = Aki;
        state[13] = Ako;
        state[14] = Aku;
        state[15] = Ama;
        state[16] = Ame;
        state[17] = Ami;
        state[18] = Amo;
        state[19] = Amu;
        state[20] = Asa;
        state[21] = Ase;
        state[22] = Asi;
        state[23] = Aso;
        state[24] = Asu;
}
#elif defined(__AVX2__)
#if defined(__clang__) && !defined(__AVX512F__)
/* Reuse the scalar constants instead of retaining a duplicate four-lane table. */
#define MLKEM_KECCAKF1_IOTA(round) \
  _mm256_set1_epi64x((long long)rc[(round)])
#endif
#include "keccakf1600_avx2.h"
#if defined(MLKEM_KECCAKF1_IOTA)
#undef MLKEM_KECCAKF1_IOTA
#endif
static MLKEM_ALWAYS_INLINE void keccakf(uint64_t state[25]) {
  mlkem_keccakf1600_avx2(state);
}
#endif

#if defined(MLKEM_HAVE_ARM_SHA3)
/* One independent SHAKE stream in each 64-bit lane. XAR combines
 * the theta XOR with a right rotation by 64 minus the rho offset. */
static MLKEM_NOINLINE void keccakf2_neon(uint64x2_t a[25]) {
  for (int round = 0; round < 24; round++) {
    uint64x2_t c[5], d[5], b[25];
    for (int i = 0; i < 5; i++) {
      c[i] = veor3q_u64(veor3q_u64(a[i], a[i + 5], a[i + 10]),
                        a[i + 15], a[i + 20]);
    }
    for (int i = 0; i < 5; i++)
      d[i] = vrax1q_u64(c[(i + 4) % 5], c[(i + 1) % 5]);

#define RHO_PI(src, rot) vxarq_u64(a[src], d[(src) % 5], 64 - (rot))
    b[0] = veorq_u64(a[0], d[0]);
    b[1] = RHO_PI(6, 44);   b[2] = RHO_PI(12, 43);
    b[3] = RHO_PI(18, 21);  b[4] = RHO_PI(24, 14);
    b[5] = RHO_PI(3, 28);   b[6] = RHO_PI(9, 20);
    b[7] = RHO_PI(10, 3);   b[8] = RHO_PI(16, 45);
    b[9] = RHO_PI(22, 61);  b[10] = RHO_PI(1, 1);
    b[11] = RHO_PI(7, 6);   b[12] = RHO_PI(13, 25);
    b[13] = RHO_PI(19, 8);  b[14] = RHO_PI(20, 18);
    b[15] = RHO_PI(4, 27);  b[16] = RHO_PI(5, 36);
    b[17] = RHO_PI(11, 10); b[18] = RHO_PI(17, 15);
    b[19] = RHO_PI(23, 56); b[20] = RHO_PI(2, 62);
    b[21] = RHO_PI(8, 55);  b[22] = RHO_PI(14, 39);
    b[23] = RHO_PI(15, 41); b[24] = RHO_PI(21, 2);
#undef RHO_PI

    for (int row = 0; row < 25; row += 5) {
      for (int i = 0; i < 5; i++) {
        a[row + i] = vbcaxq_u64(b[row + i], b[row + (i + 2) % 5],
                                 b[row + (i + 1) % 5]);
      }
    }
    a[0] = veorq_u64(a[0], vdupq_n_u64(rc[round]));
  }
}

#if !defined(MLKEM_SCALAR_KECCAKF)
/* SHA3 instructions operate independently on both 64-bit lanes. For one
 * stream use only the low lane, so each state access stays 64 bits wide. */
static MLKEM_NOINLINE void keccakf(uint64_t state[25]) {
  uint64x2_t a[25];
  for (int i = 0; i < 25; ++i)
    a[i] = vcombine_u64(vld1_u64(state + i), vdup_n_u64(0));
  keccakf2_neon(a);
  for (int i = 0; i < 25; ++i)
    vst1_u64(state + i, vget_low_u64(a[i]));
}
#endif
#endif

#if defined(__AVX2__)
static MLKEM_ALWAYS_INLINE void keccakf4(__m256i st[25]) {
  __m256i a0 = st[0], a1 = st[1], a2 = st[2], a3 = st[3], a4 = st[4];
  __m256i a5 = st[5], a6 = st[6], a7 = st[7], a8 = st[8], a9 = st[9];
  __m256i a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13];
  __m256i a14 = st[14], a15 = st[15], a16 = st[16], a17 = st[17];
  __m256i a18 = st[18], a19 = st[19], a20 = st[20], a21 = st[21];
  __m256i a22 = st[22], a23 = st[23], a24 = st[24];

#if defined(__clang__) && defined(__AVX512F__)
/* Keep native x4 callers compact without changing the AVX2-only layout. */
#pragma clang loop unroll(disable)
#endif
  for (int round = 0; round < 24; round++) {
    __m256i c0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a0, a5), _mm256_xor_si256(a10, a15)), a20);
    __m256i c1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a1, a6), _mm256_xor_si256(a11, a16)), a21);
    __m256i c2 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a2, a7), _mm256_xor_si256(a12, a17)), a22);
    __m256i c3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a3, a8), _mm256_xor_si256(a13, a18)), a23);
    __m256i c4 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a4, a9), _mm256_xor_si256(a14, a19)), a24);
    __m256i d0 = _mm256_xor_si256(c4, rotl64x4(c1, 1));
    __m256i d1 = _mm256_xor_si256(c0, rotl64x4(c2, 1));
    __m256i d2 = _mm256_xor_si256(c1, rotl64x4(c3, 1));
    __m256i d3 = _mm256_xor_si256(c2, rotl64x4(c4, 1));
    __m256i d4 = _mm256_xor_si256(c3, rotl64x4(c0, 1));

    a0 = _mm256_xor_si256(a0, d0);   a5 = _mm256_xor_si256(a5, d0);
    a10 = _mm256_xor_si256(a10, d0); a15 = _mm256_xor_si256(a15, d0);
    a20 = _mm256_xor_si256(a20, d0);
    a1 = _mm256_xor_si256(a1, d1);   a6 = _mm256_xor_si256(a6, d1);
    a11 = _mm256_xor_si256(a11, d1); a16 = _mm256_xor_si256(a16, d1);
    a21 = _mm256_xor_si256(a21, d1);
    a2 = _mm256_xor_si256(a2, d2);   a7 = _mm256_xor_si256(a7, d2);
    a12 = _mm256_xor_si256(a12, d2); a17 = _mm256_xor_si256(a17, d2);
    a22 = _mm256_xor_si256(a22, d2);
    a3 = _mm256_xor_si256(a3, d3);   a8 = _mm256_xor_si256(a8, d3);
    a13 = _mm256_xor_si256(a13, d3); a18 = _mm256_xor_si256(a18, d3);
    a23 = _mm256_xor_si256(a23, d3);
    a4 = _mm256_xor_si256(a4, d4);   a9 = _mm256_xor_si256(a9, d4);
    a14 = _mm256_xor_si256(a14, d4); a19 = _mm256_xor_si256(a19, d4);
    a24 = _mm256_xor_si256(a24, d4);

    __m256i b0 = a0;
    __m256i b1 = rotl64x4(a6, 44);
    __m256i b2 = rotl64x4(a12, 43);
    __m256i b3 = rotl64x4(a18, 21);
    __m256i b4 = rotl64x4(a24, 14);
    __m256i b5 = rotl64x4(a3, 28);
    __m256i b6 = rotl64x4(a9, 20);
    __m256i b7 = rotl64x4(a10, 3);
    __m256i b8 = rotl64x4(a16, 45);
    __m256i b9 = rotl64x4(a22, 61);
    __m256i b10 = rotl64x4(a1, 1);
    __m256i b11 = rotl64x4(a7, 6);
    __m256i b12 = rotl64x4(a13, 25);
    __m256i b13 = rotl64x4(a19, 8);
    __m256i b14 = rotl64x4(a20, 18);
    __m256i b15 = rotl64x4(a4, 27);
    __m256i b16 = rotl64x4(a5, 36);
    __m256i b17 = rotl64x4(a11, 10);
    __m256i b18 = rotl64x4(a17, 15);
    __m256i b19 = rotl64x4(a23, 56);
    __m256i b20 = rotl64x4(a2, 62);
    __m256i b21 = rotl64x4(a8, 55);
    __m256i b22 = rotl64x4(a14, 39);
    __m256i b23 = rotl64x4(a15, 41);
    __m256i b24 = rotl64x4(a21, 2);

#if defined(__AVX512VL__) && defined(__AVX512F__)
#define CHIX4(x, y, z) _mm256_ternarylogic_epi64((x), (y), (z), 0xd2)
#else
#define CHIX4(x, y, z) _mm256_xor_si256((x), _mm256_andnot_si256((y), (z)))
#endif
    a0 = CHIX4(b0, b1, b2);
    a1 = CHIX4(b1, b2, b3);
    a2 = CHIX4(b2, b3, b4);
    a3 = CHIX4(b3, b4, b0);
    a4 = CHIX4(b4, b0, b1);
    a5 = CHIX4(b5, b6, b7);
    a6 = CHIX4(b6, b7, b8);
    a7 = CHIX4(b7, b8, b9);
    a8 = CHIX4(b8, b9, b5);
    a9 = CHIX4(b9, b5, b6);
    a10 = CHIX4(b10, b11, b12);
    a11 = CHIX4(b11, b12, b13);
    a12 = CHIX4(b12, b13, b14);
    a13 = CHIX4(b13, b14, b10);
    a14 = CHIX4(b14, b10, b11);
    a15 = CHIX4(b15, b16, b17);
    a16 = CHIX4(b16, b17, b18);
    a17 = CHIX4(b17, b18, b19);
    a18 = CHIX4(b18, b19, b15);
    a19 = CHIX4(b19, b15, b16);
    a20 = CHIX4(b20, b21, b22);
    a21 = CHIX4(b21, b22, b23);
    a22 = CHIX4(b22, b23, b24);
    a23 = CHIX4(b23, b24, b20);
    a24 = CHIX4(b24, b20, b21);
#undef CHIX4

    a0 = _mm256_xor_si256(a0, _mm256_set1_epi64x((long long)rc[round]));
  }

  st[0] = a0;    st[1] = a1;    st[2] = a2;    st[3] = a3;    st[4] = a4;
  st[5] = a5;    st[6] = a6;    st[7] = a7;    st[8] = a8;    st[9] = a9;
  st[10] = a10;  st[11] = a11;  st[12] = a12;  st[13] = a13;  st[14] = a14;
  st[15] = a15;  st[16] = a16;  st[17] = a17;  st[18] = a18;  st[19] = a19;
  st[20] = a20;  st[21] = a21;  st[22] = a22;  st[23] = a23;  st[24] = a24;
}

/* Matrix sampling, ETA2 PRF/CBD, and mixed noise/matrix-tail schedules benefit
   from this shape; other direct Keccak callers keep keccakf4() above. */
static MLKEM_ALWAYS_INLINE void keccakf4_mem_parity_mode(
    __m256i st[25], __m256i parity[5], int shared_masks) {
  __m256i e[25];
  __m256i *src = st;
  __m256i *dst = e;
  __m256i lane0 = st[0];
  __m256i c0 = parity[0];
  __m256i c1 = parity[1];
  __m256i c2 = parity[2];
  __m256i c3 = parity[3];
  __m256i c4 = parity[4];

  for (int round = 0; round < 24; round++) {
    __m256i d0 = _mm256_xor_si256(c4, rotl64x4(c1, 1));
    __m256i d1 = _mm256_xor_si256(c0, rotl64x4(c2, 1));
    __m256i d2 = _mm256_xor_si256(c1, rotl64x4(c3, 1));
    __m256i d3 = _mm256_xor_si256(c2, rotl64x4(c4, 1));
    __m256i d4 = _mm256_xor_si256(c3, rotl64x4(c0, 1));
    __m256i n0, n1, n2, n3, n4;

#define AX4(i, d) _mm256_xor_si256(src[(i)], (d))
#if defined(__AVX512VL__) && defined(__AVX512F__)
#define CHIX4(x, y, z) _mm256_ternarylogic_epi64((x), (y), (z), 0xd2)
#else
#define CHIX4(x, y, z) _mm256_xor_si256((x), _mm256_andnot_si256((y), (z)))
#endif
#define STORE_INIT(i, expr, n)                                                \
  do {                                                                        \
    (n) = (expr);                                                             \
    dst[(i)] = (n);                                                           \
  } while (0)
#define STORE_ACC(i, expr, n)                                                 \
  do {                                                                        \
    __m256i v_ = (expr);                                                      \
    dst[(i)] = v_;                                                            \
    (n) = _mm256_xor_si256((n), v_);                                          \
  } while (0)

    /* Consume rows 1..4 first so old lane 0 dies before new lane 0 is born. */
    __m256i b0 = rotl64x4(AX4(3, d3), 28);
    __m256i b1 = rotl64x4(AX4(9, d4), 20);
    __m256i b2 = rotl64x4(AX4(10, d0), 3);
    __m256i b3 = rotl64x4(AX4(16, d1), 45);
    __m256i b4 = rotl64x4(AX4(22, d2), 61);
    STORE_INIT(5, CHIX4(b0, b1, b2), n0);
    STORE_INIT(6, CHIX4(b1, b2, b3), n1);
    STORE_INIT(7, CHIX4(b2, b3, b4), n2);
    STORE_INIT(8, CHIX4(b3, b4, b0), n3);
    STORE_INIT(9, CHIX4(b4, b0, b1), n4);

    b0 = rotl64x4(AX4(1, d1), 1);
    b1 = rotl64x4(AX4(7, d2), 6);
    b2 = rotl64x4(AX4(13, d3), 25);
    b3 = rotl64x4_8_mode(AX4(19, d4), shared_masks);
    b4 = rotl64x4(AX4(20, d0), 18);
    STORE_ACC(10, CHIX4(b0, b1, b2), n0);
    STORE_ACC(11, CHIX4(b1, b2, b3), n1);
    STORE_ACC(12, CHIX4(b2, b3, b4), n2);
    STORE_ACC(13, CHIX4(b3, b4, b0), n3);
    STORE_ACC(14, CHIX4(b4, b0, b1), n4);

    b0 = rotl64x4(AX4(4, d4), 27);
    b1 = rotl64x4(AX4(5, d0), 36);
    b2 = rotl64x4(AX4(11, d1), 10);
    b3 = rotl64x4(AX4(17, d2), 15);
    b4 = rotl64x4_56_mode(AX4(23, d3), shared_masks);
    STORE_ACC(15, CHIX4(b0, b1, b2), n0);
    STORE_ACC(16, CHIX4(b1, b2, b3), n1);
    STORE_ACC(17, CHIX4(b2, b3, b4), n2);
    STORE_ACC(18, CHIX4(b3, b4, b0), n3);
    STORE_ACC(19, CHIX4(b4, b0, b1), n4);

    b0 = rotl64x4(AX4(2, d2), 62);
    b1 = rotl64x4(AX4(8, d3), 55);
    b2 = rotl64x4(AX4(14, d4), 39);
    b3 = rotl64x4(AX4(15, d0), 41);
    b4 = rotl64x4(AX4(21, d1), 2);
    STORE_ACC(20, CHIX4(b0, b1, b2), n0);
    STORE_ACC(21, CHIX4(b1, b2, b3), n1);
    STORE_ACC(22, CHIX4(b2, b3, b4), n2);
    STORE_ACC(23, CHIX4(b3, b4, b0), n3);
    STORE_ACC(24, CHIX4(b4, b0, b1), n4);

    b0 = _mm256_xor_si256(lane0, d0);
    b1 = rotl64x4(AX4(6, d1), 44);
    b2 = rotl64x4(AX4(12, d2), 43);
    b3 = rotl64x4(AX4(18, d3), 21);
    b4 = rotl64x4(AX4(24, d4), 14);
    lane0 = _mm256_xor_si256(
        CHIX4(b0, b1, b2),
        _mm256_set1_epi64x((long long)rc[round]));
    n0 = _mm256_xor_si256(n0, lane0);
    STORE_ACC(1, CHIX4(b1, b2, b3), n1);
    STORE_ACC(2, CHIX4(b2, b3, b4), n2);
    STORE_ACC(3, CHIX4(b3, b4, b0), n3);
    STORE_ACC(4, CHIX4(b4, b0, b1), n4);

    c0 = n0;
    c1 = n1;
    c2 = n2;
    c3 = n3;
    c4 = n4;

#undef STORE_ACC
#undef STORE_INIT
#undef CHIX4
#undef AX4

    __m256i *tmp = src;
    src = dst;
    dst = tmp;
  }

  st[0] = lane0;
  parity[0] = c0;
  parity[1] = c1;
  parity[2] = c2;
  parity[3] = c3;
  parity[4] = c4;
  MLKEM_WIPE(e);
}

#define keccakf4_mem_parity(st, parity) \
  keccakf4_mem_parity_mode((st), (parity), 0)

/* Generic callers retain the self-contained parity reconstruction. */
static MLKEM_ALWAYS_INLINE void keccakf4_mem_mode(__m256i st[25],
                                                  int shared_masks) {
  __m256i parity[5];
  for (int column = 0; column < 5; column++) {
    parity[column] = _mm256_xor_si256(
        _mm256_xor_si256(
            _mm256_xor_si256(st[column], st[column + 5]),
            _mm256_xor_si256(st[column + 10], st[column + 15])),
        st[column + 20]);
  }
  keccakf4_mem_parity_mode(st, parity, shared_masks);
  MLKEM_WIPE(parity);
}

#define keccakf4_mem(st) keccakf4_mem_mode((st), 0)

#if !defined(__clang__) || !defined(__ELF__) || !defined(__AVX2__) || \
    defined(__AVX512F__)
#define mlkem_keygen_keccakf4_mem_parity_avx2 keccakf4_mem_parity
#define mlkem_keygen_keccakf4_mem_shared_avx2 keccakf4_mem
#endif

#if defined(__AVX512F__)
#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
/* The assembly emits all three rates, but returns only capacity words
 * st[21..24]; rebuild rate words 0..20 only when a refill is needed. */
extern void mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512(
    const uint8_t seed[32], __m512i st[25], uint8_t stream[8][504]);
#endif
#if defined(__GNUC__)
/*
 * Four-round lane mapping adapted from XKCP's CC0 AVX512 times8 core by
 * Ronny Van Keer. The mapping removes explicit Rho/Pi copies; this is not a
 * new Keccak schedule.
 * https://github.com/XKCP/XKCP/tree/master/lib/low/KeccakP-1600-times8/AVX512
 */
#define MLKEM_KECCAKF8_XOR3(a, b, c) \
  _mm512_ternarylogic_epi64((a), (b), (c), 0x96)
#define MLKEM_KECCAKF8_XOR5(a, b, c, d, e) \
  MLKEM_KECCAKF8_XOR3(MLKEM_KECCAKF8_XOR3((a), (b), (c)), (d), (e))
#define MLKEM_KECCAKF8_CHI(a, b, c) \
  _mm512_ternarylogic_epi64((a), (b), (c), 0xd2)

/* Consume one Theta D at a time so only the five parities stay live. */
#define MLKEM_KECCAKF8_THETA_COLUMN(CPREV, CNEXT, L1, L2, L3, L4, L5) \
  do {                                                                 \
    D = _mm512_xor_si512((CPREV), rotl64x8((CNEXT), 1));               \
    (L1) = _mm512_xor_si512((L1), D);                                  \
    (L2) = _mm512_xor_si512((L2), D);                                  \
    (L3) = _mm512_xor_si512((L3), D);                                  \
    (L4) = _mm512_xor_si512((L4), D);                                  \
    (L5) = _mm512_xor_si512((L5), D);                                  \
  } while (0)

#define MLKEM_KECCAKF8_RHOPI(L1, L2, L3, L4, L5, R1, R2, R3, R4, R5) \
  do {                                                                 \
    if ((R1) != 0) (L1) = rotl64x8((L1), (R1));                       \
    (L2) = rotl64x8((L2), (R2));                                       \
    (L3) = rotl64x8((L3), (R3));                                       \
    (L4) = rotl64x8((L4), (R4));                                       \
    (L5) = rotl64x8((L5), (R5));                                       \
  } while (0)

/* Logical rows hold B at cyclic offsets 0, 2, 4, 1, and 3 respectively. */
#define MLKEM_KECCAKF8_ROW0(L1, L2, L3, L4, L5)                     \
  do {                                                               \
    MLKEM_KECCAKF8_RHOPI((L1), (L2), (L3), (L4), (L5), 0, 44, 43,  \
                          21, 14);                                   \
    __m512i T0 = (L1), T1 = (L2);                                    \
    (L1) = MLKEM_KECCAKF8_CHI(T0, T1, (L3));                         \
    (L2) = MLKEM_KECCAKF8_CHI(T1, (L3), (L4));                       \
    (L3) = MLKEM_KECCAKF8_CHI((L3), (L4), (L5));                     \
    (L4) = MLKEM_KECCAKF8_CHI((L4), (L5), T0);                       \
    (L5) = MLKEM_KECCAKF8_CHI((L5), T0, T1);                         \
  } while (0)

#define MLKEM_KECCAKF8_ROW1(L1, L2, L3, L4, L5)                     \
  do {                                                               \
    MLKEM_KECCAKF8_RHOPI((L1), (L2), (L3), (L4), (L5), 3, 45, 61,  \
                          28, 20);                                   \
    __m512i T0 = (L1), T1 = (L2);                                    \
    (L1) = MLKEM_KECCAKF8_CHI((L4), (L5), T0);                       \
    (L2) = MLKEM_KECCAKF8_CHI((L5), T0, T1);                         \
    (L5) = MLKEM_KECCAKF8_CHI((L3), (L4), (L5));                     \
    (L4) = MLKEM_KECCAKF8_CHI(T1, (L3), (L4));                       \
    (L3) = MLKEM_KECCAKF8_CHI(T0, T1, (L3));                         \
  } while (0)

#define MLKEM_KECCAKF8_ROW2(L1, L2, L3, L4, L5)                     \
  do {                                                               \
    MLKEM_KECCAKF8_RHOPI((L1), (L2), (L3), (L4), (L5), 18, 1, 6,   \
                          25, 8);                                    \
    __m512i T0 = (L1), T1 = (L2), T2 = (L3);                         \
    (L1) = MLKEM_KECCAKF8_CHI(T1, T2, (L4));                         \
    (L2) = MLKEM_KECCAKF8_CHI(T2, (L4), (L5));                       \
    (L3) = MLKEM_KECCAKF8_CHI((L4), (L5), T0);                       \
    (L4) = MLKEM_KECCAKF8_CHI((L5), T0, T1);                         \
    (L5) = MLKEM_KECCAKF8_CHI(T0, T1, T2);                           \
  } while (0)

#define MLKEM_KECCAKF8_ROW3(L1, L2, L3, L4, L5)                     \
  do {                                                               \
    MLKEM_KECCAKF8_RHOPI((L1), (L2), (L3), (L4), (L5), 36, 10, 15, \
                          56, 27);                                   \
    __m512i T0 = (L1), T1 = (L2), T3 = (L4);                         \
    (L1) = MLKEM_KECCAKF8_CHI((L5), T0, T1);                         \
    (L2) = MLKEM_KECCAKF8_CHI(T0, T1, (L3));                         \
    (L4) = MLKEM_KECCAKF8_CHI((L3), T3, (L5));                       \
    (L3) = MLKEM_KECCAKF8_CHI(T1, (L3), T3);                         \
    (L5) = MLKEM_KECCAKF8_CHI(T3, (L5), T0);                         \
  } while (0)

#define MLKEM_KECCAKF8_ROW4(L1, L2, L3, L4, L5)                     \
  do {                                                               \
    MLKEM_KECCAKF8_RHOPI((L1), (L2), (L3), (L4), (L5), 41, 2, 62,  \
                          55, 39);                                   \
    __m512i T0 = (L1), T1 = (L2), T2 = (L3);                         \
    (L1) = MLKEM_KECCAKF8_CHI(T2, (L4), (L5));                       \
    (L2) = MLKEM_KECCAKF8_CHI((L4), (L5), T0);                       \
    (L3) = MLKEM_KECCAKF8_CHI((L5), T0, T1);                         \
    (L5) = MLKEM_KECCAKF8_CHI(T1, T2, (L4));                         \
    (L4) = MLKEM_KECCAKF8_CHI(T0, T1, T2);                           \
  } while (0)

#define MLKEM_KECCAKF8_ROUND0(L1, L2, L3, L4, L5, round)           \
  do {                                                              \
    Ba = MLKEM_KECCAKF8_XOR5(ba, ga, ka, ma, sa);                   \
    Be = MLKEM_KECCAKF8_XOR5(be, ge, ke, me, se);                   \
    Bi = MLKEM_KECCAKF8_XOR5(bi, gi, ki, mi, si);                   \
    Bo = MLKEM_KECCAKF8_XOR5(bo, go, ko, mo, so);                   \
    Bu = MLKEM_KECCAKF8_XOR5(bu, gu, ku, mu, su);                   \
    MLKEM_KECCAKF8_THETA_COLUMN(Bu, Be, ba, ga, ka, ma, sa);        \
    MLKEM_KECCAKF8_THETA_COLUMN(Ba, Bi, be, ge, ke, me, se);        \
    MLKEM_KECCAKF8_THETA_COLUMN(Be, Bo, bi, gi, ki, mi, si);        \
    MLKEM_KECCAKF8_THETA_COLUMN(Bi, Bu, bo, go, ko, mo, so);        \
    MLKEM_KECCAKF8_THETA_COLUMN(Bo, Ba, bu, gu, ku, mu, su);        \
    MLKEM_KECCAKF8_ROW0((L1), (L2), (L3), (L4), (L5));             \
    (L1) = _mm512_xor_si512(                                        \
        (L1), _mm512_set1_epi64((long long)rc[(round)]));           \
  } while (0)

#define MLKEM_KECCAKF8_FOUR_ROUNDS(i)                                \
  do {                                                               \
    MLKEM_KECCAKF8_ROUND0(ba, ge, ki, mo, su, (i));                  \
    MLKEM_KECCAKF8_ROW1(ka, me, si, bo, gu);                         \
    MLKEM_KECCAKF8_ROW2(sa, be, gi, ko, mu);                         \
    MLKEM_KECCAKF8_ROW3(ga, ke, mi, so, bu);                         \
    MLKEM_KECCAKF8_ROW4(ma, se, bi, go, ku);                         \
    MLKEM_KECCAKF8_ROUND0(ba, me, gi, so, ku, (i) + 1);              \
    MLKEM_KECCAKF8_ROW1(sa, ke, bi, mo, gu);                         \
    MLKEM_KECCAKF8_ROW2(ma, ge, si, ko, bu);                         \
    MLKEM_KECCAKF8_ROW3(ka, be, mi, go, su);                         \
    MLKEM_KECCAKF8_ROW4(ga, se, ki, bo, mu);                         \
    MLKEM_KECCAKF8_ROUND0(ba, ke, si, go, mu, (i) + 2);              \
    MLKEM_KECCAKF8_ROW1(ma, be, ki, so, gu);                         \
    MLKEM_KECCAKF8_ROW2(ga, me, bi, ko, su);                         \
    MLKEM_KECCAKF8_ROW3(sa, ge, mi, bo, ku);                         \
    MLKEM_KECCAKF8_ROW4(ka, se, gi, mo, bu);                         \
    MLKEM_KECCAKF8_ROUND0(ba, be, bi, bo, bu, (i) + 3);              \
    MLKEM_KECCAKF8_ROW1(ga, ge, gi, go, gu);                         \
    MLKEM_KECCAKF8_ROW2(ka, ke, ki, ko, ku);                         \
    MLKEM_KECCAKF8_ROW3(ma, me, mi, mo, mu);                         \
    MLKEM_KECCAKF8_ROW4(sa, se, si, so, su);                         \
  } while (0)

#if !defined(__clang__)
static void keccakf8(__m512i st[25]) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  __m512i ba = st[0], be = st[1], bi = st[2], bo = st[3], bu = st[4];
  __m512i ga = st[5], ge = st[6], gi = st[7], go = st[8], gu = st[9];
  __m512i ka = st[10], ke = st[11], ki = st[12], ko = st[13];
  __m512i ku = st[14], ma = st[15], me = st[16], mi = st[17];
  __m512i mo = st[18], mu = st[19], sa = st[20], se = st[21];
  __m512i si = st[22], so = st[23], su = st[24];

  for (int round = 0; round < 24; round += 4) {
    MLKEM_KECCAKF8_FOUR_ROUNDS(round);
  }

  st[0] = ba;    st[1] = be;    st[2] = bi;    st[3] = bo;    st[4] = bu;
  st[5] = ga;    st[6] = ge;    st[7] = gi;    st[8] = go;    st[9] = gu;
  st[10] = ka;   st[11] = ke;   st[12] = ki;   st[13] = ko;   st[14] = ku;
  st[15] = ma;   st[16] = me;   st[17] = mi;   st[18] = mo;   st[19] = mu;
  st[20] = sa;   st[21] = se;   st[22] = si;   st[23] = so;   st[24] = su;
}
#else

/* Encryption always has seven ETA2 streams, so specialize the sparse state. */
static MLKEM_NOINLINE void keccakf8_sparse_eta2x7_32(
    const uint8_t seed[32], const uint8_t nonce[8], __m512i st[16]) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  const __m512i zero = _mm512_setzero_si512();
  __m512i ba = _mm512_set1_epi64((long long)load64_le(seed + 0));
  __m512i be = _mm512_set1_epi64((long long)load64_le(seed + 8));
  __m512i bi = _mm512_set1_epi64((long long)load64_le(seed + 16));
  __m512i bo = _mm512_set1_epi64((long long)load64_le(seed + 24));
  __m512i bu = _mm512_set_epi64(
      (long long)((uint64_t)nonce[7] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[6] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[5] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[4] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
  __m512i ga = zero, ge = zero, gi = zero, go = zero, gu = zero;
  __m512i ka = zero, ke = zero, ki = zero, ko = zero, ku = zero;
  __m512i ma = zero;
  __m512i me = _mm512_set1_epi64((long long)(0x80ULL << 56));
  __m512i mi = zero, mo = zero, mu = zero;
  __m512i sa = zero, se = zero, si = zero, so = zero, su = zero;

  for (int round = 0;; round += 4) {
    MLKEM_KECCAKF8_ROUND0(ba, ge, ki, mo, su, round);
    MLKEM_KECCAKF8_ROW1(ka, me, si, bo, gu);
    MLKEM_KECCAKF8_ROW2(sa, be, gi, ko, mu);
    MLKEM_KECCAKF8_ROW3(ga, ke, mi, so, bu);
    MLKEM_KECCAKF8_ROW4(ma, se, bi, go, ku);
    MLKEM_KECCAKF8_ROUND0(ba, me, gi, so, ku, round + 1);
    MLKEM_KECCAKF8_ROW1(sa, ke, bi, mo, gu);
    MLKEM_KECCAKF8_ROW2(ma, ge, si, ko, bu);
    MLKEM_KECCAKF8_ROW3(ka, be, mi, go, su);
    MLKEM_KECCAKF8_ROW4(ga, se, ki, bo, mu);
    MLKEM_KECCAKF8_ROUND0(ba, ke, si, go, mu, round + 2);
    MLKEM_KECCAKF8_ROW1(ma, be, ki, so, gu);
    MLKEM_KECCAKF8_ROW2(ga, me, bi, ko, su);
    MLKEM_KECCAKF8_ROW3(sa, ge, mi, bo, ku);
    MLKEM_KECCAKF8_ROW4(ka, se, gi, mo, bu);
    MLKEM_KECCAKF8_ROUND0(ba, be, bi, bo, bu, round + 3);
    MLKEM_KECCAKF8_ROW1(ga, ge, gi, go, gu);
    MLKEM_KECCAKF8_ROW2(ka, ke, ki, ko, ku);

    if (round == 20) {
      /* ETA2 observes words 0..15; finish only word 15 in the last row. */
      __m512i T0 = rotl64x8(ma, 36);
      __m512i T1 = rotl64x8(me, 10);
      __m512i T4 = rotl64x8(mu, 27);
      ma = MLKEM_KECCAKF8_CHI(T4, T0, T1);
      break;
    }

    MLKEM_KECCAKF8_ROW3(ma, me, mi, mo, mu);
    MLKEM_KECCAKF8_ROW4(sa, se, si, so, su);
  }

  st[0] = ba;   st[1] = be;   st[2] = bi;   st[3] = bo;
  st[4] = bu;   st[5] = ga;   st[6] = ge;   st[7] = gi;
  st[8] = go;   st[9] = gu;   st[10] = ka;  st[11] = ke;
  st[12] = ki;  st[13] = ko;  st[14] = ku;  st[15] = ma;
}
#endif
#if !defined(__clang__)

/* Fresh x8 SHAKE states are sparse; one lane may carry an independent seed. */
/* GCC post-reload scheduling regresses this register-heavy round schedule. */
static MLKEM_NOINLINE __attribute__((optimize("no-schedule-insns2,no-unroll-loops"))) void
keccakf8_sparse_32(
    const uint8_t seed[32], const uint8_t *nonce,
    const uint8_t *mixed_seed, __m512i *st) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  __m512i zero = _mm512_setzero_si512();
  __m512i ba = _mm512_set1_epi64((long long)load64_le(seed + 0));
  __m512i be = _mm512_set1_epi64((long long)load64_le(seed + 8));
  __m512i bi = _mm512_set1_epi64((long long)load64_le(seed + 16));
  __m512i bo = _mm512_set1_epi64((long long)load64_le(seed + 24));
  __m512i bu, me = zero, sa = zero;
  __m512i ga = zero, ge = zero, gi = zero, go = zero, gu = zero;
  __m512i ka = zero, ke = zero, ki = zero, ko = zero, ku = zero;
  __m512i ma = zero, mi = zero, mo = zero, mu = zero;
  __m512i se = zero, si = zero, so = zero, su = zero;

  /* Preserve the existing x7 noise path before checking mixed modes. */
  if (nonce != NULL && mixed_seed == NULL) {
    bu = _mm512_set_epi64(
        (long long)((uint64_t)nonce[7] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[6] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[5] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[4] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
    me = _mm512_set1_epi64((long long)(0x80ULL << 56));
  } else if (nonce != NULL) {
    /* Fill the idle eighth lane with the independent matrix tail. */
    ba = _mm512_set_epi64((long long)load64_le(mixed_seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0));
    be = _mm512_set_epi64((long long)load64_le(mixed_seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8));
    bi = _mm512_set_epi64((long long)load64_le(mixed_seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16));
    bo = _mm512_set_epi64((long long)load64_le(mixed_seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24));
    bu = _mm512_set_epi64(
        0x1f0202LL,
        (long long)((uint64_t)nonce[6] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[5] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[4] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
        (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
    me = _mm512_set_epi64(
        0, (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
        (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
        (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
        (long long)(0x80ULL << 56));
    sa = _mm512_set_epi64((long long)(0x80ULL << 56), 0, 0, 0, 0, 0, 0, 0);
  } else if (mixed_seed != NULL) {
    ba = _mm512_set_epi64(0, (long long)load64_le(mixed_seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0),
                          (long long)load64_le(seed + 0));
    be = _mm512_set_epi64(0, (long long)load64_le(mixed_seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8),
                          (long long)load64_le(seed + 8));
    bi = _mm512_set_epi64(0, (long long)load64_le(mixed_seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16),
                          (long long)load64_le(seed + 16));
    bo = _mm512_set_epi64(0, (long long)load64_le(mixed_seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24),
                          (long long)load64_le(seed + 24));
    bu = _mm512_set_epi64(0, 0x1f0202LL, 0x1f05LL, 0x1f04LL,
                          0x1f03LL, 0x1f02LL, 0x1f01LL, 0x1f00LL);
    me = _mm512_set_epi64(0, 0, (long long)(0x80ULL << 56),
                          (long long)(0x80ULL << 56),
                          (long long)(0x80ULL << 56),
                          (long long)(0x80ULL << 56),
                          (long long)(0x80ULL << 56),
                          (long long)(0x80ULL << 56));
    sa = _mm512_set_epi64(0, (long long)(0x80ULL << 56), 0, 0, 0, 0, 0, 0);
  } else {
    bu = _mm512_set_epi64(
        0x1f0102LL, 0x1f0002LL, 0x1f0201LL, 0x1f0101LL,
        0x1f0001LL, 0x1f0200LL, 0x1f0100LL, 0x1f0000LL);
    sa = _mm512_set1_epi64((long long)(0x80ULL << 56));
  }

  /* Peel only sparse round 0; keep rounds 1..23 in one rotating loop body. */
  MLKEM_KECCAKF8_ROUND0(ba, ge, ki, mo, su, 0);
  MLKEM_KECCAKF8_ROW1(ka, me, si, bo, gu);
  MLKEM_KECCAKF8_ROW2(sa, be, gi, ko, mu);
  MLKEM_KECCAKF8_ROW3(ga, ke, mi, so, bu);
  MLKEM_KECCAKF8_ROW4(ma, se, bi, go, ku);

  int round = 1;
  for (;;) {
    MLKEM_KECCAKF8_ROUND0(ba, me, gi, so, ku, round);
    MLKEM_KECCAKF8_ROW1(sa, ke, bi, mo, gu);
    MLKEM_KECCAKF8_ROW2(ma, ge, si, ko, bu);
    MLKEM_KECCAKF8_ROW3(ka, be, mi, go, su);
    MLKEM_KECCAKF8_ROW4(ga, se, ki, bo, mu);
    round++;

    MLKEM_KECCAKF8_ROUND0(ba, ke, si, go, mu, round);
    MLKEM_KECCAKF8_ROW1(ma, be, ki, so, gu);
    MLKEM_KECCAKF8_ROW2(ga, me, bi, ko, su);
    MLKEM_KECCAKF8_ROW3(sa, ge, mi, bo, ku);
    MLKEM_KECCAKF8_ROW4(ka, se, gi, mo, bu);
    round++;

    MLKEM_KECCAKF8_ROUND0(ba, be, bi, bo, bu, round);
    MLKEM_KECCAKF8_ROW1(ga, ge, gi, go, gu);
    MLKEM_KECCAKF8_ROW2(ka, ke, ki, ko, ku);
    MLKEM_KECCAKF8_ROW3(ma, me, mi, mo, mu);
    MLKEM_KECCAKF8_ROW4(sa, se, si, so, su);
    round++;
    if (round == 24) break;

    MLKEM_KECCAKF8_ROUND0(ba, ge, ki, mo, su, round);
    MLKEM_KECCAKF8_ROW1(ka, me, si, bo, gu);
    MLKEM_KECCAKF8_ROW2(sa, be, gi, ko, mu);
    MLKEM_KECCAKF8_ROW3(ga, ke, mi, so, bu);
    MLKEM_KECCAKF8_ROW4(ma, se, bi, go, ku);
    round++;
  }

  st[0] = ba;   st[1] = be;   st[2] = bi;   st[3] = bo;
  st[4] = bu;   st[5] = ga;   st[6] = ge;   st[7] = gi;
  st[8] = go;   st[9] = gu;   st[10] = ka;  st[11] = ke;
  st[12] = ki;  st[13] = ko;  st[14] = ku;  st[15] = ma;
  if (nonce == NULL || mixed_seed != NULL) {
    st[16] = me;  st[17] = mi;  st[18] = mo;  st[19] = mu;
    st[20] = sa;  st[21] = se;  st[22] = si;  st[23] = so;  st[24] = su;
  }
}

/* Diagnostic upper bound for keeping the x8 state live across a permutation
 * boundary. Production still needs to emit the rate between permutations. */
static void keccakf8_2(__m512i st[25]) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  __m512i ba = st[0], be = st[1], bi = st[2], bo = st[3], bu = st[4];
  __m512i ga = st[5], ge = st[6], gi = st[7], go = st[8], gu = st[9];
  __m512i ka = st[10], ke = st[11], ki = st[12], ko = st[13];
  __m512i ku = st[14], ma = st[15], me = st[16], mi = st[17];
  __m512i mo = st[18], mu = st[19], sa = st[20], se = st[21];
  __m512i si = st[22], so = st[23], su = st[24];

  for (int permutation = 0; permutation < 2; permutation++) {
    for (int round = 0; round < 24; round += 4) {
      MLKEM_KECCAKF8_FOUR_ROUNDS(round);
    }
  }

  st[0] = ba;    st[1] = be;    st[2] = bi;    st[3] = bo;    st[4] = bu;
  st[5] = ga;    st[6] = ge;    st[7] = gi;    st[8] = go;    st[9] = gu;
  st[10] = ka;   st[11] = ke;   st[12] = ki;   st[13] = ko;   st[14] = ku;
  st[15] = ma;   st[16] = me;   st[17] = mi;   st[18] = mo;   st[19] = mu;
  st[20] = sa;   st[21] = se;   st[22] = si;   st[23] = so;   st[24] = su;
}

#define MLKEM_KECCAKF8_STORE4X4(s0, s1, s2, s3, v0, v1, v2, v3) \
  do {                                                            \
    __m256i t0 = _mm256_unpacklo_epi64((v0), (v1));                \
    __m256i t1 = _mm256_unpackhi_epi64((v0), (v1));                \
    __m256i t2 = _mm256_unpacklo_epi64((v2), (v3));                \
    __m256i t3 = _mm256_unpackhi_epi64((v2), (v3));                \
    _mm256_storeu_si256((__m256i *)(s0),                           \
                        _mm256_permute2x128_si256(t0, t2, 0x20));  \
    _mm256_storeu_si256((__m256i *)(s2),                           \
                        _mm256_permute2x128_si256(t0, t2, 0x31));  \
    _mm256_storeu_si256((__m256i *)(s1),                           \
                        _mm256_permute2x128_si256(t1, t3, 0x20));  \
    _mm256_storeu_si256((__m256i *)(s3),                           \
                        _mm256_permute2x128_si256(t1, t3, 0x31));  \
  } while (0)

#if defined(__AVX512DQ__)
#define MLKEM_KECCAKF8_HI256(x) _mm512_extracti64x4_epi64((x), 1)
#else
#define MLKEM_KECCAKF8_HI256(x) \
  _mm512_castsi512_si256(_mm512_shuffle_i64x2((x), (x), 0xee))
#endif

#define MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, lane_off,       \
                                   v0, v1, v2, v3)                    \
  do {                                                                \
    size_t o = (block_off) + (lane_off);                               \
    MLKEM_KECCAKF8_STORE4X4(                                          \
        (stream)[0] + o, (stream)[1] + o, (stream)[2] + o,            \
        (stream)[3] + o, _mm512_castsi512_si256((v0)),                 \
        _mm512_castsi512_si256((v1)), _mm512_castsi512_si256((v2)),   \
        _mm512_castsi512_si256((v3)));                                 \
    MLKEM_KECCAKF8_STORE4X4(                                          \
        (stream)[4] + o, (stream)[5] + o, (stream)[6] + o,            \
        (stream)[7] + o, MLKEM_KECCAKF8_HI256((v0)),                  \
        MLKEM_KECCAKF8_HI256((v1)), MLKEM_KECCAKF8_HI256((v2)),       \
        MLKEM_KECCAKF8_HI256((v3)));                                  \
  } while (0)

#define MLKEM_KECCAKF8_STORE_LAST4(s0, s1, s2, s3, value) \
  do {                                                       \
    __m256i v = (value);                                     \
    __m128i lo = _mm256_castsi256_si128(v);                  \
    __m128i hi = _mm256_extracti128_si256(v, 1);             \
    uint64_t w0 = (uint64_t)_mm_cvtsi128_si64(lo);           \
    uint64_t w1 =                                             \
        (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(lo, 8));  \
    uint64_t w2 = (uint64_t)_mm_cvtsi128_si64(hi);           \
    uint64_t w3 =                                             \
        (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(hi, 8));  \
    memcpy((s0) + 160, &w0, 8);                              \
    memcpy((s1) + 160, &w1, 8);                              \
    memcpy((s2) + 160, &w2, 8);                              \
    memcpy((s3) + 160, &w3, 8);                              \
  } while (0)

/* Keep the state live while emitting the second and third XOF rate blocks. */
/* GCC post-reload scheduling regresses this register-heavy round schedule. */
static MLKEM_NOINLINE __attribute__((optimize("no-schedule-insns2"))) void
keccakf8_2_store_blocks(
    __m512i st[25], uint8_t stream[8][504]) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  __m512i ba = st[0], be = st[1], bi = st[2], bo = st[3], bu = st[4];
  __m512i ga = st[5], ge = st[6], gi = st[7], go = st[8], gu = st[9];
  __m512i ka = st[10], ke = st[11], ki = st[12], ko = st[13];
  __m512i ku = st[14], ma = st[15], me = st[16], mi = st[17];
  __m512i mo = st[18], mu = st[19], sa = st[20], se = st[21];
  __m512i si = st[22], so = st[23], su = st[24];

  for (int permutation = 0; permutation < 2; permutation++) {
    for (int round = 0; round < 24; round += 4) {
      MLKEM_KECCAKF8_FOUR_ROUNDS(round);
    }

    size_t block_off = (size_t)(permutation + 1) * 168;
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 0, ba, be, bi, bo);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 32, bu, ga, ge, gi);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 64, go, gu, ka, ke);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 96, ki, ko, ku, ma);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 128, me, mi, mo, mu);
    MLKEM_KECCAKF8_STORE_LAST4(stream[0] + block_off,
                               stream[1] + block_off,
                               stream[2] + block_off,
                               stream[3] + block_off,
                               _mm512_castsi512_si256(sa));
    MLKEM_KECCAKF8_STORE_LAST4(stream[4] + block_off,
                               stream[5] + block_off,
                               stream[6] + block_off,
                               stream[7] + block_off,
                               MLKEM_KECCAKF8_HI256(sa));
  }

  st[0] = ba;    st[1] = be;    st[2] = bi;    st[3] = bo;    st[4] = bu;
  st[5] = ga;    st[6] = ge;    st[7] = gi;    st[8] = go;    st[9] = gu;
  st[10] = ka;   st[11] = ke;   st[12] = ki;   st[13] = ko;   st[14] = ku;
  st[15] = ma;   st[16] = me;   st[17] = mi;   st[18] = mo;   st[19] = mu;
  st[20] = sa;   st[21] = se;   st[22] = si;   st[23] = so;   st[24] = su;
}

/* Keep the matrix state live through all three initial XOF rate blocks. */
static MLKEM_NOINLINE __attribute__((optimize("no-schedule-insns2"))) void
keccakf8_sparse_matrix_3_store_blocks(
    const uint8_t seed[32], __m512i st[25], uint8_t stream[8][504]) {
  __m512i Ba, Be, Bi, Bo, Bu, D;
  __m512i zero = _mm512_setzero_si512();
  __m512i ba = _mm512_set1_epi64((long long)load64_le(seed + 0));
  __m512i be = _mm512_set1_epi64((long long)load64_le(seed + 8));
  __m512i bi = _mm512_set1_epi64((long long)load64_le(seed + 16));
  __m512i bo = _mm512_set1_epi64((long long)load64_le(seed + 24));
  __m512i bu = _mm512_set_epi64(
      0x1f0102LL, 0x1f0002LL, 0x1f0201LL, 0x1f0101LL,
      0x1f0001LL, 0x1f0200LL, 0x1f0100LL, 0x1f0000LL);
  __m512i ga = zero, ge = zero, gi = zero, go = zero, gu = zero;
  __m512i ka = zero, ke = zero, ki = zero, ko = zero, ku = zero;
  __m512i ma = zero, me = zero, mi = zero, mo = zero, mu = zero;
  __m512i sa = _mm512_set1_epi64((long long)(0x80ULL << 56));
  __m512i se = zero, si = zero, so = zero, su = zero;

  for (int block = 0; block < 3; block++) {
    for (int round = 0; round < 24; round += 4) {
      MLKEM_KECCAKF8_FOUR_ROUNDS(round);
    }

    size_t block_off = (size_t)block * 168;
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 0, ba, be, bi, bo);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 32, bu, ga, ge, gi);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 64, go, gu, ka, ke);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 96, ki, ko, ku, ma);
    MLKEM_KECCAKF8_STORE_RATE4(stream, block_off, 128, me, mi, mo, mu);
    MLKEM_KECCAKF8_STORE_LAST4(stream[0] + block_off,
                               stream[1] + block_off,
                               stream[2] + block_off,
                               stream[3] + block_off,
                               _mm512_castsi512_si256(sa));
    MLKEM_KECCAKF8_STORE_LAST4(stream[4] + block_off,
                               stream[5] + block_off,
                               stream[6] + block_off,
                               stream[7] + block_off,
                               MLKEM_KECCAKF8_HI256(sa));
  }

  st[0] = ba;    st[1] = be;    st[2] = bi;    st[3] = bo;    st[4] = bu;
  st[5] = ga;    st[6] = ge;    st[7] = gi;    st[8] = go;    st[9] = gu;
  st[10] = ka;   st[11] = ke;   st[12] = ki;   st[13] = ko;   st[14] = ku;
  st[15] = ma;   st[16] = me;   st[17] = mi;   st[18] = mo;   st[19] = mu;
  st[20] = sa;   st[21] = se;   st[22] = si;   st[23] = so;   st[24] = su;
}

#undef MLKEM_KECCAKF8_STORE_LAST4
#undef MLKEM_KECCAKF8_STORE_RATE4
#undef MLKEM_KECCAKF8_HI256
#undef MLKEM_KECCAKF8_STORE4X4
#endif /* !defined(__clang__) */

#undef MLKEM_KECCAKF8_FOUR_ROUNDS
#undef MLKEM_KECCAKF8_ROW4
#undef MLKEM_KECCAKF8_ROW3
#undef MLKEM_KECCAKF8_ROW2
#undef MLKEM_KECCAKF8_ROW1
#undef MLKEM_KECCAKF8_ROW0
#undef MLKEM_KECCAKF8_ROUND0
#undef MLKEM_KECCAKF8_RHOPI
#undef MLKEM_KECCAKF8_THETA_COLUMN
#undef MLKEM_KECCAKF8_CHI
#undef MLKEM_KECCAKF8_XOR5
#undef MLKEM_KECCAKF8_XOR3
#if defined(__clang__)
static void keccakf8(__m512i st[25]) {
  __m512i a0 = st[0], a1 = st[1], a2 = st[2], a3 = st[3], a4 = st[4];
  __m512i a5 = st[5], a6 = st[6], a7 = st[7], a8 = st[8], a9 = st[9];
  __m512i a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13];
  __m512i a14 = st[14], a15 = st[15], a16 = st[16], a17 = st[17];
  __m512i a18 = st[18], a19 = st[19], a20 = st[20], a21 = st[21];
  __m512i a22 = st[22], a23 = st[23], a24 = st[24];

  for (int round = 0; round < 24; round++) {
    __m512i c0 = _mm512_xor_si512(_mm512_xor_si512(_mm512_xor_si512(a0, a5), _mm512_xor_si512(a10, a15)), a20);
    __m512i c1 = _mm512_xor_si512(_mm512_xor_si512(_mm512_xor_si512(a1, a6), _mm512_xor_si512(a11, a16)), a21);
    __m512i c2 = _mm512_xor_si512(_mm512_xor_si512(_mm512_xor_si512(a2, a7), _mm512_xor_si512(a12, a17)), a22);
    __m512i c3 = _mm512_xor_si512(_mm512_xor_si512(_mm512_xor_si512(a3, a8), _mm512_xor_si512(a13, a18)), a23);
    __m512i c4 = _mm512_xor_si512(_mm512_xor_si512(_mm512_xor_si512(a4, a9), _mm512_xor_si512(a14, a19)), a24);
    __m512i d0 = _mm512_xor_si512(c4, rotl64x8(c1, 1));
    __m512i d1 = _mm512_xor_si512(c0, rotl64x8(c2, 1));
    __m512i d2 = _mm512_xor_si512(c1, rotl64x8(c3, 1));
    __m512i d3 = _mm512_xor_si512(c2, rotl64x8(c4, 1));
    __m512i d4 = _mm512_xor_si512(c3, rotl64x8(c0, 1));

    a0 = _mm512_xor_si512(a0, d0);   a5 = _mm512_xor_si512(a5, d0);
    a10 = _mm512_xor_si512(a10, d0); a15 = _mm512_xor_si512(a15, d0);
    a20 = _mm512_xor_si512(a20, d0);
    a1 = _mm512_xor_si512(a1, d1);   a6 = _mm512_xor_si512(a6, d1);
    a11 = _mm512_xor_si512(a11, d1); a16 = _mm512_xor_si512(a16, d1);
    a21 = _mm512_xor_si512(a21, d1);
    a2 = _mm512_xor_si512(a2, d2);   a7 = _mm512_xor_si512(a7, d2);
    a12 = _mm512_xor_si512(a12, d2); a17 = _mm512_xor_si512(a17, d2);
    a22 = _mm512_xor_si512(a22, d2);
    a3 = _mm512_xor_si512(a3, d3);   a8 = _mm512_xor_si512(a8, d3);
    a13 = _mm512_xor_si512(a13, d3); a18 = _mm512_xor_si512(a18, d3);
    a23 = _mm512_xor_si512(a23, d3);
    a4 = _mm512_xor_si512(a4, d4);   a9 = _mm512_xor_si512(a9, d4);
    a14 = _mm512_xor_si512(a14, d4); a19 = _mm512_xor_si512(a19, d4);
    a24 = _mm512_xor_si512(a24, d4);

    __m512i b0 = a0;
    __m512i b1 = rotl64x8(a6, 44);
    __m512i b2 = rotl64x8(a12, 43);
    __m512i b3 = rotl64x8(a18, 21);
    __m512i b4 = rotl64x8(a24, 14);
    __m512i b5 = rotl64x8(a3, 28);
    __m512i b6 = rotl64x8(a9, 20);
    __m512i b7 = rotl64x8(a10, 3);
    __m512i b8 = rotl64x8(a16, 45);
    __m512i b9 = rotl64x8(a22, 61);
    __m512i b10 = rotl64x8(a1, 1);
    __m512i b11 = rotl64x8(a7, 6);
    __m512i b12 = rotl64x8(a13, 25);
    __m512i b13 = rotl64x8(a19, 8);
    __m512i b14 = rotl64x8(a20, 18);
    __m512i b15 = rotl64x8(a4, 27);
    __m512i b16 = rotl64x8(a5, 36);
    __m512i b17 = rotl64x8(a11, 10);
    __m512i b18 = rotl64x8(a17, 15);
    __m512i b19 = rotl64x8(a23, 56);
    __m512i b20 = rotl64x8(a2, 62);
    __m512i b21 = rotl64x8(a8, 55);
    __m512i b22 = rotl64x8(a14, 39);
    __m512i b23 = rotl64x8(a15, 41);
    __m512i b24 = rotl64x8(a21, 2);

#if defined(__AVX512VL__) && defined(__AVX512F__)
#define CHIX8(x, y, z) _mm512_ternarylogic_epi64((x), (y), (z), 0xd2)
#else
#define CHIX8(x, y, z) _mm512_xor_si512((x), _mm512_andnot_si512((y), (z)))
#endif
    a0 = CHIX8(b0, b1, b2);
    a1 = CHIX8(b1, b2, b3);
    a2 = CHIX8(b2, b3, b4);
    a3 = CHIX8(b3, b4, b0);
    a4 = CHIX8(b4, b0, b1);
    a5 = CHIX8(b5, b6, b7);
    a6 = CHIX8(b6, b7, b8);
    a7 = CHIX8(b7, b8, b9);
    a8 = CHIX8(b8, b9, b5);
    a9 = CHIX8(b9, b5, b6);
    a10 = CHIX8(b10, b11, b12);
    a11 = CHIX8(b11, b12, b13);
    a12 = CHIX8(b12, b13, b14);
    a13 = CHIX8(b13, b14, b10);
    a14 = CHIX8(b14, b10, b11);
    a15 = CHIX8(b15, b16, b17);
    a16 = CHIX8(b16, b17, b18);
    a17 = CHIX8(b17, b18, b19);
    a18 = CHIX8(b18, b19, b15);
    a19 = CHIX8(b19, b15, b16);
    a20 = CHIX8(b20, b21, b22);
    a21 = CHIX8(b21, b22, b23);
    a22 = CHIX8(b22, b23, b24);
    a23 = CHIX8(b23, b24, b20);
    a24 = CHIX8(b24, b20, b21);
#undef CHIX8

    a0 = _mm512_xor_si512(a0, _mm512_set1_epi64((long long)rc[round]));
  }

  st[0] = a0;    st[1] = a1;    st[2] = a2;    st[3] = a3;    st[4] = a4;
  st[5] = a5;    st[6] = a6;    st[7] = a7;    st[8] = a8;    st[9] = a9;
  st[10] = a10;  st[11] = a11;  st[12] = a12;  st[13] = a13;  st[14] = a14;
  st[15] = a15;  st[16] = a16;  st[17] = a17;  st[18] = a18;  st[19] = a19;
  st[20] = a20;  st[21] = a21;  st[22] = a22;  st[23] = a23;  st[24] = a24;
}
#endif /* defined(__clang__) */
#endif /* defined(__GNUC__) */
#endif /* defined(__AVX512F__) */


#endif

/* The "absorb" + "squeeze" style code. We'll define a small struct to hold the
 * state. */
typedef struct {
  uint64_t state[25];
  size_t rate_bytes; /* e.g. 136 for SHA3-256, 168 for Shake128, etc. */
  size_t absorb_pos; /* how many bytes in the current block are absorbed */
  int finalized;     /* whether we called domain padding/final absorbing */
} keccak_ctx;

/* Initialize the context with a given rate (in bytes). */
static void keccak_init(keccak_ctx *ctx, size_t rate_bytes) {
  memset(ctx, 0, sizeof(*ctx));
  ctx->rate_bytes = rate_bytes;
  ctx->absorb_pos = 0;
  ctx->finalized = 0;
}

/* Absorb arbitrary data. */
static void keccak_absorb(keccak_ctx *ctx, const uint8_t *in, size_t inlen) {
  size_t idx = 0;
  while (idx < inlen) {
    // If the current block is full, permute.
    if (ctx->absorb_pos == ctx->rate_bytes) {
      keccakf(ctx->state);
      ctx->absorb_pos = 0;
    }

    size_t can_take = ctx->rate_bytes - ctx->absorb_pos;
    size_t take = (inlen - idx < can_take) ? (inlen - idx) : can_take;

    if ((ctx->absorb_pos & 7u) == 0) {
      while (take >= 8) {
        ctx->state[ctx->absorb_pos >> 3] ^= load64_le(in + idx);
        ctx->absorb_pos += 8;
        idx += 8;
        take -= 8;
      }
    }

    for (size_t i = 0; i < take; i++) {
      ((uint8_t *)ctx->state)[ctx->absorb_pos + i] ^= in[idx + i];
    }
    ctx->absorb_pos += take;
    idx += take;
  }
}

/* Absorb fixed ML-KEM seeds without stack-copying seed||suffix buffers. */
static inline void keccak_absorb_32_lanes(keccak_ctx *ctx, const uint8_t *in) {
  ctx->state[0] ^= load64_le(in + 0);
  ctx->state[1] ^= load64_le(in + 8);
  ctx->state[2] ^= load64_le(in + 16);
  ctx->state[3] ^= load64_le(in + 24);
}

static inline void keccak_absorb_32_suffix1(keccak_ctx *ctx,
                                            const uint8_t *in,
                                            uint8_t suffix) {
  keccak_absorb_32_lanes(ctx, in);
  ((uint8_t *)ctx->state)[32] ^= suffix;
  ctx->absorb_pos = 33;
}

static inline void keccak_absorb_32_suffix2(keccak_ctx *ctx,
                                            const uint8_t *in,
                                            uint8_t suffix0,
                                            uint8_t suffix1) {
  keccak_absorb_32_lanes(ctx, in);
  ((uint8_t *)ctx->state)[32] ^= suffix0;
  ((uint8_t *)ctx->state)[33] ^= suffix1;
  ctx->absorb_pos = 34;
}

/* Finalize: domain separation and pad. */
static void keccak_finalize(keccak_ctx *ctx, uint8_t domain) {
  // Domain byte: XOR into the next unoccupied byte.
  ((uint8_t *)ctx->state)[ctx->absorb_pos] ^= domain;
  // XOR the last bit of the rate block with 0x80 => means we do the usual
  // keccak pad10 * 1.
  ((uint8_t *)ctx->state)[ctx->rate_bytes - 1] ^= 0x80;
  keccakf(ctx->state);
  ctx->absorb_pos = 0;
  ctx->finalized = 1;
}

/* Squeese out data after finalize. */
static void keccak_squeeze(keccak_ctx *ctx, uint8_t *out, size_t outlen) {
  size_t idx = 0;
  while (idx < outlen) {
    if (ctx->absorb_pos == ctx->rate_bytes) {
      keccakf(ctx->state);
      ctx->absorb_pos = 0;
    }
    size_t can_take = ctx->rate_bytes - ctx->absorb_pos;
    size_t will_copy = (outlen - idx < can_take) ? (outlen - idx) : can_take;
    memcpy(out + idx, ((uint8_t *)ctx->state) + ctx->absorb_pos, will_copy);
    ctx->absorb_pos += will_copy;
    idx += will_copy;
  }
}

#if defined(__AVX2__)
#if defined(MLKEM_ENABLE_KECCAK_AVX512VL_ASM) &&                    \
    defined(__x86_64__) && defined(__ELF__) && defined(__AVX512F__) && \
    defined(__AVX512VL__)
#define MLKEM_HAVE_SHA3_256_1184_AVX512VL 1
extern void mlkem_sha3_256_1184_avx512vl(const uint8_t in[1184],
                                          uint8_t out[32]);
#if defined(__GNUC__) && !defined(__clang__)
#define MLKEM_HAVE_SHA3_256_1184_SUFFIX6_AVX512VL 1
extern void mlkem_sha3_256_copy_1184_avx512vl(
    const uint8_t in[1184], uint8_t copy[1184], uint8_t out[32]);
extern void mlkem_sha3_256_1184_suffix6_avx512vl(
    const void *state4, const uint8_t in[776], uint8_t out[32]);
#endif
#define sha3_256_1184_avx2 mlkem_sha3_256_1184_avx512vl
#else
static void sha3_256_1184_avx2(const uint8_t in[1184], uint8_t out[32]);
#endif
#endif

static void sha3_256(const uint8_t *in, size_t inlen, uint8_t *out32) {
  // SHA3-256 => rate=1088 bits => 136 bytes, domain=0x06
  if (inlen == 1184) {  // ML-KEM-768 public key: K*384 + 32.
#if defined(__AVX2__)
    sha3_256_1184_avx2(in, out32);
#else
    uint64_t st[25] = {0};
    for (int block = 0; block < 8; block++) {
      const uint8_t *p = in + (size_t)block * 136;
#if defined(__AVX512F__)
      keccak_xor_lanes16_avx512(st, p);
#elif defined(__AVX2__)
      keccak_xor_lanes16_avx2(st, p);
#else
      for (int lane = 0; lane < 16; lane++) {
        st[lane] ^= load64_le(p + 8 * lane);
      }
#endif
      st[16] ^= load64_le(p + 128);
      keccakf(st);
    }
    const uint8_t *tail = in + 8 * 136;
#if defined(__AVX512F__)
    keccak_xor_lanes12_avx512(st, tail);
#elif defined(__AVX2__)
    for (int lane = 0; lane < 12; lane += 4) {
      __m256i s = _mm256_loadu_si256((const __m256i *)(st + lane));
      __m256i x = _mm256_loadu_si256(
          (const __m256i *)(const void *)(tail + 8 * lane));
      _mm256_storeu_si256((__m256i *)(st + lane), _mm256_xor_si256(s, x));
    }
#else
    for (int lane = 0; lane < 12; lane++) {
      st[lane] ^= load64_le(tail + 8 * lane);
    }
#endif
    st[12] ^= 0x06u;
    st[16] ^= 0x8000000000000000ULL;
    keccakf(st);
    memcpy(out32, st, 32);
#endif
    return;
  }

  keccak_ctx ctx;
  keccak_init(&ctx, 136);
  keccak_absorb(&ctx, in, inlen);
  keccak_finalize(&ctx, 0x06);
  keccak_squeeze(&ctx, out32, 32);
}

static void sha3_256_copy_1184(uint8_t *dst, const uint8_t *src,
                                uint8_t out32[32]) {
#if defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL) && defined(__GNUC__) && \
    !defined(__clang__)
  mlkem_sha3_256_copy_1184_avx512vl(src, dst, out32);
#elif defined(__AVX2__)
  memcpy(dst, src, 1184);
  sha3_256_1184_avx2(src, out32);
#else
  uint64_t st[25] = {0};
  for (int block = 0; block < 8; block++) {
    const uint8_t *p = src + (size_t)block * 136;
    uint8_t *q = dst + (size_t)block * 136;
#if defined(__AVX512F__)
    __m512i x0 = _mm512_loadu_si512((const void *)(p + 0));
    __m512i x1 = _mm512_loadu_si512((const void *)(p + 64));
    __m512i s0 = _mm512_loadu_si512((const void *)(st + 0));
    __m512i s1 = _mm512_loadu_si512((const void *)(st + 8));
    _mm512_storeu_si512((void *)(q + 0), x0);
    _mm512_storeu_si512((void *)(q + 64), x1);
    _mm512_storeu_si512((void *)(st + 0), _mm512_xor_si512(s0, x0));
    _mm512_storeu_si512((void *)(st + 8), _mm512_xor_si512(s1, x1));
#elif defined(__AVX2__)
    for (int lane = 0; lane < 16; lane += 4) {
      __m256i x = _mm256_loadu_si256(
          (const __m256i *)(const void *)(p + 8 * lane));
      __m256i state = _mm256_loadu_si256((const __m256i *)(st + lane));
      _mm256_storeu_si256((__m256i *)(void *)(q + 8 * lane), x);
      _mm256_storeu_si256((__m256i *)(st + lane),
                          _mm256_xor_si256(state, x));
    }
#else
    for (int lane = 0; lane < 16; lane++) {
      st[lane] ^= load64_le(p + 8 * lane);
    }
    memcpy(q, p, 128);
#endif
    uint64_t last = load64_le(p + 128);
    memcpy(q + 128, &last, sizeof(last));
    st[16] ^= last;
    keccakf(st);
  }

  const uint8_t *tail = src + 8 * 136;
  uint8_t *tail_dst = dst + 8 * 136;
#if defined(__AVX512F__)
  __m512i x0 = _mm512_loadu_si512((const void *)(tail + 0));
  __m256i x1 = _mm256_loadu_si256((const __m256i *)(const void *)(tail + 64));
  __m512i s0 = _mm512_loadu_si512((const void *)(st + 0));
  __m256i s1 = _mm256_loadu_si256((const __m256i *)(st + 8));
  _mm512_storeu_si512((void *)(tail_dst + 0), x0);
  _mm256_storeu_si256((__m256i *)(void *)(tail_dst + 64), x1);
  _mm512_storeu_si512((void *)(st + 0), _mm512_xor_si512(s0, x0));
  _mm256_storeu_si256((__m256i *)(st + 8), _mm256_xor_si256(s1, x1));
#elif defined(__AVX2__)
  for (int lane = 0; lane < 12; lane += 4) {
    __m256i x = _mm256_loadu_si256(
        (const __m256i *)(const void *)(tail + 8 * lane));
    __m256i state = _mm256_loadu_si256((const __m256i *)(st + lane));
    _mm256_storeu_si256((__m256i *)(void *)(tail_dst + 8 * lane), x);
    _mm256_storeu_si256((__m256i *)(st + lane),
                        _mm256_xor_si256(state, x));
  }
#else
  for (int lane = 0; lane < 12; lane++) {
    st[lane] ^= load64_le(tail + 8 * lane);
  }
  memcpy(tail_dst, tail, 96);
#endif
  st[12] ^= 0x06u;
  st[16] ^= 0x8000000000000000ULL;
  keccakf(st);
  memcpy(out32, st, 32);
#endif
}

/* ML-KEM only hashes 33 or 64 bytes with SHA3-512. Keep this fixed-rate path
 * separate so production section GC can discard the generic sponge. The
 * alignment stabilizes its hot LTO layout when rejection-only code changes. */
#if defined(__clang__)
static MLKEM_NOINLINE __attribute__((aligned(32))) void
sha3_512_mlkem_fixed(const uint8_t *in, size_t inlen, uint8_t *out64) {
  uint64_t st[25] = {0};
  st[0] = load64_le(in + 0);
  st[1] = load64_le(in + 8);
  st[2] = load64_le(in + 16);
  st[3] = load64_le(in + 24);
  if (inlen == 64) {
    st[4] = load64_le(in + 32);
    st[5] = load64_le(in + 40);
    st[6] = load64_le(in + 48);
    st[7] = load64_le(in + 56);
  } else {
    ((uint8_t *)st)[32] = in[32];
  }
  ((uint8_t *)st)[inlen] = 0x06;
  ((uint8_t *)st)[71] = 0x80;
  keccakf(st);
  memcpy(out64, st, 64);
  MLKEM_WIPE(st);
}
#define pq_sha3_512_mlkem(output, input, inlen) \
  sha3_512_mlkem_fixed((input), (inlen), (output))
#else
#define pq_sha3_512_mlkem(output, input, inlen) \
  pq_sha3_512((output), (input), (inlen))
#endif

static void sha3_512(const uint8_t *in, size_t inlen, uint8_t *out64) {
  // SHA3-512 => rate=576 bits => 72 bytes, domain=0x06
#if defined(__clang__)
  if (inlen == 33 || inlen == 64) {
    sha3_512_mlkem_fixed(in, inlen, out64);
    return;
  }
  if (inlen == 32) {
    uint64_t st[25] = {0};
    st[0] = load64_le(in + 0);
    st[1] = load64_le(in + 8);
    st[2] = load64_le(in + 16);
    st[3] = load64_le(in + 24);
    st[4] = 0x06u;
    st[8] = 0x8000000000000000ULL;
    keccakf(st);
    memcpy(out64, st, 64);
    MLKEM_WIPE(st);
    return;
  }
#else
  if (inlen == 32 || inlen == 64) {
    uint64_t st[25] = {0};
    st[0] = load64_le(in + 0);
    st[1] = load64_le(in + 8);
    st[2] = load64_le(in + 16);
    st[3] = load64_le(in + 24);
    if (inlen == 64) {
      st[4] = load64_le(in + 32);
      st[5] = load64_le(in + 40);
      st[6] = load64_le(in + 48);
      st[7] = load64_le(in + 56);
    }
    ((uint8_t *)st)[inlen] ^= 0x06;
    ((uint8_t *)st)[71] ^= 0x80;
    keccakf(st);
    memcpy(out64, st, 64);
    MLKEM_WIPE(st);
    return;
  }
#endif

  keccak_ctx ctx;
  keccak_init(&ctx, 72);
  keccak_absorb(&ctx, in, inlen);
  keccak_finalize(&ctx, 0x06);
  keccak_squeeze(&ctx, out64, 64);
  MLKEM_WIPE(ctx);
}

static void shake128(const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t outlen) {
  // Shake128 => rate=168 bytes, domain=0x1F
  keccak_ctx ctx;
  keccak_init(&ctx, 168);
  keccak_absorb(&ctx, in, inlen);
  keccak_finalize(&ctx, 0x1F);
  keccak_squeeze(&ctx, out, outlen);
}

// Keep Clang from cloning the generic sponge into decapsulation.
#if defined(__clang__)
static MLKEM_NOINLINE __attribute__((minsize)) void
shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
#else
static void shake256(const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t outlen) {
#endif
  // Shake256 => rate=136 bytes, domain=0x1F
  keccak_ctx ctx;
  keccak_init(&ctx, 136);
  keccak_absorb(&ctx, in, inlen);
  keccak_finalize(&ctx, 0x1F);
  keccak_squeeze(&ctx, out, outlen);
  MLKEM_WIPE(ctx);
}

static void shake256_32_suffix1(const uint8_t *in, uint8_t suffix,
                                uint8_t *out, size_t outlen) {
  uint64_t st[25] = {0};
  st[0] = load64_le(in + 0);
  st[1] = load64_le(in + 8);
  st[2] = load64_le(in + 16);
  st[3] = load64_le(in + 24);
  ((uint8_t *)st)[32] ^= suffix;
  ((uint8_t *)st)[33] ^= 0x1F;
  ((uint8_t *)st)[135] ^= 0x80;

  keccakf(st);
  size_t off = 0;
  while (outlen > 0) {
    size_t take = outlen < 136 ? outlen : 136;
    memcpy(out + off, st, take);
    off += take;
    outlen -= take;
    if (outlen > 0) {
      keccakf(st);
    }
  }
  MLKEM_WIPE(st);
}

/**
 * =============================================================================
 * 3) ML-KEM parameters, NTT polynomials, etc.
 * =============================================================================
 */
#define N 256
#define Q 3329

#if defined(__AVX2__) && defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
#define MLKEM_AVX2_SET1_Q_I16() MLKEM_AVX2_Q_I16
#define MLKEM_AVX2_SET1_Q_MINUS_1_I16() MLKEM_AVX2_Q_MINUS_1_I16
#define MLKEM_AVX2_SET1_BARRETT_I16() MLKEM_AVX2_BARRETT_I16
#else
#define MLKEM_AVX2_SET1_Q_I16() _mm256_set1_epi16(Q)
#define MLKEM_AVX2_SET1_Q_MINUS_1_I16() _mm256_set1_epi16(Q - 1)
#define MLKEM_AVX2_SET1_BARRETT_I16() _mm256_set1_epi16(20159)
#endif
#define K 3
#define ETA1 2
#define ETA2 2
#define DU 10
#define DV 4
#ifndef SAMPLE_NTT_STREAM_CHUNK
#define SAMPLE_NTT_STREAM_CHUNK 504
#endif

#if defined(__clang__)
/* Clang is smaller and faster with immutable, generated root tables. */
#include "ntt_roots_generated.h"
#if defined(__AVX512F__) && defined(__AVX512BW__)
/* Rebuild repeated inverse factors from their compact source lanes. */
static const __m512i MLKEM_INV_COMPACT_MASK_L0 = {
    0x0000000000000000LL, 0x0001000100010001LL,
    0x0002000200020002LL, 0x0003000300030003LL,
    0x0004000400040004LL, 0x0005000500050005LL,
    0x0006000600060006LL, 0x0007000700070007LL};
static const __m512i MLKEM_INV_COMPACT_MASK_L1 = {
    0x0000000000000000LL, 0x0000000000000000LL,
    0x0002000200020002LL, 0x0002000200020002LL,
    0x0004000400040004LL, 0x0004000400040004LL,
    0x0006000600060006LL, 0x0006000600060006LL};
static const __m512i MLKEM_INV_COMPACT_MASK_L2 = {
    0x0000000000000000LL, 0x0000000000000000LL,
    0x0000000000000000LL, 0x0000000000000000LL,
    0x0004000400040004LL, 0x0004000400040004LL,
    0x0004000400040004LL, 0x0004000400040004LL};

static MLKEM_ALWAYS_INLINE __m512i mlkem_inv_mont_dense_compact_l0(
    const int16_t factor[8]) {
  return _mm512_permutexvar_epi16(
      MLKEM_INV_COMPACT_MASK_L0,
      _mm512_broadcast_i32x4(
          _mm_loadu_si128((const __m128i *)(const void *)factor)));
}

static MLKEM_ALWAYS_INLINE __m512i mlkem_inv_mont_dense_compact_l1(
    const int16_t factor[8]) {
  return _mm512_permutexvar_epi16(
      MLKEM_INV_COMPACT_MASK_L1,
      _mm512_broadcast_i32x4(
          _mm_loadu_si128((const __m128i *)(const void *)factor)));
}

static MLKEM_ALWAYS_INLINE __m512i mlkem_inv_mont_dense_compact_l2(
    const int16_t factor[8]) {
  return _mm512_permutexvar_epi16(
      MLKEM_INV_COMPACT_MASK_L2,
      _mm512_broadcast_i32x4(
          _mm_loadu_si128((const __m128i *)(const void *)factor)));
}
#endif
#else
/* GCC LTO keeps the one-time expansion smaller than pre-expanded constants. */
static uint16_t ZETA[128];
static uint16_t GAMMA[128];
#if defined(__AVX2__)
static __m256i ZETA_NTT_TAIL_L3[16];
static __m256i ZETA_NTT_TAIL_L2[16];
static __m256i ZETA_NTT_TAIL_L1[16];
static __m256i ZETA_NTT_INV_HEAD_L3[16];
static __m256i ZETA_NTT_INV_HEAD_L2[16];
static __m256i ZETA_NTT_INV_HEAD_L1[16];
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static __m256i ZETA_NTT_HEAD_MONT_LO[15];
static __m256i ZETA_NTT_HEAD_MONT_HI[15];
#endif
static __m256i ZETA_NTT_TAIL_MONT_LO[3][8];
static __m256i ZETA_NTT_TAIL_MONT_HI[3][8];
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static __m256i ZETA_NTT_INV_MONT_LO[6][8];
static __m256i ZETA_NTT_INV_MONT_HI[6][8];
static __m256i ZETA_NTT_INV_MONT_SCALE_LO;
static __m256i ZETA_NTT_INV_MONT_SCALE_HI;
static __m256i ZETA_NTT_INV_MONT_ZETA_SCALE_LO;
static __m256i ZETA_NTT_INV_MONT_ZETA_SCALE_HI;
#endif
#if defined(__AVX512F__) && defined(__AVX512BW__)
static __m512i ZETA_NTT_HEAD_MONT_LO_AVX512[15];
static __m512i ZETA_NTT_HEAD_MONT_HI_AVX512[15];
static __m512i ZETA_NTT_TAIL_MONT_LO_AVX512[3][8];
static __m512i ZETA_NTT_TAIL_MONT_HI_AVX512[3][8];
static __m512i ZETA_NTT_INV_MONT_LO_AVX512[6][8];
static __m512i ZETA_NTT_INV_MONT_HI_AVX512[6][8];
static __m512i ZETA_NTT_INV_MONT_SCALE_LO_AVX512;
static __m512i ZETA_NTT_INV_MONT_SCALE_HI_AVX512;
static __m512i ZETA_NTT_INV_MONT_ZETA_SCALE_LO_AVX512;
static __m512i ZETA_NTT_INV_MONT_ZETA_SCALE_HI_AVX512;
static __m512i ZETA_NTT_INV_TAIL_AVX512[15];
static __m512i ZETA_NTT_TAIL_L3X2[8];
static __m512i ZETA_NTT_TAIL_L2X2[8];
/* GCC reconstructs low factors from this centered Montgomery-high table. */
static int16_t GAMMA_MONT_HI_GCC_AVX512[128];
#endif
#endif
static int NTT_ROOTS_READY = 0; /* 0 = not started, 1 = initialising, 2 = ready */
#endif

#if defined(__AVX2__)
#if defined(__clang__)
#if defined(MLKEM_AVX2_EXTERNAL_INV_MONT)
/* Forward levels 0..2 are the inverse dense factors in global reverse order.
 * Reverse the gathered coefficient lanes so both transforms share one table. */
#define MLKEM_AVX2_REUSE_INV_FORWARD_TAIL 1
#define MLKEM_NTT_TAIL_MONT_REUSE(table, level, index) \
  ((table)[23 - 8 * (level) - (index)])
#define MLKEM_NTT_TAIL_MONT_LO(level, index) \
  MLKEM_NTT_TAIL_MONT_REUSE(ZETA_NTT_INV_MONT_LO, level, index)
#define MLKEM_NTT_TAIL_MONT_HI(level, index) \
  MLKEM_NTT_TAIL_MONT_REUSE(ZETA_NTT_INV_MONT_HI, level, index)
#else
#define MLKEM_NTT_TAIL_MONT_LO(level, index) \
  ((level) == 0 ? ZETA_NTT_TAIL_MONT_LO_L0[index] \
                : ZETA_NTT_TAIL_MONT_LO_L12[(level) - 1][index])
#define MLKEM_NTT_TAIL_MONT_HI(level, index) \
  ((level) == 0 ? ZETA_NTT_TAIL_MONT_HI_L0[index] \
                : ZETA_NTT_TAIL_MONT_HI_L12[(level) - 1][index])
#endif
#define MLKEM_INV_MONT_INDEX(level, index) \
  ((level) < 4 ? 8 * (level) + (index) : 4 * (level) + 16 + (index))
#if defined(MLKEM_AVX2_EXTERNAL_INV_MONT)
#define MLKEM_INV_MONT_LO(level, index) \
  ((level) < 3 \
       ? ZETA_NTT_INV_MONT_LO[8 * (level) + (index)] \
       : _mm256_set1_epi16(ZETA_NTT_INV_MONT_LO_SCALAR[ \
             MLKEM_INV_MONT_INDEX(level, index) - 24]))
#define MLKEM_INV_MONT_HI(level, index) \
  ((level) < 3 \
       ? ZETA_NTT_INV_MONT_HI[8 * (level) + (index)] \
       : _mm256_set1_epi16(ZETA_NTT_INV_MONT_HI_SCALAR[ \
             MLKEM_INV_MONT_INDEX(level, index) - 24]))
#else
#define MLKEM_INV_MONT_LO(level, index) \
  ZETA_NTT_INV_MONT_LO[MLKEM_INV_MONT_INDEX(level, index)]
#define MLKEM_INV_MONT_HI(level, index) \
  ZETA_NTT_INV_MONT_HI[MLKEM_INV_MONT_INDEX(level, index)]
#endif
/* Levels 4..5 need only six splats; keep their factors scalar in
 * read-only data. */
#define MLKEM_INV_MONT_AVX512_SCALAR_INDEX(level, index) \
  (MLKEM_INV_MONT_INDEX(level, index) - 32)
#define MLKEM_HEAD_MONT_AVX512_SCALAR_INDEX 6
/* Shared add4 needs the YMM splat; Clang's single-output inverse uses the
 * scalar mirrors below. A common level-3 representation regresses one path. */
#if defined(__AVX512F__) && defined(__AVX512BW__)
#define MLKEM_INV_MONT_DENSE_LO_AVX512(level, index) \
  ((level) < 3 \
       ? ((level) == 0 \
             ? mlkem_inv_mont_dense_compact_l0( \
                   ZETA_NTT_INV_MONT_LO_AVX512_COMPACT[8 * (level) + (index)]) \
             : (level) == 1 \
                 ? mlkem_inv_mont_dense_compact_l1( \
                       ZETA_NTT_INV_MONT_LO_AVX512_COMPACT[8 * (level) + (index)]) \
                 : mlkem_inv_mont_dense_compact_l2( \
                       ZETA_NTT_INV_MONT_LO_AVX512_COMPACT[8 * (level) + (index)])) \
       : _mm512_set1_epi16( \
             ZETA_NTT_INV_MONT_LO_AVX512_L3_SCALAR[index]))
#define MLKEM_INV_MONT_DENSE_HI_AVX512(level, index) \
  ((level) < 3 \
       ? ((level) == 0 \
             ? mlkem_inv_mont_dense_compact_l0( \
                   ZETA_NTT_INV_MONT_HI_AVX512_COMPACT[8 * (level) + (index)]) \
             : (level) == 1 \
                 ? mlkem_inv_mont_dense_compact_l1( \
                       ZETA_NTT_INV_MONT_HI_AVX512_COMPACT[8 * (level) + (index)]) \
                 : mlkem_inv_mont_dense_compact_l2( \
                       ZETA_NTT_INV_MONT_HI_AVX512_COMPACT[8 * (level) + (index)])) \
       : _mm512_set1_epi16( \
             ZETA_NTT_INV_MONT_HI_AVX512_L3_SCALAR[index]))
#else
#define MLKEM_INV_MONT_DENSE_LO_AVX512(level, index) \
  ZETA_NTT_INV_MONT_LO_AVX512_DENSE[8 * (level) + (index)]
#define MLKEM_INV_MONT_DENSE_HI_AVX512(level, index) \
  ZETA_NTT_INV_MONT_HI_AVX512_DENSE[8 * (level) + (index)]
#endif
#define MLKEM_INV_MONT_SCALAR_LO_AVX512(level, index) \
  _mm512_set1_epi16(ZETA_MONT_LO_AVX512_SCALAR[ \
      MLKEM_INV_MONT_AVX512_SCALAR_INDEX(level, index)])
#define MLKEM_INV_MONT_SCALAR_HI_AVX512(level, index) \
  _mm512_set1_epi16(ZETA_MONT_HI_AVX512_SCALAR[ \
      MLKEM_INV_MONT_AVX512_SCALAR_INDEX(level, index)])
#if defined(__AVX512F__) && defined(__AVX512BW__)
/* Rebuild 32-lane factors from the 2/4/8 distinct lanes per NTT level. */
#define MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(level, index) \
  ((level) == 0 ? 2 * (index) \
                : (level) == 1 ? 16 + 4 * (index) : 48 + 8 * (index))
#define MLKEM_NTT_TAIL_MONT_LO_SHARED_AVX512(level, index) \
  ntt_expand_tail_mont_i16x32_avx512( \
      ZETA_NTT_TAIL_MONT_LO_AVX512_COMPACT + \
          MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(level, index), level)
#define MLKEM_NTT_TAIL_MONT_HI_SHARED_AVX512(level, index) \
  ntt_expand_tail_mont_i16x32_avx512( \
      ZETA_NTT_TAIL_MONT_HI_AVX512_COMPACT + \
          MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(level, index), level)
#endif
#else
#define MLKEM_NTT_TAIL_MONT_LO(level, index) \
  ZETA_NTT_TAIL_MONT_LO[level][index]
#define MLKEM_NTT_TAIL_MONT_HI(level, index) \
  ZETA_NTT_TAIL_MONT_HI[level][index]
#define MLKEM_INV_MONT_LO(level, index) \
  ZETA_NTT_INV_MONT_LO[level][index]
#define MLKEM_INV_MONT_HI(level, index) \
  ZETA_NTT_INV_MONT_HI[level][index]
#define MLKEM_INV_MONT_DENSE_LO_AVX512(level, index) \
  ZETA_NTT_INV_MONT_LO_AVX512[level][index]
#define MLKEM_INV_MONT_DENSE_HI_AVX512(level, index) \
  ZETA_NTT_INV_MONT_HI_AVX512[level][index]
#define MLKEM_INV_MONT_SCALAR_LO_AVX512(level, index) \
  ZETA_NTT_INV_MONT_LO_AVX512[level][index]
#define MLKEM_INV_MONT_SCALAR_HI_AVX512(level, index) \
  ZETA_NTT_INV_MONT_HI_AVX512[level][index]
#endif
#endif

typedef int16_t poly256[N];

#if defined(__clang__) && defined(__AVX512F__) && defined(__AVX512BW__)
typedef struct {
  __m512i scale;
  __m512i zeta_scale_lo;
  __m512i zeta_scale_hi;
} ntt_inv_mont_final_factors_avx512;

static MLKEM_ALWAYS_INLINE int16_t
ntt_inv_mont_load_final_factor_clang(const volatile int16_t *factor) {
  return *factor;
}

static MLKEM_ALWAYS_INLINE ntt_inv_mont_final_factors_avx512
ntt_inv_mont_load_final_factors_clang_avx512(void) {
  ntt_inv_mont_final_factors_avx512 factors;
  factors.scale = _mm512_set1_epi16(ntt_inv_mont_load_final_factor_clang(
      &ZETA_NTT_INV_MONT_FINAL_AVX512_SCALAR[0]));
  factors.zeta_scale_lo =
      _mm512_set1_epi16(ntt_inv_mont_load_final_factor_clang(
          &ZETA_NTT_INV_MONT_FINAL_AVX512_SCALAR[1]));
  factors.zeta_scale_hi =
      _mm512_set1_epi16(ntt_inv_mont_load_final_factor_clang(
          &ZETA_NTT_INV_MONT_FINAL_AVX512_SCALAR[2]));
  return factors;
}
#endif

/* Canonical inputs keep each difference in [-Q, Q). Bit 31 of the
 * unsigned representation selects the correction for a negative value. */
static inline int16_t mod_q_add_i16(int16_t a, int16_t b) {
  uint32_t t = (uint32_t)((int32_t)a + b - Q);
  return (int16_t)(t + ((0u - (t >> 31)) & Q));
}

static inline int16_t mod_q_sub_i16(int16_t a, int16_t b) {
  uint32_t t = (uint32_t)((int32_t)a - b);
  return (int16_t)(t + ((0u - (t >> 31)) & Q));
}

/* Division by the constant Q is expensive on targets without a fast integer
   divider.  q = (x * ceil(2^40/Q)) >> 40 is exactly x/Q for x < 346084868,
   which covers every reduction on the scalar path (the largest input is
   6*(Q-1)^2 = 66448384), so the result is already in [0,Q) and no fixup is
   needed.  The equivalence of this form with the 32-bit reciprocal plus fixup
   is proved in Lean (`benchmarks/2026-12-04-lean-machine-proof/`), for RV64 and
   for the x86-64 body; on x86-64 the rewrite also costs fewer cycles per call
   (llvm-mca, Skylake: 2.76 -> 2.01).  Define MLKEM_NO_RECIPROCAL_REDUCE to keep
   the original form for comparison.

   The AVX-512 configuration keeps the original form: its scalar fallback is not
   on a hot path, and the form costs 209 bytes there (51,380 vs 51,171) with no
   speed difference, which would give up the size lead over mlkem-native. */
#if !defined(MLKEM_NO_RECIPROCAL_REDUCE) && \
    !(defined(__AVX512F__) && defined(__AVX512BW__))
#define MLKEM_RECIPROCAL_REDUCE 1
#endif

#if defined(MLKEM_RECIPROCAL_REDUCE)
static inline uint32_t mod_q_reduce_u32_recip(uint32_t x) {
  const uint32_t q = (uint32_t)(((uint64_t)x * 330282857u) >> 40);
  return x - q * Q;
}
#else
static inline uint32_t mod_q_reduce_u32_recip(uint32_t x) { return x % Q; }
#endif

static inline int16_t mod_q_reduce_ntt_u32(uint32_t x) {
#if defined(MLKEM_RECIPROCAL_REDUCE)
  return (int16_t)mod_q_reduce_u32_recip(x);
#else
  int32_t r = (int32_t)(x - (((x * 315u) >> 20) * Q));
  if (r < 0) r += Q;
  return (int16_t)r;
#endif
}


#if defined(__AVX2__)
/* q = (x * ceil(2^40/Q)) >> 40 is exactly x/Q for x < 346084868, so the
   result is already in [0,Q) and the fixup disappears.  Each lane uses the
   32x32->64 multiply, so the shift can be the 40-bit one. */
static inline __m256i mod_q_reduce_ntt_u32x8(__m256i x) {
  const __m256i mul = _mm256_set1_epi64x(330282857);
  const __m256i q = _mm256_set1_epi32(Q);
  __m256i qe = _mm256_srli_epi64(_mm256_mul_epu32(x, mul), 40);
  __m256i qo = _mm256_srli_epi64(
      _mm256_mul_epu32(_mm256_srli_epi64(x, 32), mul), 40);
  __m256i quot = _mm256_blend_epi32(qe, _mm256_slli_epi64(qo, 32), 0xaa);
  return _mm256_sub_epi32(x, _mm256_mullo_epi32(quot, q));
}

static inline __m256i mod_q_add_i32x8(__m256i a, __m256i b) {
  const __m256i q = _mm256_set1_epi32(Q);
  const __m256i q_minus_1 = _mm256_set1_epi32(Q - 1);
  __m256i s = _mm256_add_epi32(a, b);
  __m256i ge_q = _mm256_cmpgt_epi32(s, q_minus_1);
  return _mm256_sub_epi32(s, _mm256_and_si256(ge_q, q));
}

static inline __m256i mod_q_sub_i32x8(__m256i a, __m256i b) {
  const __m256i q = _mm256_set1_epi32(Q);
  __m256i d = _mm256_sub_epi32(a, b);
  __m256i neg = _mm256_cmpgt_epi32(_mm256_setzero_si256(), d);
  return _mm256_add_epi32(d, _mm256_and_si256(neg, q));
}

static inline __m128i pack_i32x8_to_i16x8(__m256i v) {
  __m128i lo = _mm256_castsi256_si128(v);
  __m128i hi = _mm256_extracti128_si256(v, 1);
  return _mm_packus_epi32(lo, hi);
}

static inline __m256i load_i16x8_pair(const int16_t *a0,
                                      const int16_t *a1) {
  __m256i v = _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)a0));
  return _mm256_inserti128_si256(v, _mm_loadu_si128((const __m128i *)a1), 1);
}

static inline void store_i16x8_pair(int16_t *a0, int16_t *a1, __m256i v) {
  _mm_storeu_si128((__m128i *)a0, _mm256_castsi256_si128(v));
  _mm_storeu_si128((__m128i *)a1, _mm256_extracti128_si256(v, 1));
}

static void ntt_inv_head_avx2(poly256 f);

/* zeta_lo = zeta_hi * QINV mod 2^16 makes the correction one mulhi. */
static inline __m256i ntt_mont_mul_precomp_i16x16(
    __m256i b, __m256i zeta_lo, __m256i zeta_hi) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  __m256i lo = _mm256_mullo_epi16(b, zeta_lo);
  __m256i hi = _mm256_mulhi_epi16(b, zeta_hi);
  return _mm256_sub_epi16(hi, _mm256_mulhi_epi16(lo, q));
}

#if defined(__AVX512F__) && defined(__AVX512BW__)
/* The same 40-bit reciprocal as the scalar and AVX2 paths: exact for
   x < 346084868, so the fixup disappears.  Neutral in speed and artifact size
   on the native profile, kept so that every configuration reduces the same
   way. */
static inline __m512i mod_q_reduce_ntt_u32x16(__m512i x) {
  const __m512i mul = _mm512_set1_epi64(330282857);
  const __m512i q = _mm512_set1_epi32(Q);
  __m512i qe = _mm512_srli_epi64(_mm512_mul_epu32(x, mul), 40);
  __m512i qo = _mm512_srli_epi64(
      _mm512_mul_epu32(_mm512_srli_epi64(x, 32), mul), 40);
  __m512i quot =
      _mm512_mask_blend_epi32((__mmask16)0xaaaa, qe, _mm512_slli_epi64(qo, 32));
  return _mm512_sub_epi32(x, _mm512_mullo_epi32(quot, q));
}

static inline __m512i mod_q_add_i32x16(__m512i a, __m512i b) {
  const __m512i q = _mm512_set1_epi32(Q);
  const __m512i q_minus_1 = _mm512_set1_epi32(Q - 1);
  __m512i s = _mm512_add_epi32(a, b);
  __mmask16 ge_q = _mm512_cmpgt_epi32_mask(s, q_minus_1);
  return _mm512_mask_sub_epi32(s, ge_q, s, q);
}

static inline __m512i mod_q_sub_i32x16(__m512i a, __m512i b) {
  const __m512i q = _mm512_set1_epi32(Q);
  __m512i d = _mm512_sub_epi32(a, b);
  __mmask16 neg = _mm512_cmpgt_epi32_mask(_mm512_setzero_si512(), d);
  return _mm512_mask_add_epi32(d, neg, d, q);
}

static inline void ntt_butterfly16_avx512(int16_t *a_ptr, int16_t *b_ptr,
                                          __m512i zeta) {
  __m256i a16 = _mm256_loadu_si256((const __m256i *)a_ptr);
  __m256i b16 = _mm256_loadu_si256((const __m256i *)b_ptr);
  __m512i a = _mm512_cvtepu16_epi32(a16);
  __m512i b = _mm512_cvtepu16_epi32(b16);
  __m512i t = mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(b, zeta));
  _mm256_storeu_si256((__m256i *)a_ptr,
                      _mm512_cvtusepi32_epi16(mod_q_add_i32x16(a, t)));
  _mm256_storeu_si256((__m256i *)b_ptr,
                      _mm512_cvtusepi32_epi16(mod_q_sub_i32x16(a, t)));
}

static inline void ntt_butterfly8x2_avx512(int16_t *a0, int16_t *b0,
                                           int16_t *a1, int16_t *b1,
                                           __m512i zeta) {
  __m512i a = _mm512_cvtepu16_epi32(load_i16x8_pair(a0, a1));
  __m512i b = _mm512_cvtepu16_epi32(load_i16x8_pair(b0, b1));
  __m512i t = mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(b, zeta));
  store_i16x8_pair(a0, a1,
                   _mm512_cvtusepi32_epi16(mod_q_add_i32x16(a, t)));
  store_i16x8_pair(b0, b1,
                   _mm512_cvtusepi32_epi16(mod_q_sub_i32x16(a, t)));
}

/* zeta_lo = zeta_hi * QINV mod 2^16 makes the correction one mulhi. */
static inline __m512i ntt_mont_mul_precomp_i16x32_avx512(
    __m512i b, __m512i zeta_lo, __m512i zeta_hi) {
  const __m512i q = _mm512_set1_epi16(Q);
  __m512i lo = _mm512_mullo_epi16(b, zeta_lo);
  __m512i hi = _mm512_mulhi_epi16(b, zeta_hi);
  return _mm512_sub_epi16(hi, _mm512_mulhi_epi16(lo, q));
}

#if !defined(__clang__)
static inline __m512i ntt_dup_mont_factor_i16x16_avx512(__m256i factor) {
  __m512i expanded = _mm512_cvtepu16_epi32(factor);
  return _mm512_or_si512(expanded, _mm512_slli_epi32(expanded, 16));
}
#endif

#if defined(__clang__)
static const __m512i MLKEM_NTT_TAIL_EXPAND_INDEX_L0 = {
    0x0020002000200020LL, 0x0020002000200020LL,
    0x0020002000200020LL, 0x0020002000200020LL,
    0x0021002100210021LL, 0x0021002100210021LL,
    0x0021002100210021LL, 0x0021002100210021LL};
static const __m512i MLKEM_NTT_TAIL_EXPAND_INDEX_L1 = {
    0x0020002000200020LL, 0x0020002000200020LL,
    0x0021002100210021LL, 0x0021002100210021LL,
    0x0022002200220022LL, 0x0022002200220022LL,
    0x0023002300230023LL, 0x0023002300230023LL};
static const __m512i MLKEM_NTT_TAIL_EXPAND_INDEX_L2 = {
    0x0020002000200020LL, 0x0021002100210021LL,
    0x0022002200220022LL, 0x0023002300230023LL,
    0x0024002400240024LL, 0x0025002500250025LL,
    0x0026002600260026LL, 0x0027002700270027LL};

static MLKEM_ALWAYS_INLINE __m512i
ntt_expand_tail_mont_i16x32_avx512(const int16_t *factor, int level) {
  __m512i index =
      level == 0 ? MLKEM_NTT_TAIL_EXPAND_INDEX_L0
                 : level == 1 ? MLKEM_NTT_TAIL_EXPAND_INDEX_L1
                               : MLKEM_NTT_TAIL_EXPAND_INDEX_L2;
  return _mm512_permutex2var_epi16(
      index, index, _mm512_loadu_si512((const void *)factor));
}
#endif

static void ntt_canonicalize_signed_avx512(poly256 f) {
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i barrett = _mm512_set1_epi16(20159);
  for (int i = 0; i < N; i += 32) {
    __m512i v = _mm512_loadu_si512((const void *)(f + i));
    __m512i quot = _mm512_srai_epi16(_mm512_mulhi_epi16(v, barrett), 10);
    v = _mm512_sub_epi16(v, _mm512_mullo_epi16(quot, q));
    v = _mm512_add_epi16(v,
                         _mm512_and_si512(_mm512_srai_epi16(v, 15), q));
    __m512i reduced = _mm512_sub_epi16(v, q);
    v = _mm512_add_epi16(
        reduced, _mm512_and_si512(_mm512_srai_epi16(reduced, 15), q));
    _mm512_storeu_si512((void *)(f + i), v);
  }
}

static inline __m512i ntt_barrett_reduce_i16x32_avx512(__m512i v) {
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i barrett = _mm512_set1_epi16(20159);
  __m512i quot = _mm512_srai_epi16(_mm512_mulhi_epi16(v, barrett), 10);
  return _mm512_sub_epi16(v, _mm512_mullo_epi16(quot, q));
}

static inline __m512i ntt_canonicalize_i16x32_avx512(__m512i v) {
  const __m512i q = _mm512_set1_epi16(Q);
  v = ntt_barrett_reduce_i16x32_avx512(v);
  v = _mm512_add_epi16(v,
                       _mm512_and_si512(_mm512_srai_epi16(v, 15), q));
  __m512i reduced = _mm512_sub_epi16(v, q);
  return _mm512_add_epi16(
      reduced, _mm512_and_si512(_mm512_srai_epi16(reduced, 15), q));
}

/*
 * Exact for [-1896,3587]: add Q to negatives, then subtract Q from
 * [Q,3587], leaving [0,Q).
 */
static inline __m512i ntt_canonicalize_bounded_i16x32_avx512(__m512i v) {
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i q_minus_1 = _mm512_set1_epi16(Q - 1);
  v = _mm512_mask_add_epi16(v, _mm512_movepi16_mask(v), v, q);
  return _mm512_mask_sub_epi16(
      v, _mm512_cmpgt_epi16_mask(v, q_minus_1), v, q);
}

static inline __m512i ntt_inv_mont_level_i16x32_avx512(
    __m512i x, __m512i partner, __m512i zeta_lo, __m512i zeta_hi,
    __mmask32 product_mask) {
  __m512i sum =
      ntt_barrett_reduce_i16x32_avx512(_mm512_add_epi16(x, partner));
  __m512i product = ntt_mont_mul_precomp_i16x32_avx512(
      _mm512_sub_epi16(x, partner), zeta_lo, zeta_hi);
  return _mm512_mask_mov_epi16(sum, product_mask, product);
}

static inline __m512i ntt_inv_mont_level_lazy_i16x32_avx512(
    __m512i x, __m512i partner, __m512i zeta_lo, __m512i zeta_hi,
    __mmask32 product_mask) {
  __m512i sum = _mm512_add_epi16(x, partner);
  __m512i product = ntt_mont_mul_precomp_i16x32_avx512(
      _mm512_sub_epi16(x, partner), zeta_lo, zeta_hi);
  return _mm512_mask_mov_epi16(sum, product_mask, product);
}

#if defined(__clang__)
static MLKEM_ALWAYS_INLINE __m512i
ntt_inv_mont_level_l3_scalar_i16x32_avx512(
    __m512i x, __m512i partner, int16_t zeta_lo, int16_t zeta_hi,
    __mmask32 product_mask) {
  const __m512i q = _mm512_set1_epi16(Q);
  __m512i sum =
      ntt_barrett_reduce_i16x32_avx512(_mm512_add_epi16(x, partner));
  __m512i difference = _mm512_sub_epi16(x, partner);
  __m512i low = _mm512_mullo_epi16(
      difference, _mm512_set1_epi16(zeta_lo));
  __m512i high = _mm512_mulhi_epi16(
      difference, _mm512_set1_epi16(zeta_hi));
  __m512i product =
      _mm512_sub_epi16(high, _mm512_mulhi_epi16(low, q));
  return _mm512_mask_mov_epi16(sum, product_mask, product);
}
#endif

static inline void ntt_inv_mont_pair_i16x32_avx512(
    __m512i a, __m512i b, __m512i zeta_lo, __m512i zeta_hi,
    __m512i *sum, __m512i *product) {
  *sum = ntt_barrett_reduce_i16x32_avx512(_mm512_add_epi16(a, b));
  *product = ntt_mont_mul_precomp_i16x32_avx512(
      _mm512_sub_epi16(b, a), zeta_lo, zeta_hi);
}

static inline void ntt_inv_mont_pair_lazy_i16x32_avx512(
    __m512i a, __m512i b, __m512i zeta_lo, __m512i zeta_hi,
    __m512i *sum, __m512i *product) {
  *sum = _mm512_add_epi16(a, b);
  *product = ntt_mont_mul_precomp_i16x32_avx512(
      _mm512_sub_epi16(b, a), zeta_lo, zeta_hi);
}

#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
/* Keep the native inverse prefix shared instead of cloning it into each final. */
static MLKEM_NOINLINE __attribute__((minsize)) void
#else
static void
#endif
ntt_inv_mont_before_final_avx512(poly256 f) {
  const __m512i swap_qword_pairs =
      _mm512_setr_epi64(1, 0, 3, 2, 5, 4, 7, 6);
  const __m512i swap_qword_quads =
      _mm512_setr_epi64(2, 3, 0, 1, 6, 7, 4, 5);
  const __m512i swap_halves =
      _mm512_setr_epi64(4, 5, 6, 7, 0, 1, 2, 3);

  /* Keep each 32-coefficient block in registers through lengths 2..16. */
  for (int block = 0; block < 8; block++) {
    __m512i x = _mm512_loadu_si512((const void *)(f + 32 * block));
    __m512i partner = _mm512_rol_epi64(x, 32);
    x = ntt_inv_mont_level_i16x32_avx512(
        x, partner, MLKEM_INV_MONT_DENSE_LO_AVX512(0, block),
        MLKEM_INV_MONT_DENSE_HI_AVX512(0, block),
        (__mmask32)0xccccccccu);

    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x);
    x = ntt_inv_mont_level_i16x32_avx512(
        x, partner, MLKEM_INV_MONT_DENSE_LO_AVX512(1, block),
        MLKEM_INV_MONT_DENSE_HI_AVX512(1, block),
        (__mmask32)0xf0f0f0f0u);

    partner = _mm512_permutexvar_epi64(swap_qword_quads, x);
    x = ntt_inv_mont_level_i16x32_avx512(
        x, partner, MLKEM_INV_MONT_DENSE_LO_AVX512(2, block),
        MLKEM_INV_MONT_DENSE_HI_AVX512(2, block),
        (__mmask32)0xff00ff00u);

    partner = _mm512_permutexvar_epi64(swap_halves, x);
#if defined(__clang__)
    x = ntt_inv_mont_level_l3_scalar_i16x32_avx512(
        x, partner, ZETA_NTT_INV_MONT_LO_AVX512_L3_SCALAR[block],
        ZETA_NTT_INV_MONT_HI_AVX512_L3_SCALAR[block],
        (__mmask32)0xffff0000u);
#else
    x = ntt_inv_mont_level_i16x32_avx512(
        x, partner, MLKEM_INV_MONT_DENSE_LO_AVX512(3, block),
        MLKEM_INV_MONT_DENSE_HI_AVX512(3, block),
        (__mmask32)0xffff0000u);
#endif
    _mm512_storeu_si512((void *)(f + 32 * block), x);
  }

  for (int level = 4, length = 32; level < 6; level++, length <<= 1) {
    int i = 0;
    for (int start = 0; start < N; start += 2 * length, i++) {
      __m512i zeta_lo = MLKEM_INV_MONT_SCALAR_LO_AVX512(level, i);
      __m512i zeta_hi = MLKEM_INV_MONT_SCALAR_HI_AVX512(level, i);
      for (int j = 0; j < length; j += 32) {
        __m512i a = _mm512_loadu_si512((const void *)(f + start + j));
        __m512i b =
            _mm512_loadu_si512((const void *)(f + start + length + j));
        __m512i sum, product;
        ntt_inv_mont_pair_i16x32_avx512(
            a, b, zeta_lo, zeta_hi, &sum, &product);
        _mm512_storeu_si512((void *)(f + start + j), sum);
        _mm512_storeu_si512((void *)(f + start + length + j), product);
      }
    }
  }
}

static inline void ntt_inv_mont_scale_pair_i16x32_avx512(
    __m512i a, __m512i b, __m512i *scaled0, __m512i *scaled1) {
  *scaled0 = ntt_canonicalize_i16x32_avx512(
      ntt_mont_mul_precomp_i16x32_avx512(
          _mm512_add_epi16(a, b), ZETA_NTT_INV_MONT_SCALE_LO_AVX512,
          ZETA_NTT_INV_MONT_SCALE_HI_AVX512));
  *scaled1 = ntt_canonicalize_i16x32_avx512(
      ntt_mont_mul_precomp_i16x32_avx512(
          _mm512_sub_epi16(b, a),
          ZETA_NTT_INV_MONT_ZETA_SCALE_LO_AVX512,
          ZETA_NTT_INV_MONT_ZETA_SCALE_HI_AVX512));
}

#if defined(__clang__)
static MLKEM_ALWAYS_INLINE __m512i
ntt_inv_mont_scale_clang_i16x32_avx512(__m512i x, __m512i scale) {
  const __m512i q = _mm512_set1_epi16(Q);
  __m512i lo = _mm512_slli_epi16(x, 9);
  __m512i hi = _mm512_mulhi_epi16(x, scale);
  return _mm512_sub_epi16(hi, _mm512_mulhi_epi16(lo, q));
}

#endif

static inline __m512i ntt_add_mod_q_i16x32_avx512(
    __m512i a, __m512i b) {
  const __m512i q = _mm512_set1_epi16(Q);
  __m512i reduced = _mm512_sub_epi16(_mm512_add_epi16(a, b), q);
  return _mm512_add_epi16(
      reduced, _mm512_and_si512(_mm512_srai_epi16(reduced, 15), q));
}

static inline __m512i ntt_sub_mod_q_i16x32_avx512(
    __m512i a, __m512i b) {
  const __m512i q = _mm512_set1_epi16(Q);
  __m512i diff = _mm512_sub_epi16(a, b);
  return _mm512_add_epi16(
      diff, _mm512_and_si512(_mm512_srai_epi16(diff, 15), q));
}

static void ntt_inv_mont_final_avx512(poly256 out) {
  ntt_inv_mont_before_final_avx512(out);
  for (int j = 0; j < N / 2; j += 32) {
    __m512i a = _mm512_loadu_si512((const void *)(out + j));
    __m512i b = _mm512_loadu_si512((const void *)(out + N / 2 + j));
    __m512i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
    _mm512_storeu_si512((void *)(out + j), scaled0);
    _mm512_storeu_si512((void *)(out + N / 2 + j), scaled1);
  }
}

static void ntt_inv_add_mont_final_avx512(
    const poly256 add, poly256 out) {
  ntt_inv_mont_before_final_avx512(out);
  for (int j = 0; j < N / 2; j += 32) {
    __m512i a = _mm512_loadu_si512((const void *)(out + j));
    __m512i b = _mm512_loadu_si512((const void *)(out + N / 2 + j));
    __m512i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
    scaled0 = ntt_add_mod_q_i16x32_avx512(
        scaled0, _mm512_loadu_si512((const void *)(add + j)));
    scaled1 = ntt_add_mod_q_i16x32_avx512(
        scaled1, _mm512_loadu_si512((const void *)(add + N / 2 + j)));
    _mm512_storeu_si512((void *)(out + j), scaled0);
    _mm512_storeu_si512((void *)(out + N / 2 + j), scaled1);
  }
}

#if defined(__clang__)
static MLKEM_ALWAYS_INLINE void
ntt_inv_mont_before_final4_tail_level_clang_avx512(
    poly256 f0, poly256 f1, poly256 f2, poly256 f3,
    int length, int root_offset, int reduce_sum) {
  int16_t *out[4] = {f0, f1, f2, f3};
  /* Full unrolling duplicates this four-output tail and erases the size win. */
#pragma clang loop unroll(disable)
  for (int start = 0, i = 0; start < N; start += 2 * length, i++) {
    __m512i zeta_lo =
        _mm512_set1_epi16(ZETA_MONT_LO_AVX512_SCALAR[root_offset + i]);
    __m512i zeta_hi =
        _mm512_set1_epi16(ZETA_MONT_HI_AVX512_SCALAR[root_offset + i]);
    for (int j = 0; j < length; j += 32) {
      for (int lane = 0; lane < 4; lane++) {
        __m512i a = _mm512_loadu_si512(
            (const void *)(out[lane] + start + j));
        __m512i b = _mm512_loadu_si512(
            (const void *)(out[lane] + start + length + j));
        __m512i sum, product;
        if (reduce_sum) {
          ntt_inv_mont_pair_i16x32_avx512(
              a, b, zeta_lo, zeta_hi, &sum, &product);
        } else {
          ntt_inv_mont_pair_lazy_i16x32_avx512(
              a, b, zeta_lo, zeta_hi, &sum, &product);
        }
        _mm512_storeu_si512((void *)(out[lane] + start + j), sum);
        _mm512_storeu_si512(
            (void *)(out[lane] + start + length + j), product);
      }
    }
  }
}
#endif

/* Reuse each inverse-twiddle load across the three u outputs and v. */
static void ntt_inv_mont_before_final4_shared_avx512(
    poly256 f0, poly256 f1, poly256 f2, poly256 f3) {
  const __m512i swap_qword_pairs =
      _mm512_setr_epi64(1, 0, 3, 2, 5, 4, 7, 6);
  const __m512i swap_qword_quads =
      _mm512_setr_epi64(2, 3, 0, 1, 6, 7, 4, 5);
  const __m512i swap_halves =
      _mm512_setr_epi64(4, 5, 6, 7, 0, 1, 2, 3);

#if defined(__AVX512VNNI__) || defined(__clang__)
#define MLKEM_INV_SHARED_LEVEL0 ntt_inv_mont_level_lazy_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL1 ntt_inv_mont_level_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL2 ntt_inv_mont_level_lazy_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL3 ntt_inv_mont_level_lazy_i16x32_avx512
  /* The lazy accumulator range is reduced at levels 1/4. */
#else
#define MLKEM_INV_SHARED_LEVEL0 ntt_inv_mont_level_lazy_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL1 ntt_inv_mont_level_lazy_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL2 ntt_inv_mont_level_i16x32_avx512
#define MLKEM_INV_SHARED_LEVEL3 ntt_inv_mont_level_lazy_i16x32_avx512
  /* Canonical inputs allow reductions only at levels 2 and 5. */
#endif
  for (int block = 0; block < 8; block++) {
    __m512i x0 = _mm512_loadu_si512((const void *)(f0 + 32 * block));
    __m512i x1 = _mm512_loadu_si512((const void *)(f1 + 32 * block));
    __m512i x2 = _mm512_loadu_si512((const void *)(f2 + 32 * block));
    __m512i x3 = _mm512_loadu_si512((const void *)(f3 + 32 * block));
    __m512i zeta_lo = MLKEM_INV_MONT_DENSE_LO_AVX512(0, block);
    __m512i zeta_hi = MLKEM_INV_MONT_DENSE_HI_AVX512(0, block);
    __m512i partner = _mm512_rol_epi64(x0, 32);
    x0 = MLKEM_INV_SHARED_LEVEL0(
        x0, partner, zeta_lo, zeta_hi, (__mmask32)0xccccccccu);
    partner = _mm512_rol_epi64(x1, 32);
    x1 = MLKEM_INV_SHARED_LEVEL0(
        x1, partner, zeta_lo, zeta_hi, (__mmask32)0xccccccccu);
    partner = _mm512_rol_epi64(x2, 32);
    x2 = MLKEM_INV_SHARED_LEVEL0(
        x2, partner, zeta_lo, zeta_hi, (__mmask32)0xccccccccu);
    partner = _mm512_rol_epi64(x3, 32);
    x3 = MLKEM_INV_SHARED_LEVEL0(
        x3, partner, zeta_lo, zeta_hi, (__mmask32)0xccccccccu);

    zeta_lo = MLKEM_INV_MONT_DENSE_LO_AVX512(1, block);
    zeta_hi = MLKEM_INV_MONT_DENSE_HI_AVX512(1, block);
    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x0);
    x0 = MLKEM_INV_SHARED_LEVEL1(
        x0, partner, zeta_lo, zeta_hi, (__mmask32)0xf0f0f0f0u);
    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x1);
    x1 = MLKEM_INV_SHARED_LEVEL1(
        x1, partner, zeta_lo, zeta_hi, (__mmask32)0xf0f0f0f0u);
    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x2);
    x2 = MLKEM_INV_SHARED_LEVEL1(
        x2, partner, zeta_lo, zeta_hi, (__mmask32)0xf0f0f0f0u);
    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x3);
    x3 = MLKEM_INV_SHARED_LEVEL1(
        x3, partner, zeta_lo, zeta_hi, (__mmask32)0xf0f0f0f0u);

    zeta_lo = MLKEM_INV_MONT_DENSE_LO_AVX512(2, block);
    zeta_hi = MLKEM_INV_MONT_DENSE_HI_AVX512(2, block);
    partner = _mm512_permutexvar_epi64(swap_qword_quads, x0);
    x0 = MLKEM_INV_SHARED_LEVEL2(
        x0, partner, zeta_lo, zeta_hi, (__mmask32)0xff00ff00u);
    partner = _mm512_permutexvar_epi64(swap_qword_quads, x1);
    x1 = MLKEM_INV_SHARED_LEVEL2(
        x1, partner, zeta_lo, zeta_hi, (__mmask32)0xff00ff00u);
    partner = _mm512_permutexvar_epi64(swap_qword_quads, x2);
    x2 = MLKEM_INV_SHARED_LEVEL2(
        x2, partner, zeta_lo, zeta_hi, (__mmask32)0xff00ff00u);
    partner = _mm512_permutexvar_epi64(swap_qword_quads, x3);
    x3 = MLKEM_INV_SHARED_LEVEL2(
        x3, partner, zeta_lo, zeta_hi, (__mmask32)0xff00ff00u);

    zeta_lo = MLKEM_INV_MONT_DENSE_LO_AVX512(3, block);
    zeta_hi = MLKEM_INV_MONT_DENSE_HI_AVX512(3, block);
    partner = _mm512_permutexvar_epi64(swap_halves, x0);
    x0 = MLKEM_INV_SHARED_LEVEL3(
        x0, partner, zeta_lo, zeta_hi, (__mmask32)0xffff0000u);
    partner = _mm512_permutexvar_epi64(swap_halves, x1);
    x1 = MLKEM_INV_SHARED_LEVEL3(
        x1, partner, zeta_lo, zeta_hi, (__mmask32)0xffff0000u);
    partner = _mm512_permutexvar_epi64(swap_halves, x2);
    x2 = MLKEM_INV_SHARED_LEVEL3(
        x2, partner, zeta_lo, zeta_hi, (__mmask32)0xffff0000u);
    partner = _mm512_permutexvar_epi64(swap_halves, x3);
    x3 = MLKEM_INV_SHARED_LEVEL3(
        x3, partner, zeta_lo, zeta_hi, (__mmask32)0xffff0000u);

    _mm512_storeu_si512((void *)(f0 + 32 * block), x0);
    _mm512_storeu_si512((void *)(f1 + 32 * block), x1);
    _mm512_storeu_si512((void *)(f2 + 32 * block), x2);
    _mm512_storeu_si512((void *)(f3 + 32 * block), x3);
  }

#if defined(__clang__)
  ntt_inv_mont_before_final4_tail_level_clang_avx512(
      f0, f1, f2, f3, 32, 0, 1);
  ntt_inv_mont_before_final4_tail_level_clang_avx512(
      f0, f1, f2, f3, 64, 4, 0);
#else
  for (int level = 4, length = 32; level < 6; level++, length <<= 1) {
    int i = 0;
    for (int start = 0; start < N; start += 2 * length, i++) {
      __m512i zeta_lo = MLKEM_INV_MONT_SCALAR_LO_AVX512(level, i);
      __m512i zeta_hi = MLKEM_INV_MONT_SCALAR_HI_AVX512(level, i);
      for (int j = 0; j < length; j += 32) {
        int16_t *out[4] = {f0, f1, f2, f3};
        for (int lane = 0; lane < 4; lane++) {
          __m512i a = _mm512_loadu_si512(
              (const void *)(out[lane] + start + j));
          __m512i b = _mm512_loadu_si512(
              (const void *)(out[lane] + start + length + j));
          __m512i sum, product;
#if defined(__AVX512VNNI__) || defined(__clang__)
          if (level == 4) {
            ntt_inv_mont_pair_i16x32_avx512(
                a, b, zeta_lo, zeta_hi, &sum, &product);
          } else {
            ntt_inv_mont_pair_lazy_i16x32_avx512(
                a, b, zeta_lo, zeta_hi, &sum, &product);
          }
#else
          if (level == 5) {
            ntt_inv_mont_pair_i16x32_avx512(
                a, b, zeta_lo, zeta_hi, &sum, &product);
          } else {
            ntt_inv_mont_pair_lazy_i16x32_avx512(
                a, b, zeta_lo, zeta_hi, &sum, &product);
          }
#endif
          _mm512_storeu_si512((void *)(out[lane] + start + j), sum);
          _mm512_storeu_si512(
              (void *)(out[lane] + start + length + j), product);
        }
      }
    }
  }
#endif
#undef MLKEM_INV_SHARED_LEVEL3
#undef MLKEM_INV_SHARED_LEVEL2
#undef MLKEM_INV_SHARED_LEVEL1
#undef MLKEM_INV_SHARED_LEVEL0
}

static MLKEM_ALWAYS_INLINE void ntt_inv_add_mont_final_chunk_avx512(
    const int16_t *add_lo, const int16_t *add_hi,
    int16_t *out_lo, int16_t *out_hi) {
  __m512i a = _mm512_loadu_si512((const void *)out_lo);
  __m512i b = _mm512_loadu_si512((const void *)out_hi);
  __m512i scaled0, scaled1;
  ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
  scaled0 = ntt_add_mod_q_i16x32_avx512(
      scaled0, _mm512_loadu_si512((const void *)add_lo));
  scaled1 = ntt_add_mod_q_i16x32_avx512(
      scaled1, _mm512_loadu_si512((const void *)add_hi));
  _mm512_storeu_si512((void *)out_lo, scaled0);
  _mm512_storeu_si512((void *)out_hi, scaled1);
}

/* Keep the wide four-polynomial schedule out of prepared encryption. */
static MLKEM_NOINLINE void
ntt_inv_add4_mont_final_shared_avx512(
    const poly256 add0, const poly256 add1, const poly256 add2,
    const poly256 add3, poly256 out0, poly256 out1, poly256 out2,
    poly256 out3) {
  ntt_inv_mont_before_final4_shared_avx512(out0, out1, out2, out3);
  for (int j = 0; j < N / 2; j += 32) {
    ntt_inv_add_mont_final_chunk_avx512(
        add0 + j, add0 + N / 2 + j, out0 + j, out0 + N / 2 + j);
    ntt_inv_add_mont_final_chunk_avx512(
        add1 + j, add1 + N / 2 + j, out1 + j, out1 + N / 2 + j);
    ntt_inv_add_mont_final_chunk_avx512(
        add2 + j, add2 + N / 2 + j, out2 + j, out2 + N / 2 + j);
    ntt_inv_add_mont_final_chunk_avx512(
        add3 + j, add3 + N / 2 + j, out3 + j, out3 + N / 2 + j);
  }
}

static inline uint32_t load32_le(const uint8_t *x);

/* Keep ETA2 noise compact until its inverse-NTT consumer materializes it. */
/*
 * Final Montgomery products are in [-1894,1920] for every int16 input.
 * ETA2 plus the optional message keeps the pre-canonical value in
 * [-1896,3587], so one final canonicalization is sufficient.
 */
static MLKEM_ALWAYS_INLINE __m512i
ntt_inv_mont_scale_add_eta2_i8_i16x32_avx512(
    __m512i x, __m512i zeta_lo, __m512i zeta_hi,
    const int8_t noise[32], __m512i extra) {
  __m512i small = _mm512_cvtepi8_epi16(
      _mm256_loadu_si256((const __m256i *)(const void *)noise));
  __m512i raw = ntt_mont_mul_precomp_i16x32_avx512(
      x, zeta_lo, zeta_hi);
  return ntt_canonicalize_bounded_i16x32_avx512(
      _mm512_add_epi16(_mm512_add_epi16(raw, small), extra));
}

#if defined(__clang__)
static MLKEM_ALWAYS_INLINE __m512i
ntt_inv_mont_scale_add_eta2_i8_clang_i16x32_avx512(
    __m512i x, __m512i scale, const int8_t noise[32], __m512i extra) {
  __m512i small = _mm512_cvtepi8_epi16(
      _mm256_loadu_si256((const __m256i *)(const void *)noise));
  __m512i raw = ntt_inv_mont_scale_clang_i16x32_avx512(x, scale);
  return ntt_canonicalize_bounded_i16x32_avx512(
      _mm512_add_epi16(_mm512_add_epi16(raw, small), extra));
}
#endif

static MLKEM_ALWAYS_INLINE void ntt_inv_add_eta2_i8_final_chunk_avx512(
    const int8_t add_lo[32], const int8_t add_hi[32],
    int16_t *out_lo, int16_t *out_hi,
    __m512i extra_lo, __m512i extra_hi,
#if defined(__clang__)
    const ntt_inv_mont_final_factors_avx512 *factors,
#endif
    __m512i *result_lo, __m512i *result_hi) {
  __m512i a = _mm512_loadu_si512((const void *)out_lo);
  __m512i b = _mm512_loadu_si512((const void *)out_hi);
#if defined(__clang__)
  *result_lo = ntt_inv_mont_scale_add_eta2_i8_clang_i16x32_avx512(
      _mm512_add_epi16(a, b), factors->scale, add_lo, extra_lo);
  *result_hi = ntt_inv_mont_scale_add_eta2_i8_i16x32_avx512(
      _mm512_sub_epi16(b, a), factors->zeta_scale_lo,
      factors->zeta_scale_hi, add_hi, extra_hi);
#else
  *result_lo = ntt_inv_mont_scale_add_eta2_i8_i16x32_avx512(
      _mm512_add_epi16(a, b), ZETA_NTT_INV_MONT_SCALE_LO_AVX512,
      ZETA_NTT_INV_MONT_SCALE_HI_AVX512, add_lo, extra_lo);
  *result_hi = ntt_inv_mont_scale_add_eta2_i8_i16x32_avx512(
      _mm512_sub_epi16(b, a), ZETA_NTT_INV_MONT_ZETA_SCALE_LO_AVX512,
      ZETA_NTT_INV_MONT_ZETA_SCALE_HI_AVX512, add_hi, extra_hi);
#endif
}

#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
static MLKEM_NOINLINE __attribute__((minsize)) void
#else
static MLKEM_NOINLINE void
#endif
ntt_inv_add4_eta2_i8_mont_final_shared_avx512(
    const int8_t add0[N], const int8_t add1[N], const int8_t add2[N],
    const int8_t add3[N], const uint8_t msg[32],
    poly256 out0, poly256 out1, poly256 out2, poly256 out3) {
  const __m512i hqs = _mm512_set1_epi16((Q + 1) / 2);
  const __m512i zero = _mm512_setzero_si512();
  ntt_inv_mont_before_final4_shared_avx512(out0, out1, out2, out3);
#if defined(__clang__)
  const ntt_inv_mont_final_factors_avx512 factors =
      ntt_inv_mont_load_final_factors_clang_avx512();
#endif
  for (int j = 0; j < N / 2; j += 32) {
    __m512i lo, hi;
    ntt_inv_add_eta2_i8_final_chunk_avx512(
        add0 + j, add0 + N / 2 + j, out0 + j, out0 + N / 2 + j,
        zero, zero,
#if defined(__clang__)
        &factors,
#endif
        &lo, &hi);
    _mm512_storeu_si512((void *)(out0 + j), lo);
    _mm512_storeu_si512((void *)(out0 + N / 2 + j), hi);

    ntt_inv_add_eta2_i8_final_chunk_avx512(
        add1 + j, add1 + N / 2 + j, out1 + j, out1 + N / 2 + j,
        zero, zero,
#if defined(__clang__)
        &factors,
#endif
        &lo, &hi);
    _mm512_storeu_si512((void *)(out1 + j), lo);
    _mm512_storeu_si512((void *)(out1 + N / 2 + j), hi);

    ntt_inv_add_eta2_i8_final_chunk_avx512(
        add2 + j, add2 + N / 2 + j, out2 + j, out2 + N / 2 + j,
        zero, zero,
#if defined(__clang__)
        &factors,
#endif
        &lo, &hi);
    _mm512_storeu_si512((void *)(out2 + j), lo);
    _mm512_storeu_si512((void *)(out2 + N / 2 + j), hi);

    __m512i msg_lo = _mm512_maskz_mov_epi16(
        (__mmask32)load32_le(msg + j / 8), hqs);
    __m512i msg_hi = _mm512_maskz_mov_epi16(
        (__mmask32)load32_le(msg + 16 + j / 8), hqs);
    ntt_inv_add_eta2_i8_final_chunk_avx512(
        add3 + j, add3 + N / 2 + j, out3 + j, out3 + N / 2 + j,
        msg_lo, msg_hi,
#if defined(__clang__)
        &factors,
#endif
        &lo, &hi);
    _mm512_storeu_si512((void *)(out3 + j), lo);
    _mm512_storeu_si512((void *)(out3 + N / 2 + j), hi);
  }
}

static void ntt_inv_add2_mont_final_avx512(
    const poly256 add0, const poly256 add1, poly256 out) {
  ntt_inv_mont_before_final_avx512(out);
  for (int j = 0; j < N / 2; j += 32) {
    __m512i a = _mm512_loadu_si512((const void *)(out + j));
    __m512i b = _mm512_loadu_si512((const void *)(out + N / 2 + j));
    __m512i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
    scaled0 = ntt_add_mod_q_i16x32_avx512(
        scaled0, _mm512_loadu_si512((const void *)(add0 + j)));
    scaled0 = ntt_add_mod_q_i16x32_avx512(
        scaled0, _mm512_loadu_si512((const void *)(add1 + j)));
    scaled1 = ntt_add_mod_q_i16x32_avx512(
        scaled1,
        _mm512_loadu_si512((const void *)(add0 + N / 2 + j)));
    scaled1 = ntt_add_mod_q_i16x32_avx512(
        scaled1,
        _mm512_loadu_si512((const void *)(add1 + N / 2 + j)));
    _mm512_storeu_si512((void *)(out + j), scaled0);
    _mm512_storeu_si512((void *)(out + N / 2 + j), scaled1);
  }
}

static void ntt_inv_sub_from_mont_final_avx512(
    const poly256 minuend, poly256 out) {
  ntt_inv_mont_before_final_avx512(out);
  for (int j = 0; j < N / 2; j += 32) {
    __m512i a = _mm512_loadu_si512((const void *)(out + j));
    __m512i b = _mm512_loadu_si512((const void *)(out + N / 2 + j));
    __m512i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
    scaled0 = ntt_sub_mod_q_i16x32_avx512(
        _mm512_loadu_si512((const void *)(minuend + j)), scaled0);
    scaled1 = ntt_sub_mod_q_i16x32_avx512(
        _mm512_loadu_si512((const void *)(minuend + N / 2 + j)),
        scaled1);
    _mm512_storeu_si512((void *)(out + j), scaled0);
    _mm512_storeu_si512((void *)(out + N / 2 + j), scaled1);
  }
}

static inline uint8_t ntt_recover_bits_i16x8_avx512(__m128i v16) {
  const __m256i one_lo = _mm256_set1_epi32((Q - 1) / 4);     /* 832 */
  const __m256i one_hi = _mm256_set1_epi32((3 * Q + 3) / 4); /* 2497 */
  __m256i v = _mm256_cvtepu16_epi32(v16);
  __m256i is_one = _mm256_and_si256(_mm256_cmpgt_epi32(v, one_lo),
                                    _mm256_cmpgt_epi32(one_hi, v));
  return (uint8_t)_mm256_movemask_ps(_mm256_castsi256_ps(is_one));
}

static inline uint32_t ntt_recover_bits_i16x32_avx512(__m512i v) {
  uint32_t bits = ntt_recover_bits_i16x8_avx512(
      _mm512_castsi512_si128(v));
  bits |= (uint32_t)ntt_recover_bits_i16x8_avx512(
              _mm512_extracti32x4_epi32(v, 1)) << 8;
  bits |= (uint32_t)ntt_recover_bits_i16x8_avx512(
              _mm512_extracti32x4_epi32(v, 2)) << 16;
  bits |= (uint32_t)ntt_recover_bits_i16x8_avx512(
              _mm512_extracti32x4_epi32(v, 3)) << 24;
  return bits;
}

static inline void ntt_inv_sub_recover_from_inplace_avx512(
    const poly256 minuend, poly256 out, uint8_t msg[32]) {
  ntt_inv_mont_before_final_avx512(out);
  for (int j = 0; j < N / 2; j += 32) {
    __m512i a = _mm512_loadu_si512((const void *)(out + j));
    __m512i b = _mm512_loadu_si512((const void *)(out + N / 2 + j));
    __m512i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x32_avx512(a, b, &scaled0, &scaled1);
    __m512i w0 = ntt_sub_mod_q_i16x32_avx512(
        _mm512_loadu_si512((const void *)(minuend + j)), scaled0);
    __m512i w1 = ntt_sub_mod_q_i16x32_avx512(
        _mm512_loadu_si512((const void *)(minuend + N / 2 + j)),
        scaled1);
    uint32_t bits0 = ntt_recover_bits_i16x32_avx512(w0);
    uint32_t bits1 = ntt_recover_bits_i16x32_avx512(w1);
    memcpy(msg + (size_t)j / 8, &bits0, sizeof(bits0));
    memcpy(msg + 16 + (size_t)j / 8, &bits1, sizeof(bits1));
  }
}

#if defined(__clang__)
/* Preserve the two-byte first root; otherwise Clang rematerializes a ZMM
 * splat in read-only data before emitting the same vpbroadcastw. */
static MLKEM_ALWAYS_INLINE int16_t
ntt_head_mont_load_factor_clang(const volatile int16_t *factor) {
  return *factor;
}

static void ntt_head_mont_lazy_raw_avx512(poly256 f) {
  int k = 0;
  for (int log2len = 7; log2len > 4; log2len--) {
    int length = 1 << log2len;
    for (int start = 0; start < N; start += 2 * length) {
      int zeta_index = k++;
      __m512i zeta_lo;
      __m512i zeta_hi;
      if (zeta_index == 0) {
        zeta_lo = _mm512_set1_epi16(ntt_head_mont_load_factor_clang(
            &ZETA_MONT_LO_AVX512_SCALAR[
                MLKEM_HEAD_MONT_AVX512_SCALAR_INDEX]));
        zeta_hi = _mm512_set1_epi16(ntt_head_mont_load_factor_clang(
            &ZETA_MONT_HI_AVX512_SCALAR[
                MLKEM_HEAD_MONT_AVX512_SCALAR_INDEX]));
      } else {
        zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512_DENSE[zeta_index - 1];
        zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512_DENSE[zeta_index - 1];
      }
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
    int dense_index = k++ - 1;
    __m256i zeta_lo =
        _mm512_castsi512_si256(
            ZETA_NTT_HEAD_MONT_LO_AVX512_DENSE[dense_index]);
    __m256i zeta_hi =
        _mm512_castsi512_si256(
            ZETA_NTT_HEAD_MONT_HI_AVX512_DENSE[dense_index]);
    __m256i a = _mm256_loadu_si256((const __m256i *)(f + start));
    __m256i b = _mm256_loadu_si256((const __m256i *)(f + start + 16));
    __m256i t =
        ntt_mont_mul_precomp_i16x16(b, zeta_lo, zeta_hi);
    _mm256_storeu_si256((__m256i *)(f + start), _mm256_add_epi16(a, t));
    _mm256_storeu_si256((__m256i *)(f + start + 16),
                         _mm256_sub_epi16(a, t));
  }
}
#else
static MLKEM_ALWAYS_INLINE void ntt_head_mont_butterfly_i16x32_avx512(
    __m512i a, __m512i b, __m512i zeta_lo, __m512i zeta_hi,
    __m512i *sum, __m512i *diff) {
  __m512i t = ntt_mont_mul_precomp_i16x32_avx512(b, zeta_lo, zeta_hi);
  *sum = _mm512_add_epi16(a, t);
  *diff = _mm512_sub_epi16(a, t);
}

static void ntt_head_mont_lazy_raw_avx512(poly256 f) {
  /* Keep l7 through l5 in the eight ZMM blocks loaded below. */
  __m512i x0 = _mm512_loadu_si512((const void *)(f + 0 * 32));
  __m512i x1 = _mm512_loadu_si512((const void *)(f + 1 * 32));
  __m512i x2 = _mm512_loadu_si512((const void *)(f + 2 * 32));
  __m512i x3 = _mm512_loadu_si512((const void *)(f + 3 * 32));
  __m512i x4 = _mm512_loadu_si512((const void *)(f + 4 * 32));
  __m512i x5 = _mm512_loadu_si512((const void *)(f + 5 * 32));
  __m512i x6 = _mm512_loadu_si512((const void *)(f + 6 * 32));
  __m512i x7 = _mm512_loadu_si512((const void *)(f + 7 * 32));

  __m512i zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[0];
  __m512i zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[0];
  ntt_head_mont_butterfly_i16x32_avx512(
      x0, x4, zeta_lo, zeta_hi, &x0, &x4);
  ntt_head_mont_butterfly_i16x32_avx512(
      x1, x5, zeta_lo, zeta_hi, &x1, &x5);
  ntt_head_mont_butterfly_i16x32_avx512(
      x2, x6, zeta_lo, zeta_hi, &x2, &x6);
  ntt_head_mont_butterfly_i16x32_avx512(
      x3, x7, zeta_lo, zeta_hi, &x3, &x7);

  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[1];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[1];
  ntt_head_mont_butterfly_i16x32_avx512(
      x0, x2, zeta_lo, zeta_hi, &x0, &x2);
  ntt_head_mont_butterfly_i16x32_avx512(
      x1, x3, zeta_lo, zeta_hi, &x1, &x3);
  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[2];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[2];
  ntt_head_mont_butterfly_i16x32_avx512(
      x4, x6, zeta_lo, zeta_hi, &x4, &x6);
  ntt_head_mont_butterfly_i16x32_avx512(
      x5, x7, zeta_lo, zeta_hi, &x5, &x7);

  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[3];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[3];
  ntt_head_mont_butterfly_i16x32_avx512(
      x0, x1, zeta_lo, zeta_hi, &x0, &x1);
  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[4];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[4];
  ntt_head_mont_butterfly_i16x32_avx512(
      x2, x3, zeta_lo, zeta_hi, &x2, &x3);
  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[5];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[5];
  ntt_head_mont_butterfly_i16x32_avx512(
      x4, x5, zeta_lo, zeta_hi, &x4, &x5);
  zeta_lo = ZETA_NTT_HEAD_MONT_LO_AVX512[6];
  zeta_hi = ZETA_NTT_HEAD_MONT_HI_AVX512[6];
  ntt_head_mont_butterfly_i16x32_avx512(
      x6, x7, zeta_lo, zeta_hi, &x6, &x7);

  _mm512_storeu_si512((void *)(f + 0 * 32), x0);
  _mm512_storeu_si512((void *)(f + 1 * 32), x1);
  _mm512_storeu_si512((void *)(f + 2 * 32), x2);
  _mm512_storeu_si512((void *)(f + 3 * 32), x3);
  _mm512_storeu_si512((void *)(f + 4 * 32), x4);
  _mm512_storeu_si512((void *)(f + 5 * 32), x5);
  _mm512_storeu_si512((void *)(f + 6 * 32), x6);
  _mm512_storeu_si512((void *)(f + 7 * 32), x7);

  for (int start = 0, k = 7; start < N; start += 32, k++) {
    __m256i zeta_lo_256 =
        _mm512_castsi512_si256(ZETA_NTT_HEAD_MONT_LO_AVX512[k]);
    __m256i zeta_hi_256 =
        _mm512_castsi512_si256(ZETA_NTT_HEAD_MONT_HI_AVX512[k]);
    __m256i a = _mm256_loadu_si256((const __m256i *)(f + start));
    __m256i b = _mm256_loadu_si256((const __m256i *)(f + start + 16));
    __m256i t =
        ntt_mont_mul_precomp_i16x16(b, zeta_lo_256, zeta_hi_256);
    _mm256_storeu_si256((__m256i *)(f + start), _mm256_add_epi16(a, t));
    _mm256_storeu_si256((__m256i *)(f + start + 16),
                         _mm256_sub_epi16(a, t));
  }
}
#endif

static void ntt_head_avx512(poly256 f) {
  ntt_head_mont_lazy_raw_avx512(f);
  ntt_canonicalize_signed_avx512(f);
}

static inline void ntt_inv_butterfly16_avx512(int16_t *a_ptr,
                                              int16_t *b_ptr,
                                              __m512i zeta) {
  __m256i a16 = _mm256_loadu_si256((const __m256i *)a_ptr);
  __m256i b16 = _mm256_loadu_si256((const __m256i *)b_ptr);
  __m512i a = _mm512_cvtepu16_epi32(a16);
  __m512i b = _mm512_cvtepu16_epi32(b16);
  __m512i diff = mod_q_sub_i32x16(b, a);
  __m512i t = mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(diff, zeta));
  _mm256_storeu_si256((__m256i *)a_ptr,
                      _mm512_cvtusepi32_epi16(mod_q_add_i32x16(a, b)));
  _mm256_storeu_si256((__m256i *)b_ptr, _mm512_cvtusepi32_epi16(t));
}

static void ntt_inv_tail_avx512(poly256 f) {
  int k = 0;
  for (int log2len = 4; log2len <= 7; log2len++) {
    int length = (1 << log2len);
    for (int start = 0; start < N; start += (2 * length)) {
      __m512i zeta = ZETA_NTT_INV_TAIL_AVX512[k++];
      for (int j = 0; j < length; j += 16) {
        ntt_inv_butterfly16_avx512(f + start + j, f + start + j + length,
                                   zeta);
      }
    }
  }
}

static inline void ntt_inv_before_final_avx512(poly256 out) {
  ntt_inv_head_avx2(out);

  int k = 0;
  for (int log2len = 4; log2len <= 6; log2len++) {
    int length = (1 << log2len);
    for (int start = 0; start < N; start += (2 * length)) {
      __m512i zeta = ZETA_NTT_INV_TAIL_AVX512[k++];
      for (int j = 0; j < length; j += 16) {
        ntt_inv_butterfly16_avx512(out + start + j,
                                   out + start + j + length, zeta);
      }
    }
  }
}

static inline void ntt_inv_sub_from_fused_final_avx512(
    const poly256 minuend, poly256 out) {
  ntt_inv_before_final_avx512(out);

  const __m512i scale = _mm512_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)ZETA[1] * 3303u);
  const __m512i zeta_scale = _mm512_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 16) {
    __m512i a = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(out + j)));
    __m512i b = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(out + N / 2 + j)));
    __m512i sum = mod_q_add_i32x16(a, b);
    __m512i diff = mod_q_sub_i32x16(b, a);
    __m512i scaled0 =
        mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(sum, scale));
    __m512i scaled1 =
        mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(diff, zeta_scale));
    __m512i m0 = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(minuend + j)));
    __m512i m1 = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(minuend + N / 2 + j)));
    _mm256_storeu_si256((__m256i *)(out + j),
                        _mm512_cvtusepi32_epi16(
                            mod_q_sub_i32x16(m0, scaled0)));
    _mm256_storeu_si256((__m256i *)(out + N / 2 + j),
                        _mm512_cvtusepi32_epi16(
                            mod_q_sub_i32x16(m1, scaled1)));
  }
}

static inline void ntt_inv_add_final_chunk_avx512(
    const int16_t *add_lo, const int16_t *add_hi,
    int16_t *out_lo, int16_t *out_hi,
    __m512i scale, __m512i zeta_scale) {
  __m512i a = _mm512_cvtepu16_epi32(
      _mm256_loadu_si256((const __m256i *)out_lo));
  __m512i b = _mm512_cvtepu16_epi32(
      _mm256_loadu_si256((const __m256i *)out_hi));
  __m512i sum = mod_q_add_i32x16(a, b);
  __m512i diff = mod_q_sub_i32x16(b, a);
  __m512i scaled0 =
      mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(sum, scale));
  __m512i scaled1 =
      mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(diff, zeta_scale));
  __m512i add0 = _mm512_cvtepu16_epi32(
      _mm256_loadu_si256((const __m256i *)add_lo));
  __m512i add1 = _mm512_cvtepu16_epi32(
      _mm256_loadu_si256((const __m256i *)add_hi));
  _mm256_storeu_si256((__m256i *)out_lo,
                      _mm512_cvtusepi32_epi16(
                          mod_q_add_i32x16(scaled0, add0)));
  _mm256_storeu_si256((__m256i *)out_hi,
                      _mm512_cvtusepi32_epi16(
                          mod_q_add_i32x16(scaled1, add1)));
}

static inline void ntt_inv_add3_fused_final_avx512(
    const poly256 add0, const poly256 add1, const poly256 add2,
    poly256 out0, poly256 out1, poly256 out2) {
  const __m512i scale = _mm512_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)ZETA[1] * 3303u);
  const __m512i zeta_scale = _mm512_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 16) {
    ntt_inv_add_final_chunk_avx512(add0 + j, add0 + N / 2 + j,
                                   out0 + j, out0 + N / 2 + j,
                                   scale, zeta_scale);
    ntt_inv_add_final_chunk_avx512(add1 + j, add1 + N / 2 + j,
                                   out1 + j, out1 + N / 2 + j,
                                   scale, zeta_scale);
    ntt_inv_add_final_chunk_avx512(add2 + j, add2 + N / 2 + j,
                                   out2 + j, out2 + N / 2 + j,
                                   scale, zeta_scale);
  }
}

static inline void ntt_inv_add_fused_final_single_avx512(
    const poly256 add, poly256 out) {
  ntt_inv_before_final_avx512(out);

  const __m512i scale = _mm512_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)ZETA[1] * 3303u);
  const __m512i zeta_scale = _mm512_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 16) {
    ntt_inv_add_final_chunk_avx512(add + j, add + N / 2 + j,
                                   out + j, out + N / 2 + j,
                                   scale, zeta_scale);
  }
}

static inline __m512i ntt_inv_scale16_avx512(const int16_t *p,
                                             __m512i scale) {
  __m512i x = _mm512_cvtepu16_epi32(_mm256_loadu_si256((const __m256i *)p));
  return mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(x, scale));
}

static void ntt_inv_scale_avx512(poly256 out) {
  const __m512i scale = _mm512_set1_epi32(3303);
  for (int i = 0; i < N; i += 16) {
    _mm256_storeu_si256((__m256i *)(out + i),
                        _mm512_cvtusepi32_epi16(
                            ntt_inv_scale16_avx512(out + i, scale)));
  }
}

static void ntt_inv_add_scale_avx512(const poly256 add, poly256 out) {
  const __m512i scale = _mm512_set1_epi32(3303);
  for (int i = 0; i < N; i += 16) {
    __m512i scaled = ntt_inv_scale16_avx512(out + i, scale);
    __m512i a = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(add + i)));
    _mm256_storeu_si256((__m256i *)(out + i),
                        _mm512_cvtusepi32_epi16(
                            mod_q_add_i32x16(scaled, a)));
  }
}

static void ntt_inv_add2_scale_avx512(const poly256 add0,
                                      const poly256 add1,
                                      poly256 out) {
  const __m512i scale = _mm512_set1_epi32(3303);
  for (int i = 0; i < N; i += 16) {
    __m512i scaled = ntt_inv_scale16_avx512(out + i, scale);
    __m512i a0 = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(add0 + i)));
    __m512i a1 = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(add1 + i)));
    __m512i sum = mod_q_add_i32x16(mod_q_add_i32x16(scaled, a0), a1);
    _mm256_storeu_si256((__m256i *)(out + i), _mm512_cvtusepi32_epi16(sum));
  }
}

static void ntt_inv_sub_from_scale_avx512(const poly256 minuend,
                                          poly256 out) {
  const __m512i scale = _mm512_set1_epi32(3303);
  for (int i = 0; i < N; i += 16) {
    __m512i scaled = ntt_inv_scale16_avx512(out + i, scale);
    __m512i m = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(minuend + i)));
    _mm256_storeu_si256((__m256i *)(out + i),
                        _mm512_cvtusepi32_epi16(
                            mod_q_sub_i32x16(m, scaled)));
  }
}
#endif

/* scripts/trace_ntt_tail.c tags each output lane to observe the real stores.
 * These hooks disappear in every ordinary build. */
#ifndef MLKEM_NTT_TRACE_LANES
#define MLKEM_NTT_TRACE_LANES(a, b, t) ((void)0)
#define MLKEM_NTT_TRACE_STORES(f) ((void)0)
#endif

static inline void ntt_butterfly8_avx2(int16_t *a_ptr, int16_t *b_ptr,
                                       __m256i zeta) {
  __m128i a16 = _mm_loadu_si128((const __m128i *)a_ptr);
  __m128i b16 = _mm_loadu_si128((const __m128i *)b_ptr);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(b, zeta));
  MLKEM_NTT_TRACE_LANES(&a, b, &t);
  _mm_storeu_si128((__m128i *)a_ptr, pack_i32x8_to_i16x8(mod_q_add_i32x8(a, t)));
  _mm_storeu_si128((__m128i *)b_ptr, pack_i32x8_to_i16x8(mod_q_sub_i32x8(a, t)));
}

static inline __m128i load_i16x4_pair(const int16_t *a, const int16_t *b) {
  __m128i lo = _mm_loadl_epi64((const __m128i *)a);
  __m128i hi = _mm_loadl_epi64((const __m128i *)b);
  return _mm_unpacklo_epi64(lo, hi);
}

static inline void store_i16x4_pair(int16_t *a, int16_t *b, __m128i v) {
  _mm_storel_epi64((__m128i *)a, v);
  _mm_storel_epi64((__m128i *)b, _mm_srli_si128(v, 8));
}

#if defined(__AVX512F__) && defined(__AVX512BW__)
static inline __m256i load_i16x4_quad(const int16_t *a0, const int16_t *a1,
                                      const int16_t *a2, const int16_t *a3) {
  __m256i v = _mm256_castsi128_si256(load_i16x4_pair(a0, a1));
  return _mm256_inserti128_si256(v, load_i16x4_pair(a2, a3), 1);
}

static inline void store_i16x4_quad(int16_t *a0, int16_t *a1,
                                    int16_t *a2, int16_t *a3,
                                    __m256i v) {
  store_i16x4_pair(a0, a1, _mm256_castsi256_si128(v));
  store_i16x4_pair(a2, a3, _mm256_extracti128_si256(v, 1));
}

static inline void ntt_butterfly4x4_avx512(int16_t *a0, int16_t *b0,
                                           int16_t *a1, int16_t *b1,
                                           int16_t *a2, int16_t *b2,
                                           int16_t *a3, int16_t *b3,
                                           __m512i zeta) {
  __m512i a = _mm512_cvtepu16_epi32(load_i16x4_quad(a0, a1, a2, a3));
  __m512i b = _mm512_cvtepu16_epi32(load_i16x4_quad(b0, b1, b2, b3));
  __m512i t = mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(b, zeta));
  store_i16x4_quad(a0, a1, a2, a3,
                   _mm512_cvtusepi32_epi16(mod_q_add_i32x16(a, t)));
  store_i16x4_quad(b0, b1, b2, b3,
                   _mm512_cvtusepi32_epi16(mod_q_sub_i32x16(a, t)));
}
#endif

static inline void ntt_butterfly4x2_avx2(int16_t *a0, int16_t *b0,
                                         int16_t *a1, int16_t *b1,
                                         __m256i zeta) {
  __m128i a16 = load_i16x4_pair(a0, a1);
  __m128i b16 = load_i16x4_pair(b0, b1);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(b, zeta));
  MLKEM_NTT_TRACE_LANES(&a, b, &t);
  store_i16x4_pair(a0, a1, pack_i32x8_to_i16x8(mod_q_add_i32x8(a, t)));
  store_i16x4_pair(b0, b1, pack_i32x8_to_i16x8(mod_q_sub_i32x8(a, t)));
}

static inline __m128i load_i16x2_quad(const int16_t *a0, const int16_t *a1,
                                      const int16_t *a2, const int16_t *a3) {
  __m128i v0 = _mm_loadu_si32((const void *)a0);
  __m128i v1 = _mm_loadu_si32((const void *)a1);
  __m128i v2 = _mm_loadu_si32((const void *)a2);
  __m128i v3 = _mm_loadu_si32((const void *)a3);
  return _mm_unpacklo_epi64(_mm_unpacklo_epi32(v0, v1),
                            _mm_unpacklo_epi32(v2, v3));
}

static inline void store_i16x2_quad(int16_t *a0, int16_t *a1, int16_t *a2,
                                    int16_t *a3, __m128i v) {
  _mm_storeu_si32((void *)a0, v);
  _mm_storeu_si32((void *)a1, _mm_srli_si128(v, 4));
  _mm_storeu_si32((void *)a2, _mm_srli_si128(v, 8));
  _mm_storeu_si32((void *)a3, _mm_srli_si128(v, 12));
}

static inline void ntt_butterfly2x4_avx2(int16_t *a0, int16_t *b0,
                                         int16_t *a1, int16_t *b1,
                                         int16_t *a2, int16_t *b2,
                                         int16_t *a3, int16_t *b3,
                                         __m256i zeta) {
  __m128i a16 = load_i16x2_quad(a0, a1, a2, a3);
  __m128i b16 = load_i16x2_quad(b0, b1, b2, b3);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(b, zeta));
  store_i16x2_quad(a0, a1, a2, a3,
                   pack_i32x8_to_i16x8(mod_q_add_i32x8(a, t)));
  store_i16x2_quad(b0, b1, b2, b3,
                   pack_i32x8_to_i16x8(mod_q_sub_i32x8(a, t)));
}

static inline void ntt_butterfly2x4_lazy_avx2(int16_t *a0, int16_t *b0,
                                              int16_t *a1, int16_t *b1,
                                              int16_t *a2, int16_t *b2,
                                              int16_t *a3, int16_t *b3,
                                              __m256i zeta) {
  const __m256i q = _mm256_set1_epi32(Q);
  __m128i a16 = load_i16x2_quad(a0, a1, a2, a3);
  __m128i b16 = load_i16x2_quad(b0, b1, b2, b3);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(b, zeta));
  MLKEM_NTT_TRACE_LANES(&a, b, &t);
  store_i16x2_quad(a0, a1, a2, a3,
                   pack_i32x8_to_i16x8(_mm256_add_epi32(a, t)));
  store_i16x2_quad(b0, b1, b2, b3,
                   pack_i32x8_to_i16x8(_mm256_sub_epi32(
                       _mm256_add_epi32(a, q), t)));
}

static inline void ntt_reduce_once_avx2(poly256 f) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  for (int i = 0; i < N; i += 16) {
    __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(f + i));
    __m256i ge_q = _mm256_cmpgt_epi16(v, q_minus_1);
    v = _mm256_sub_epi16(v, _mm256_and_si256(ge_q, q));
    _mm256_storeu_si256((__m256i *)(void *)(f + i), v);
  }
}

static void ntt_tail_avx2(poly256 f) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
  for (int start = 0, i = 0; start < N; start += 32, i++) {
    ntt_butterfly8x2_avx512(f + start, f + start + 8,
                            f + start + 16, f + start + 24,
                            ZETA_NTT_TAIL_L3X2[i]);
  }
#else
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_butterfly8_avx2(f + start, f + start + 8, ZETA_NTT_TAIL_L3[i]);
  }
  MLKEM_NTT_TRACE_STORES(f);
#endif
#if defined(__AVX512F__) && defined(__AVX512BW__)
  for (int start = 0, i = 0; start < N; start += 32, i++) {
    ntt_butterfly4x4_avx512(f + start, f + start + 4,
                            f + start + 8, f + start + 12,
                            f + start + 16, f + start + 20,
                            f + start + 24, f + start + 28,
                            ZETA_NTT_TAIL_L2X2[i]);
  }
#else
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_butterfly4x2_avx2(f + start, f + start + 4,
                          f + start + 8, f + start + 12,
                          ZETA_NTT_TAIL_L2[i]);
  }
  MLKEM_NTT_TRACE_STORES(f);
#endif
  for (int start = 0, i = 0; start < N; start += 16, i++) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
    ntt_butterfly2x4_avx2(f + start, f + start + 2,
                          f + start + 4, f + start + 6,
                          f + start + 8, f + start + 10,
                          f + start + 12, f + start + 14,
                          ZETA_NTT_TAIL_L1[i]);
#else
    ntt_butterfly2x4_lazy_avx2(f + start, f + start + 2,
                               f + start + 4, f + start + 6,
                               f + start + 8, f + start + 10,
                               f + start + 12, f + start + 14,
                               ZETA_NTT_TAIL_L1[i]);
#endif
  }
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
  MLKEM_NTT_TRACE_STORES(f);
  ntt_reduce_once_avx2(f);
#endif
}

#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_tail_lazy_mul_input_avx2(poly256 f) {
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_butterfly8_avx2(f + start, f + start + 8, ZETA_NTT_TAIL_L3[i]);
  }
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_butterfly4x2_avx2(f + start, f + start + 4,
                          f + start + 8, f + start + 12,
                          ZETA_NTT_TAIL_L2[i]);
  }
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_butterfly2x4_lazy_avx2(f + start, f + start + 2,
                               f + start + 4, f + start + 6,
                               f + start + 8, f + start + 10,
                               f + start + 12, f + start + 14,
                               ZETA_NTT_TAIL_L1[i]);
  }
}
#endif

static inline void ntt_inv_butterfly8_avx2(int16_t *a_ptr, int16_t *b_ptr,
                                           __m256i zeta) {
  __m128i a16 = _mm_loadu_si128((const __m128i *)a_ptr);
  __m128i b16 = _mm_loadu_si128((const __m128i *)b_ptr);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i diff = mod_q_sub_i32x8(b, a);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta));
  _mm_storeu_si128((__m128i *)a_ptr, pack_i32x8_to_i16x8(mod_q_add_i32x8(a, b)));
  _mm_storeu_si128((__m128i *)b_ptr, pack_i32x8_to_i16x8(t));
}

static inline void ntt_inv_butterfly4x2_avx2(int16_t *a0, int16_t *b0,
                                             int16_t *a1, int16_t *b1,
                                             __m256i zeta) {
  __m128i a16 = load_i16x4_pair(a0, a1);
  __m128i b16 = load_i16x4_pair(b0, b1);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i diff = mod_q_sub_i32x8(b, a);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta));
  store_i16x4_pair(a0, a1, pack_i32x8_to_i16x8(mod_q_add_i32x8(a, b)));
  store_i16x4_pair(b0, b1, pack_i32x8_to_i16x8(t));
}

static inline void ntt_inv_butterfly2x4_avx2(int16_t *a0, int16_t *b0,
                                             int16_t *a1, int16_t *b1,
                                             int16_t *a2, int16_t *b2,
                                             int16_t *a3, int16_t *b3,
                                             __m256i zeta) {
  __m128i a16 = load_i16x2_quad(a0, a1, a2, a3);
  __m128i b16 = load_i16x2_quad(b0, b1, b2, b3);
  __m256i a = _mm256_cvtepu16_epi32(a16);
  __m256i b = _mm256_cvtepu16_epi32(b16);
  __m256i diff = mod_q_sub_i32x8(b, a);
  __m256i t = mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta));
  store_i16x2_quad(a0, a1, a2, a3,
                   pack_i32x8_to_i16x8(mod_q_add_i32x8(a, b)));
  store_i16x2_quad(b0, b1, b2, b3, pack_i32x8_to_i16x8(t));
}

#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_inv_head_l1_block_avx2(poly256 f) {
  const __m128i shuf_a = _mm_setr_epi8(
      0, 1, 2, 3, 8, 9, 10, 11, -1, -1, -1, -1, -1, -1, -1, -1);
  const __m128i shuf_b = _mm_setr_epi8(
      4, 5, 6, 7, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1);

  for (int start = 0, i = 0; start < N; start += 16, i++) {
    __m128i lo = _mm_loadu_si128((const __m128i *)(f + start));
    __m128i hi = _mm_loadu_si128((const __m128i *)(f + start + 8));
    __m128i a16 = _mm_unpacklo_epi64(_mm_shuffle_epi8(lo, shuf_a),
                                     _mm_shuffle_epi8(hi, shuf_a));
    __m128i b16 = _mm_unpacklo_epi64(_mm_shuffle_epi8(lo, shuf_b),
                                     _mm_shuffle_epi8(hi, shuf_b));
    __m256i a = _mm256_cvtepu16_epi32(a16);
    __m256i b = _mm256_cvtepu16_epi32(b16);
    __m256i diff = mod_q_sub_i32x8(b, a);
    __m256i t = mod_q_reduce_ntt_u32x8(
        _mm256_mullo_epi32(diff, ZETA_NTT_INV_HEAD_L1[i]));
    __m128i sum16 = pack_i32x8_to_i16x8(mod_q_add_i32x8(a, b));
    __m128i t16 = pack_i32x8_to_i16x8(t);
    _mm_storeu_si128((__m128i *)(f + start),
                     _mm_unpacklo_epi32(sum16, t16));
    _mm_storeu_si128((__m128i *)(f + start + 8),
                     _mm_unpackhi_epi32(sum16, t16));
  }
}

static void ntt_inv_head_l2_block_avx2(poly256 f) {
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    __m128i lo = _mm_loadu_si128((const __m128i *)(f + start));
    __m128i hi = _mm_loadu_si128((const __m128i *)(f + start + 8));
    __m128i a16 = _mm_unpacklo_epi64(lo, hi);
    __m128i b16 = _mm_unpackhi_epi64(lo, hi);
    __m256i a = _mm256_cvtepu16_epi32(a16);
    __m256i b = _mm256_cvtepu16_epi32(b16);
    __m256i diff = mod_q_sub_i32x8(b, a);
    __m256i t = mod_q_reduce_ntt_u32x8(
        _mm256_mullo_epi32(diff, ZETA_NTT_INV_HEAD_L2[i]));
    __m128i sum16 = pack_i32x8_to_i16x8(mod_q_add_i32x8(a, b));
    __m128i t16 = pack_i32x8_to_i16x8(t);
    _mm_storeu_si128((__m128i *)(f + start),
                     _mm_unpacklo_epi64(sum16, t16));
    _mm_storeu_si128((__m128i *)(f + start + 8),
                     _mm_unpackhi_epi64(sum16, t16));
  }
}
#endif

static void ntt_inv_head_avx2(poly256 f) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_inv_butterfly2x4_avx2(f + start, f + start + 2,
                              f + start + 4, f + start + 6,
                              f + start + 8, f + start + 10,
                              f + start + 12, f + start + 14,
                              ZETA_NTT_INV_HEAD_L1[i]);
  }
#else
  ntt_inv_head_l1_block_avx2(f);
#endif
#if defined(__AVX512F__) && defined(__AVX512BW__)
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_inv_butterfly4x2_avx2(f + start, f + start + 4,
                              f + start + 8, f + start + 12,
                              ZETA_NTT_INV_HEAD_L2[i]);
  }
#else
  ntt_inv_head_l2_block_avx2(f);
#endif
  for (int start = 0, i = 0; start < N; start += 16, i++) {
    ntt_inv_butterfly8_avx2(f + start, f + start + 8,
                            ZETA_NTT_INV_HEAD_L3[i]);
  }
}
#endif

#if defined(__clang__)
/* Generated constants remove both startup work and the readiness branch. */
static inline void ensure_ntt_roots(void) {
}
#else
/**
 * bitrev7 helper
 * This function performs a bit reversal operation
 * on the lowest 7 bits of the intput n.
 */
static inline uint16_t bitrev7(uint16_t n) {
  uint16_t r = 0;
  for (int i = 0; i < 7; i++) {
    r <<= 1;
    r |= (n >> i) & 1;
  }
  return r;
}

/**
 * This modexp function uses exponentiation by squarting
 * algorithm for \(O\log \text{exp}\)
 */
static inline uint16_t modexp(uint16_t base, uint16_t exp) {
  uint32_t result = 1;
  uint32_t cur = base;
  while (exp > 0) {
    if (exp % 2 == 1) {
      result = (result * cur) % Q;
    }
    cur = (cur * cur) % Q;
    exp /= 2;
  }
  return (uint16_t)result;
}

#if defined(__AVX2__)
static void ntt_mont_factor(uint16_t zeta_normal, int16_t *zeta_lo,
                            int16_t *zeta_hi) {
  const uint32_t mont = 65536u % Q;
  const uint16_t qinv = (uint16_t)-3327;
  int32_t zeta = (int32_t)(((uint32_t)zeta_normal * mont) % Q);
  if (zeta > Q / 2) zeta -= Q;
  *zeta_lo =
      (int16_t)(uint16_t)((uint32_t)(uint16_t)zeta * (uint32_t)qinv);
  *zeta_hi = (int16_t)zeta;
}
#endif

/**
 * ntt_roots initialization computes:
 * ZETA[k] = 17^(bitrev7(k)) mod Q,
 ** GAMMA[k] = 17^(2*bitrev7(k)+1) mod Q.
 */
#if defined(__GNUC__) && !defined(__clang__)
/* Keep GCC's global loop-unrolling policy out of one-time table setup. */
static MLKEM_NOINLINE __attribute__((cold, optimize("Os"))) void
init_ntt_roots(void) {
#else
static void init_ntt_roots(void) {
#endif
  for (int i = 0; i < 128; i++) {
    uint16_t e1 = bitrev7((uint16_t)i);
    ZETA[i] = modexp(17, e1);
    uint16_t e2 = (uint16_t)(2 * e1 + 1);
    GAMMA[i] = modexp(17, e2);
  }
#if defined(__AVX2__)
#if defined(__AVX512F__) && defined(__AVX512BW__)
#if !defined(__clang__)
#pragma GCC unroll 1
#endif
  for (int i = 0; i < 128; i++) {
#if defined(__clang__)
    ntt_mont_factor(GAMMA[i], &GAMMA_MONT_LO_CLANG_AVX512[i],
                    &GAMMA_MONT_HI_CLANG_AVX512[i]);
#else
    int16_t gamma_lo_unused;
    ntt_mont_factor(GAMMA[i], &gamma_lo_unused,
                    &GAMMA_MONT_HI_GCC_AVX512[i]);
#endif
  }
#endif
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
  for (int i = 0; i < 15; i++) {
    int16_t zeta_lo, zeta_hi;
    ntt_mont_factor(ZETA[i + 1], &zeta_lo, &zeta_hi);
    ZETA_NTT_HEAD_MONT_LO[i] = _mm256_set1_epi16(zeta_lo);
    ZETA_NTT_HEAD_MONT_HI[i] = _mm256_set1_epi16(zeta_hi);
  }
#endif
  for (int level = 0; level < 3; level++) {
    int base = 16 << level;
    int repeat = 8 >> level;
    int zetas_per_vector = 2 << level;
    for (int i = 0; i < 8; i++) {
      int16_t lo[16], hi[16];
      for (int lane = 0; lane < 16; lane++) {
        int zeta_idx = base + i * zetas_per_vector + lane / repeat;
        ntt_mont_factor(ZETA[zeta_idx], &lo[lane], &hi[lane]);
      }
      ZETA_NTT_TAIL_MONT_LO[level][i] =
          _mm256_loadu_si256((const __m256i *)(const void *)lo);
      ZETA_NTT_TAIL_MONT_HI[level][i] =
          _mm256_loadu_si256((const __m256i *)(const void *)hi);
#if defined(__AVX512F__) && defined(__AVX512BW__)
      ZETA_NTT_TAIL_MONT_LO_AVX512[level][i] =
          ntt_dup_mont_factor_i16x16_avx512(
              ZETA_NTT_TAIL_MONT_LO[level][i]);
      ZETA_NTT_TAIL_MONT_HI_AVX512[level][i] =
          ntt_dup_mont_factor_i16x16_avx512(
              ZETA_NTT_TAIL_MONT_HI[level][i]);
#endif
    }
  }
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
  for (int level = 0; level < 3; level++) {
    int base = 127 >> level;
    int repeat = 2 << level;
    int zetas_per_vector = 8 >> level;
    for (int i = 0; i < 8; i++) {
      int16_t lo[16], hi[16];
      for (int lane = 0; lane < 16; lane++) {
        int zeta_idx = base - i * zetas_per_vector - lane / repeat;
        ntt_mont_factor(ZETA[zeta_idx], &lo[lane], &hi[lane]);
      }
      ZETA_NTT_INV_MONT_LO[level][i] =
          _mm256_loadu_si256((const __m256i *)(const void *)lo);
      ZETA_NTT_INV_MONT_HI[level][i] =
          _mm256_loadu_si256((const __m256i *)(const void *)hi);
    }
  }

  for (int level = 3; level < 6; level++) {
    int base = 15 >> (level - 3);
    int count = 8 >> (level - 3);
    for (int i = 0; i < count; i++) {
      int16_t zeta_lo, zeta_hi;
      ntt_mont_factor(ZETA[base - i], &zeta_lo, &zeta_hi);
      ZETA_NTT_INV_MONT_LO[level][i] = _mm256_set1_epi16(zeta_lo);
      ZETA_NTT_INV_MONT_HI[level][i] = _mm256_set1_epi16(zeta_hi);
    }
  }

  int16_t scale_lo, scale_hi, zeta_scale_lo, zeta_scale_hi;
  uint16_t zeta_scale =
      mod_q_reduce_ntt_u32((uint32_t)ZETA[1] * 3303u);
  ntt_mont_factor(3303, &scale_lo, &scale_hi);
  ntt_mont_factor(zeta_scale, &zeta_scale_lo, &zeta_scale_hi);
  ZETA_NTT_INV_MONT_SCALE_LO = _mm256_set1_epi16(scale_lo);
  ZETA_NTT_INV_MONT_SCALE_HI = _mm256_set1_epi16(scale_hi);
  ZETA_NTT_INV_MONT_ZETA_SCALE_LO = _mm256_set1_epi16(zeta_scale_lo);
  ZETA_NTT_INV_MONT_ZETA_SCALE_HI = _mm256_set1_epi16(zeta_scale_hi);
#endif
  for (int i = 0; i < 16; i++) {
    ZETA_NTT_TAIL_L3[i] = _mm256_set1_epi32(ZETA[16 + i]);
    int k2 = 32 + 2 * i;
    ZETA_NTT_TAIL_L2[i] = _mm256_setr_epi32(ZETA[k2], ZETA[k2],
                                            ZETA[k2], ZETA[k2],
                                            ZETA[k2 + 1], ZETA[k2 + 1],
                                            ZETA[k2 + 1], ZETA[k2 + 1]);
    int k1 = 64 + 4 * i;
    ZETA_NTT_TAIL_L1[i] = _mm256_setr_epi32(ZETA[k1], ZETA[k1],
                                            ZETA[k1 + 1], ZETA[k1 + 1],
                                            ZETA[k1 + 2], ZETA[k1 + 2],
                                            ZETA[k1 + 3], ZETA[k1 + 3]);

    int inv_k1 = 127 - 4 * i;
    ZETA_NTT_INV_HEAD_L1[i] = _mm256_setr_epi32(
        ZETA[inv_k1], ZETA[inv_k1], ZETA[inv_k1 - 1], ZETA[inv_k1 - 1],
        ZETA[inv_k1 - 2], ZETA[inv_k1 - 2], ZETA[inv_k1 - 3],
        ZETA[inv_k1 - 3]);
    int inv_k2 = 63 - 2 * i;
    ZETA_NTT_INV_HEAD_L2[i] = _mm256_setr_epi32(
        ZETA[inv_k2], ZETA[inv_k2], ZETA[inv_k2], ZETA[inv_k2],
        ZETA[inv_k2 - 1], ZETA[inv_k2 - 1], ZETA[inv_k2 - 1],
        ZETA[inv_k2 - 1]);
    ZETA_NTT_INV_HEAD_L3[i] = _mm256_set1_epi32(ZETA[31 - i]);
  }
#if defined(__AVX512F__) && defined(__AVX512BW__)
  for (int i = 0; i < 15; i++) {
    int16_t zeta_lo, zeta_hi;
    ntt_mont_factor(ZETA[i + 1], &zeta_lo, &zeta_hi);
    ZETA_NTT_HEAD_MONT_LO_AVX512[i] = _mm512_set1_epi16(zeta_lo);
    ZETA_NTT_HEAD_MONT_HI_AVX512[i] = _mm512_set1_epi16(zeta_hi);
    ZETA_NTT_INV_TAIL_AVX512[i] = _mm512_set1_epi32(ZETA[15 - i]);
  }
  for (int level = 0; level < 4; level++) {
    int length = 2 << level;
    int groups_per_block = 32 / (2 * length);
    int base = 127 >> level;
    for (int block = 0; block < 8; block++) {
      int16_t lo[32], hi[32];
      for (int lane = 0; lane < 32; lane++) {
        int zeta_idx =
            base - block * groups_per_block - lane / (2 * length);
        ntt_mont_factor(ZETA[zeta_idx], &lo[lane], &hi[lane]);
      }
      ZETA_NTT_INV_MONT_LO_AVX512[level][block] =
          _mm512_loadu_si512((const void *)lo);
      ZETA_NTT_INV_MONT_HI_AVX512[level][block] =
          _mm512_loadu_si512((const void *)hi);
    }
  }

  for (int level = 4; level < 6; level++) {
    int base = 127 >> level;
    int count = 1 << (6 - level);
    for (int i = 0; i < count; i++) {
      int16_t zeta_lo, zeta_hi;
      ntt_mont_factor(ZETA[base - i], &zeta_lo, &zeta_hi);
      ZETA_NTT_INV_MONT_LO_AVX512[level][i] =
          _mm512_set1_epi16(zeta_lo);
      ZETA_NTT_INV_MONT_HI_AVX512[level][i] =
          _mm512_set1_epi16(zeta_hi);
    }
  }

  int16_t scale_lo, scale_hi, zeta_scale_lo, zeta_scale_hi;
  uint16_t zeta_scale =
      mod_q_reduce_ntt_u32((uint32_t)ZETA[1] * 3303u);
  ntt_mont_factor(3303, &scale_lo, &scale_hi);
  ntt_mont_factor(zeta_scale, &zeta_scale_lo, &zeta_scale_hi);
  ZETA_NTT_INV_MONT_SCALE_LO_AVX512 = _mm512_set1_epi16(scale_lo);
  ZETA_NTT_INV_MONT_SCALE_HI_AVX512 = _mm512_set1_epi16(scale_hi);
  ZETA_NTT_INV_MONT_ZETA_SCALE_LO_AVX512 =
      _mm512_set1_epi16(zeta_scale_lo);
  ZETA_NTT_INV_MONT_ZETA_SCALE_HI_AVX512 =
      _mm512_set1_epi16(zeta_scale_hi);

  for (int i = 0; i < 8; i++) {
    int k = 16 + 2 * i;
    ZETA_NTT_TAIL_L3X2[i] = _mm512_setr_epi32(
        ZETA[k], ZETA[k], ZETA[k], ZETA[k],
        ZETA[k], ZETA[k], ZETA[k], ZETA[k],
        ZETA[k + 1], ZETA[k + 1], ZETA[k + 1], ZETA[k + 1],
        ZETA[k + 1], ZETA[k + 1], ZETA[k + 1], ZETA[k + 1]);

    k = 32 + 4 * i;
    ZETA_NTT_TAIL_L2X2[i] = _mm512_setr_epi32(
        ZETA[k], ZETA[k], ZETA[k], ZETA[k],
        ZETA[k + 1], ZETA[k + 1], ZETA[k + 1], ZETA[k + 1],
        ZETA[k + 2], ZETA[k + 2], ZETA[k + 2], ZETA[k + 2],
        ZETA[k + 3], ZETA[k + 3], ZETA[k + 3], ZETA[k + 3]);

  }
#endif
#endif
}

/* One-time initialisation of the root tables.  The state is 0 (not started),
   1 (a thread is filling the tables) and 2 (ready), so that concurrent first
   calls neither see half-written tables nor initialise twice.  The tables are
   plain arrays, so this needs no other synchronisation. */
static inline void ensure_ntt_roots(void) {
  if (__atomic_load_n(&NTT_ROOTS_READY, __ATOMIC_ACQUIRE) == 2) {
    return;
  }
  {
    int expected = 0;
    if (__atomic_compare_exchange_n(&NTT_ROOTS_READY, &expected, 1, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      init_ntt_roots();
      __atomic_store_n(&NTT_ROOTS_READY, 2, __ATOMIC_RELEASE);
      return;
    }
  }
  while (__atomic_load_n(&NTT_ROOTS_READY, __ATOMIC_ACQUIRE) != 2) {
    /* another thread is initialising the tables */
  }
}
#endif

/**
 * Adds two polynomials of type poly256 and
 * stores the result in a output polynomial.
 */
static void poly256_add(const poly256 a, const poly256 b, poly256 out) {
#if defined(__AVX2__)
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  for (int i = 0; i < N; i += 16) {
    __m256i va = _mm256_loadu_si256((const __m256i *)(a + i));
    __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i));
    __m256i sum = _mm256_add_epi16(va, vb);
    __m256i ge_q = _mm256_cmpgt_epi16(sum, q_minus_1);
    sum = _mm256_sub_epi16(sum, _mm256_and_si256(ge_q, q));
    _mm256_storeu_si256((__m256i *)(out + i), sum);
  }
#else
  for (int i = 0; i < N; i++) {
    out[i] = mod_q_add_i16(a[i], b[i]);
  }
#endif
}

/**
 * Substract two polynomials of type poly256 and
 * stores the result in a output polynomial.
 */
static void poly256_sub(const poly256 a, const poly256 b, poly256 out) {
#if defined(__AVX2__)
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  for (int i = 0; i < N; i += 16) {
    __m256i va = _mm256_loadu_si256((const __m256i *)(a + i));
    __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i));
    __m256i diff = _mm256_sub_epi16(va, vb);
    __m256i neg = _mm256_srai_epi16(diff, 15);
    _mm256_storeu_si256((__m256i *)(void *)(out + i),
                        _mm256_add_epi16(diff, _mm256_and_si256(neg, q)));
  }
#else
  for (int i = 0; i < N; i++) {
    out[i] = mod_q_sub_i16(a[i], b[i]);
  }
#endif
}

#if defined(__AVX2__)
static void ntt_canonicalize_signed_avx2(poly256 f) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  const __m256i barrett = MLKEM_AVX2_SET1_BARRETT_I16();
  for (int i = 0; i < N; i += 16) {
    __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(f + i));
    __m256i quot = _mm256_srai_epi16(_mm256_mulhi_epi16(v, barrett), 10);
    v = _mm256_sub_epi16(v, _mm256_mullo_epi16(quot, q));
    /* The seven lazy stages prove -7Q < v < 8Q. Signed Barrett therefore
       leaves [0,Q], so only the redundant Q representation needs removal. */
    __m256i ge_q = _mm256_cmpgt_epi16(v, q_minus_1);
    v = _mm256_sub_epi16(v, _mm256_and_si256(ge_q, q));
    _mm256_storeu_si256((__m256i *)(void *)(f + i), v);
  }
}

#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_head_mont_lazy_raw_avx2(poly256 f) {
  int k = 0;
  for (int log2len = 7; log2len > 3; log2len--) {
    int length = 1 << log2len;
    for (int start = 0; start < N; start += 2 * length) {
      __m256i zeta_lo = ZETA_NTT_HEAD_MONT_LO[k];
      __m256i zeta_hi = ZETA_NTT_HEAD_MONT_HI[k++];
      for (int j = 0; j < length; j += 16) {
        __m256i a = _mm256_loadu_si256(
            (const __m256i *)(const void *)(f + start + j));
        __m256i b = _mm256_loadu_si256(
            (const __m256i *)(const void *)(f + start + j + length));
        __m256i t = ntt_mont_mul_precomp_i16x16(b, zeta_lo, zeta_hi);
        _mm256_storeu_si256((__m256i *)(void *)(f + start + j),
                            _mm256_add_epi16(a, t));
        _mm256_storeu_si256((__m256i *)(void *)(f + start + j + length),
                            _mm256_sub_epi16(a, t));
      }
    }
  }
}
#endif

static inline __m256i load_i16x4_quad_avx2(const int16_t *a0,
                                            const int16_t *a1,
                                            const int16_t *a2,
                                            const int16_t *a3) {
  __m256i v = _mm256_castsi128_si256(load_i16x4_pair(a0, a1));
  return _mm256_inserti128_si256(v, load_i16x4_pair(a2, a3), 1);
}

static inline void store_i16x4_quad_avx2(int16_t *a0, int16_t *a1,
                                          int16_t *a2, int16_t *a3,
                                          __m256i v) {
  store_i16x4_pair(a0, a1, _mm256_castsi256_si128(v));
  store_i16x4_pair(a2, a3, _mm256_extracti128_si256(v, 1));
}

static inline __m256i load_i16x2_oct_avx2(
    const int16_t *a0, const int16_t *a1, const int16_t *a2,
    const int16_t *a3, const int16_t *a4, const int16_t *a5,
    const int16_t *a6, const int16_t *a7) {
  __m256i v = _mm256_castsi128_si256(load_i16x2_quad(a0, a1, a2, a3));
  return _mm256_inserti128_si256(v, load_i16x2_quad(a4, a5, a6, a7), 1);
}

static inline void store_i16x2_oct_avx2(
    int16_t *a0, int16_t *a1, int16_t *a2, int16_t *a3, int16_t *a4,
    int16_t *a5, int16_t *a6, int16_t *a7, __m256i v) {
  store_i16x2_quad(a0, a1, a2, a3, _mm256_castsi256_si128(v));
  store_i16x2_quad(a4, a5, a6, a7, _mm256_extracti128_si256(v, 1));
}

#if !(defined(__clang__) && defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_tail_before_l1_mont_lazy_raw_avx2(poly256 f) {
  for (int start = 0, i = 0; start < N; start += 32, i++) {
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    __m256i a = load_i16x8_pair(f + start + 16, f + start);
    __m256i b = load_i16x8_pair(f + start + 24, f + start + 8);
#else
    __m256i a = load_i16x8_pair(f + start, f + start + 16);
    __m256i b = load_i16x8_pair(f + start + 8, f + start + 24);
#endif
    __m256i t = ntt_mont_mul_precomp_i16x16(
        b, MLKEM_NTT_TAIL_MONT_LO(0, i),
        MLKEM_NTT_TAIL_MONT_HI(0, i));
    MLKEM_NTT_TRACE_LANES(&a, b, &t);
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    store_i16x8_pair(f + start + 16, f + start, _mm256_add_epi16(a, t));
    store_i16x8_pair(f + start + 24, f + start + 8,
                     _mm256_sub_epi16(a, t));
#else
    store_i16x8_pair(f + start, f + start + 16, _mm256_add_epi16(a, t));
    store_i16x8_pair(f + start + 8, f + start + 24,
                     _mm256_sub_epi16(a, t));
#endif
  }
  MLKEM_NTT_TRACE_STORES(f);

  for (int start = 0, i = 0; start < N; start += 32, i++) {
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    __m256i a = load_i16x4_quad_avx2(
        f + start + 24, f + start + 16, f + start + 8, f + start);
    __m256i b = load_i16x4_quad_avx2(f + start + 28, f + start + 20,
                                     f + start + 12, f + start + 4);
#else
    __m256i a = load_i16x4_quad_avx2(
        f + start, f + start + 8, f + start + 16, f + start + 24);
    __m256i b = load_i16x4_quad_avx2(f + start + 4, f + start + 12,
                                     f + start + 20, f + start + 28);
#endif
    __m256i t = ntt_mont_mul_precomp_i16x16(
        b, MLKEM_NTT_TAIL_MONT_LO(1, i),
        MLKEM_NTT_TAIL_MONT_HI(1, i));
    MLKEM_NTT_TRACE_LANES(&a, b, &t);
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    store_i16x4_quad_avx2(f + start + 24, f + start + 16, f + start + 8,
                          f + start, _mm256_add_epi16(a, t));
    store_i16x4_quad_avx2(f + start + 28, f + start + 20, f + start + 12,
                          f + start + 4, _mm256_sub_epi16(a, t));
#else
    store_i16x4_quad_avx2(f + start, f + start + 8, f + start + 16,
                          f + start + 24, _mm256_add_epi16(a, t));
    store_i16x4_quad_avx2(f + start + 4, f + start + 12, f + start + 20,
                          f + start + 28, _mm256_sub_epi16(a, t));
#endif
  }
  MLKEM_NTT_TRACE_STORES(f);
}

static void ntt_tail_mont_lazy_raw_avx2(poly256 f) {
  ntt_tail_before_l1_mont_lazy_raw_avx2(f);
  for (int start = 0, i = 0; start < N; start += 32, i++) {
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    __m256i a = load_i16x2_oct_avx2(
        f + start + 28, f + start + 24, f + start + 20, f + start + 16,
        f + start + 12, f + start + 8, f + start + 4, f + start);
    __m256i b = load_i16x2_oct_avx2(
        f + start + 30, f + start + 26, f + start + 22, f + start + 18,
        f + start + 14, f + start + 10, f + start + 6, f + start + 2);
#else
    __m256i a = load_i16x2_oct_avx2(
        f + start, f + start + 4, f + start + 8, f + start + 12,
        f + start + 16, f + start + 20, f + start + 24, f + start + 28);
    __m256i b = load_i16x2_oct_avx2(
        f + start + 2, f + start + 6, f + start + 10, f + start + 14,
        f + start + 18, f + start + 22, f + start + 26, f + start + 30);
#endif
    __m256i t = ntt_mont_mul_precomp_i16x16(
        b, MLKEM_NTT_TAIL_MONT_LO(2, i),
        MLKEM_NTT_TAIL_MONT_HI(2, i));
    MLKEM_NTT_TRACE_LANES(&a, b, &t);
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
    store_i16x2_oct_avx2(
        f + start + 28, f + start + 24, f + start + 20, f + start + 16,
        f + start + 12, f + start + 8, f + start + 4, f + start,
        _mm256_add_epi16(a, t));
    store_i16x2_oct_avx2(
        f + start + 30, f + start + 26, f + start + 22, f + start + 18,
        f + start + 14, f + start + 10, f + start + 6, f + start + 2,
        _mm256_sub_epi16(a, t));
#else
    store_i16x2_oct_avx2(
        f + start, f + start + 4, f + start + 8, f + start + 12,
        f + start + 16, f + start + 20, f + start + 24, f + start + 28,
        _mm256_add_epi16(a, t));
    store_i16x2_oct_avx2(
        f + start + 2, f + start + 6, f + start + 10, f + start + 14,
        f + start + 18, f + start + 22, f + start + 26, f + start + 30,
        _mm256_sub_epi16(a, t));
#endif
  }
  MLKEM_NTT_TRACE_STORES(f);
}
#endif

#if defined(__AVX512F__) && defined(__AVX512BW__)
static inline __m512i ntt_forward_level_i16x32_avx512(
    __m512i x, __m512i partner, __m512i zeta_lo, __m512i zeta_hi,
    __mmask32 diff_mask) {
  __m512i a = _mm512_mask_mov_epi16(x, diff_mask, partner);
  __m512i b = _mm512_mask_mov_epi16(partner, diff_mask, x);
  __m512i t = ntt_mont_mul_precomp_i16x32_avx512(b, zeta_lo, zeta_hi);
  __m512i sum = _mm512_add_epi16(a, t);
  __m512i diff = _mm512_sub_epi16(a, t);
  return _mm512_mask_mov_epi16(sum, diff_mask, diff);
}

static MLKEM_ALWAYS_INLINE void
ntt_tail_mont_lazy_raw_avx512_impl(poly256 f, int shared_table) {
  const __m512i swap_qword_pairs =
      _mm512_setr_epi64(1, 0, 3, 2, 5, 4, 7, 6);
  const __m512i swap_qword_quads =
      _mm512_setr_epi64(2, 3, 0, 1, 6, 7, 4, 5);
#if defined(__clang__)
  (void)shared_table;
#endif

#if defined(__clang__)
#define MLKEM_NTT_TAIL_MONT_LO_SELECT(level, index) \
  MLKEM_NTT_TAIL_MONT_LO_SHARED_AVX512(level, index)
#define MLKEM_NTT_TAIL_MONT_HI_SELECT(level, index) \
  MLKEM_NTT_TAIL_MONT_HI_SHARED_AVX512(level, index)
#else
  (void)shared_table;
#define MLKEM_NTT_TAIL_MONT_LO_SELECT(level, index) \
  ZETA_NTT_TAIL_MONT_LO_AVX512[level][index]
#define MLKEM_NTT_TAIL_MONT_HI_SELECT(level, index) \
  ZETA_NTT_TAIL_MONT_HI_AVX512[level][index]
#endif

  /* Merge l3 through l1 while each contiguous 32-coefficient block is live. */
  for (int block = 0; block < 8; block++) {
    __m512i x = _mm512_loadu_si512((const void *)(f + 32 * block));
    __m512i partner = _mm512_permutexvar_epi64(swap_qword_quads, x);
    x = ntt_forward_level_i16x32_avx512(
        x, partner, MLKEM_NTT_TAIL_MONT_LO_SELECT(0, block),
        MLKEM_NTT_TAIL_MONT_HI_SELECT(0, block),
        (__mmask32)0xff00ff00u);

    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x);
    x = ntt_forward_level_i16x32_avx512(
        x, partner, MLKEM_NTT_TAIL_MONT_LO_SELECT(1, block),
        MLKEM_NTT_TAIL_MONT_HI_SELECT(1, block),
        (__mmask32)0xf0f0f0f0u);

    partner = _mm512_rol_epi64(x, 32);
    x = ntt_forward_level_i16x32_avx512(
        x, partner, MLKEM_NTT_TAIL_MONT_LO_SELECT(2, block),
        MLKEM_NTT_TAIL_MONT_HI_SELECT(2, block),
        (__mmask32)0xccccccccu);
    _mm512_storeu_si512((void *)(f + 32 * block), x);
  }

#undef MLKEM_NTT_TAIL_MONT_LO_SELECT
#undef MLKEM_NTT_TAIL_MONT_HI_SELECT
}

#if defined(__clang__)
/* Keygen transforms shat and ehat in pairs; expand each zeta pair once. */
static MLKEM_NOINLINE __attribute__((minsize)) void
ntt_tail_mont_lazy_raw_avx512_pair(poly256 f0, poly256 f1) {
  const __m512i swap_qword_pairs =
      _mm512_setr_epi64(1, 0, 3, 2, 5, 4, 7, 6);
  const __m512i swap_qword_quads =
      _mm512_setr_epi64(2, 3, 0, 1, 6, 7, 4, 5);

#pragma clang loop unroll_count(2)
  for (int block = 0; block < 8; block++) {
    __m512i lo0 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_LO_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(0, block), 0);
    __m512i hi0 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_HI_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(0, block), 0);
    __m512i lo1 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_LO_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(1, block), 1);
    __m512i hi1 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_HI_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(1, block), 1);
    __m512i lo2 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_LO_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(2, block), 2);
    __m512i hi2 = ntt_expand_tail_mont_i16x32_avx512(
        ZETA_NTT_TAIL_MONT_HI_AVX512_COMPACT +
            MLKEM_NTT_TAIL_MONT_COMPACT_OFFSET(2, block), 2);
    __m512i x0 = _mm512_loadu_si512((const void *)(f0 + 32 * block));
    __m512i x1 = _mm512_loadu_si512((const void *)(f1 + 32 * block));

    x0 = ntt_forward_level_i16x32_avx512(
        x0, _mm512_permutexvar_epi64(swap_qword_quads, x0), lo0, hi0,
        (__mmask32)0xff00ff00u);
    x1 = ntt_forward_level_i16x32_avx512(
        x1, _mm512_permutexvar_epi64(swap_qword_quads, x1), lo0, hi0,
        (__mmask32)0xff00ff00u);
    x0 = ntt_forward_level_i16x32_avx512(
        x0, _mm512_permutexvar_epi64(swap_qword_pairs, x0), lo1, hi1,
        (__mmask32)0xf0f0f0f0u);
    x1 = ntt_forward_level_i16x32_avx512(
        x1, _mm512_permutexvar_epi64(swap_qword_pairs, x1), lo1, hi1,
        (__mmask32)0xf0f0f0f0u);
    x0 = ntt_forward_level_i16x32_avx512(
        x0, _mm512_rol_epi64(x0, 32), lo2, hi2, (__mmask32)0xccccccccu);
    x1 = ntt_forward_level_i16x32_avx512(
        x1, _mm512_rol_epi64(x1, 32), lo2, hi2, (__mmask32)0xccccccccu);
    _mm512_storeu_si512((void *)(f0 + 32 * block), x0);
    _mm512_storeu_si512((void *)(f1 + 32 * block), x1);
  }
}
#endif

static void ntt_tail_mont_lazy_raw_avx512(poly256 f) {
  ntt_tail_mont_lazy_raw_avx512_impl(f, 0);
}

/* The AVX2-named entry point remains available to the cross-check tests. */
#if defined(__clang__)
static void ntt_tail_mont_lazy_raw_avx2(poly256 f) {
  ntt_tail_mont_lazy_raw_avx512(f);
}
#endif

#if defined(__clang__)
/* Keep Clang native's final-l1 preparation on the wide path; GCC and AVX2-only
 * targets continue using the established two-stage layout below. */
static MLKEM_NOINLINE __attribute__((minsize)) void
ntt_tail_before_l1_mont_lazy_raw_avx512(poly256 f) {
  const __m512i swap_qword_pairs =
      _mm512_setr_epi64(1, 0, 3, 2, 5, 4, 7, 6);
  const __m512i swap_qword_quads =
      _mm512_setr_epi64(2, 3, 0, 1, 6, 7, 4, 5);

#pragma clang loop unroll_count(3)
  for (int block = 0; block < 8; block++) {
    __m512i x = _mm512_loadu_si512((const void *)(f + 32 * block));
    __m512i partner = _mm512_permutexvar_epi64(swap_qword_quads, x);
    x = ntt_forward_level_i16x32_avx512(
        x, partner,
        MLKEM_NTT_TAIL_MONT_LO_SHARED_AVX512(0, block),
        MLKEM_NTT_TAIL_MONT_HI_SHARED_AVX512(0, block),
        (__mmask32)0xff00ff00u);

    partner = _mm512_permutexvar_epi64(swap_qword_pairs, x);
    x = ntt_forward_level_i16x32_avx512(
        x, partner,
        MLKEM_NTT_TAIL_MONT_LO_SHARED_AVX512(1, block),
        MLKEM_NTT_TAIL_MONT_HI_SHARED_AVX512(1, block),
        (__mmask32)0xf0f0f0f0u);
    _mm512_storeu_si512((void *)(f + 32 * block), x);
  }
}
#endif
#endif

static void ntt_mont_lazy_avx2(poly256 f) {
  /* Seven lazy stages stay in (-7Q,8Q), within int16_t. */
#if defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_head_mont_lazy_raw_avx512(f);
  ntt_tail_mont_lazy_raw_avx512(f);
  ntt_canonicalize_signed_avx512(f);
#else
  ntt_head_mont_lazy_raw_avx2(f);
  ntt_tail_mont_lazy_raw_avx2(f);
  ntt_canonicalize_signed_avx2(f);
#endif
}
#endif

/* Keep the established YMM implementation for AVX2-only targets. */
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
static inline __m256i ntt_barrett_reduce_i16x16(__m256i v) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i barrett = MLKEM_AVX2_SET1_BARRETT_I16();
  __m256i quot = _mm256_srai_epi16(_mm256_mulhi_epi16(v, barrett), 10);
  return _mm256_sub_epi16(v, _mm256_mullo_epi16(quot, q));
}

static inline __m256i ntt_canonicalize_i16x16(__m256i v) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  v = ntt_barrett_reduce_i16x16(v);
  v = _mm256_add_epi16(v,
                       _mm256_and_si256(_mm256_srai_epi16(v, 15), q));
  __m256i reduced = _mm256_sub_epi16(v, q);
  return _mm256_add_epi16(
      reduced, _mm256_and_si256(_mm256_srai_epi16(reduced, 15), q));
}

/* Both operands are canonical, so one masked Q subtraction is sufficient. */
static inline __m256i ntt_add_canonical_i16x16(__m256i a, __m256i b) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  __m256i sum = _mm256_add_epi16(a, b);
  __m256i ge_q = _mm256_cmpgt_epi16(sum, q_minus_1);
  return _mm256_sub_epi16(sum, _mm256_and_si256(ge_q, q));
}

/* A Montgomery product of a signed word and a centered factor is in
 * (-Q,Q). Adding Q only to the negative lanes restores canonical form. */
static inline __m256i ntt_mont_canonical_i16x16(__m256i x) {
  return _mm256_add_epi16(x, _mm256_and_si256(
      _mm256_srai_epi16(x, 15), MLKEM_AVX2_SET1_Q_I16()));
}

static inline void ntt_inv_mont_pair_lazy_i16x16(
    __m256i a, __m256i b, __m256i zeta_lo, __m256i zeta_hi,
    __m256i *sum, __m256i *product) {
  *sum = _mm256_add_epi16(a, b);
  *product = ntt_mont_mul_precomp_i16x16(
      _mm256_sub_epi16(b, a), zeta_lo, zeta_hi);
}

static inline void ntt_inv_mont_pair_i16x16(
    __m256i a, __m256i b, __m256i zeta_lo, __m256i zeta_hi,
    __m256i *sum, __m256i *product) {
  ntt_inv_mont_pair_lazy_i16x16(a, b, zeta_lo, zeta_hi, sum, product);
  *sum = ntt_barrett_reduce_i16x16(*sum);
}

/* GCC benefits from keeping inverse l4-l6 in one 128-coefficient block. The
   eight vectors are overwritten in the same butterfly topology, avoiding two
   intermediate store/load boundaries without changing the arithmetic. */
#if defined(__GNUC__) && !defined(__clang__)
static inline void ntt_inv_mont_tail_l4_l6_block_avx2(
    int16_t *f, int block) {
  __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 0));
  __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 16));
  __m256i v2 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 32));
  __m256i v3 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 48));
  __m256i v4 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 64));
  __m256i v5 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 80));
  __m256i v6 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 96));
  __m256i v7 = _mm256_loadu_si256((const __m256i *)(const void *)(f + 112));

  ntt_inv_mont_pair_i16x16(
      v0, v1, MLKEM_INV_MONT_LO(3, block * 4 + 0),
      MLKEM_INV_MONT_HI(3, block * 4 + 0), &v0, &v1);
  ntt_inv_mont_pair_i16x16(
      v2, v3, MLKEM_INV_MONT_LO(3, block * 4 + 1),
      MLKEM_INV_MONT_HI(3, block * 4 + 1), &v2, &v3);
  ntt_inv_mont_pair_i16x16(
      v4, v5, MLKEM_INV_MONT_LO(3, block * 4 + 2),
      MLKEM_INV_MONT_HI(3, block * 4 + 2), &v4, &v5);
  ntt_inv_mont_pair_i16x16(
      v6, v7, MLKEM_INV_MONT_LO(3, block * 4 + 3),
      MLKEM_INV_MONT_HI(3, block * 4 + 3), &v6, &v7);

  ntt_inv_mont_pair_i16x16(
      v0, v2, MLKEM_INV_MONT_LO(4, block * 2 + 0),
      MLKEM_INV_MONT_HI(4, block * 2 + 0), &v0, &v2);
  ntt_inv_mont_pair_i16x16(
      v1, v3, MLKEM_INV_MONT_LO(4, block * 2 + 0),
      MLKEM_INV_MONT_HI(4, block * 2 + 0), &v1, &v3);
  ntt_inv_mont_pair_i16x16(
      v4, v6, MLKEM_INV_MONT_LO(4, block * 2 + 1),
      MLKEM_INV_MONT_HI(4, block * 2 + 1), &v4, &v6);
  ntt_inv_mont_pair_i16x16(
      v5, v7, MLKEM_INV_MONT_LO(4, block * 2 + 1),
      MLKEM_INV_MONT_HI(4, block * 2 + 1), &v5, &v7);

  ntt_inv_mont_pair_i16x16(
      v0, v4, MLKEM_INV_MONT_LO(5, block),
      MLKEM_INV_MONT_HI(5, block), &v0, &v4);
  ntt_inv_mont_pair_i16x16(
      v1, v5, MLKEM_INV_MONT_LO(5, block),
      MLKEM_INV_MONT_HI(5, block), &v1, &v5);
  ntt_inv_mont_pair_i16x16(
      v2, v6, MLKEM_INV_MONT_LO(5, block),
      MLKEM_INV_MONT_HI(5, block), &v2, &v6);
  ntt_inv_mont_pair_i16x16(
      v3, v7, MLKEM_INV_MONT_LO(5, block),
      MLKEM_INV_MONT_HI(5, block), &v3, &v7);

  _mm256_storeu_si256((__m256i *)(void *)(f + 0), v0);
  _mm256_storeu_si256((__m256i *)(void *)(f + 16), v1);
  _mm256_storeu_si256((__m256i *)(void *)(f + 32), v2);
  _mm256_storeu_si256((__m256i *)(void *)(f + 48), v3);
  _mm256_storeu_si256((__m256i *)(void *)(f + 64), v4);
  _mm256_storeu_si256((__m256i *)(void *)(f + 80), v5);
  _mm256_storeu_si256((__m256i *)(void *)(f + 96), v6);
  _mm256_storeu_si256((__m256i *)(void *)(f + 112), v7);
}
#endif

static void ntt_inv_mont_before_final_avx2(poly256 f) {
  /* Start from canonical inputs. The sum or difference at each of three
   * consecutive levels is bounded in absolute value by 2Q, 4Q, then 8Q
   * (<32768). Montgomery products stay in (-Q,Q). Barrett reduction at
   * levels three and six puts each sum in [0,Q], including Q for some
   * negative multiples. GCC also reduces the fourth and fifth levels.
   *
   * The length-2, 4 and 8 butterflies stay within each 32-word block.
   * Keep the intermediate sums and products in registers. The low and
   * high 128-bit halves cover separate groups of 16 coefficients. */
  for (int start = 0, i = 0; start < N; start += 32, i++) {
    __m256i x = _mm256_loadu_si256(
        (const __m256i *)(const void *)(f + start));
    __m256i y = _mm256_loadu_si256(
        (const __m256i *)(const void *)(f + start + 16));
    __m256i lo = _mm256_permute2x128_si256(x, y, 0x20);
    __m256i hi = _mm256_permute2x128_si256(x, y, 0x31);
    /* Separate even and odd pairs of coefficients in each half. */
    __m256i a = _mm256_castps_si256(_mm256_shuffle_ps(
        _mm256_castsi256_ps(lo), _mm256_castsi256_ps(hi), 0x88));
    __m256i b = _mm256_castps_si256(_mm256_shuffle_ps(
        _mm256_castsi256_ps(lo), _mm256_castsi256_ps(hi), 0xdd));
    __m256i sum, product;
    ntt_inv_mont_pair_lazy_i16x16(
        a, b, MLKEM_INV_MONT_LO(0, i), MLKEM_INV_MONT_HI(0, i),
        &sum, &product);

    /* Join each sum to its product, then split the length-4 inputs. */
    lo = _mm256_unpacklo_epi32(sum, product);
    hi = _mm256_unpackhi_epi32(sum, product);
    a = _mm256_unpacklo_epi64(lo, hi);
    b = _mm256_unpackhi_epi64(lo, hi);
    ntt_inv_mont_pair_lazy_i16x16(
        a, b, MLKEM_INV_MONT_LO(1, i), MLKEM_INV_MONT_HI(1, i),
        &sum, &product);

    a = _mm256_unpacklo_epi64(sum, product);
    b = _mm256_unpackhi_epi64(sum, product);
    ntt_inv_mont_pair_i16x16(
        a, b, MLKEM_INV_MONT_LO(2, i), MLKEM_INV_MONT_HI(2, i),
        &sum, &product);
    _mm256_storeu_si256((__m256i *)(void *)(f + start),
                        _mm256_permute2x128_si256(sum, product, 0x20));
    _mm256_storeu_si256((__m256i *)(void *)(f + start + 16),
                        _mm256_permute2x128_si256(sum, product, 0x31));
  }

#if defined(__GNUC__) && !defined(__clang__)
  for (int block = 0; block < N / 128; block++) {
    ntt_inv_mont_tail_l4_l6_block_avx2(f + block * 128, block);
  }
#else
  /* Clang's existing level-wise schedule is smaller and faster on AVX2. */
  for (int level = 3, length = 16; level < 6; level++, length <<= 1) {
    int i = 0;
    for (int start = 0; start < N; start += 2 * length, i++) {
      __m256i zeta_lo = MLKEM_INV_MONT_LO(level, i);
      __m256i zeta_hi = MLKEM_INV_MONT_HI(level, i);
      for (int j = 0; j < length; j += 16) {
        __m256i a = _mm256_loadu_si256(
            (const __m256i *)(const void *)(f + start + j));
        __m256i b = _mm256_loadu_si256(
            (const __m256i *)(const void *)(f + start + length + j));
        __m256i sum, product;
        ntt_inv_mont_pair_lazy_i16x16(a, b, zeta_lo, zeta_hi,
                                       &sum, &product);
        if (level == 5) sum = ntt_barrett_reduce_i16x16(sum);
        _mm256_storeu_si256((__m256i *)(void *)(f + start + j), sum);
        _mm256_storeu_si256(
            (__m256i *)(void *)(f + start + length + j), product);
      }
    }
  }
#endif
}

static inline void ntt_inv_mont_scale_pair_i16x16(
    __m256i a, __m256i b, __m256i *scaled0, __m256i *scaled1) {
  *scaled0 = ntt_mont_canonical_i16x16(
      ntt_mont_mul_precomp_i16x16(
          _mm256_add_epi16(a, b), ZETA_NTT_INV_MONT_SCALE_LO,
          ZETA_NTT_INV_MONT_SCALE_HI));
  *scaled1 = ntt_mont_canonical_i16x16(
      ntt_mont_mul_precomp_i16x16(
          _mm256_sub_epi16(b, a), ZETA_NTT_INV_MONT_ZETA_SCALE_LO,
          ZETA_NTT_INV_MONT_ZETA_SCALE_HI));
}

static void ntt_inv_mont_final_avx2(poly256 out) {
  ntt_inv_mont_before_final_avx2(out);
  for (int j = 0; j < N / 2; j += 16) {
    __m256i a = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + j));
    __m256i b = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + N / 2 + j));
    __m256i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
    _mm256_storeu_si256((__m256i *)(void *)(out + j), scaled0);
    _mm256_storeu_si256((__m256i *)(void *)(out + N / 2 + j), scaled1);
  }
}

static void ntt_inv_add_mont_final_avx2(const poly256 add, poly256 out) {
  ntt_inv_mont_before_final_avx2(out);
  for (int j = 0; j < N / 2; j += 16) {
    __m256i a = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + j));
    __m256i b = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + N / 2 + j));
    __m256i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
    __m256i add0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add + j));
    __m256i add1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add + N / 2 + j));
    scaled0 = ntt_add_canonical_i16x16(scaled0, add0);
    scaled1 = ntt_add_canonical_i16x16(scaled1, add1);
    _mm256_storeu_si256((__m256i *)(void *)(out + j), scaled0);
    _mm256_storeu_si256((__m256i *)(void *)(out + N / 2 + j), scaled1);
  }
}

static void ntt_inv_add2_mont_final_avx2(
    const poly256 add0, const poly256 add1, poly256 out) {
  ntt_inv_mont_before_final_avx2(out);
  for (int j = 0; j < N / 2; j += 16) {
    __m256i a = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + j));
    __m256i b = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + N / 2 + j));
    __m256i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
    __m256i add00 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add0 + j));
    __m256i add01 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add0 + N / 2 + j));
    __m256i add10 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add1 + j));
    __m256i add11 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(add1 + N / 2 + j));
    scaled0 = ntt_canonicalize_i16x16(
        _mm256_add_epi16(_mm256_add_epi16(scaled0, add00), add10));
    scaled1 = ntt_canonicalize_i16x16(
        _mm256_add_epi16(_mm256_add_epi16(scaled1, add01), add11));
    _mm256_storeu_si256((__m256i *)(void *)(out + j), scaled0);
    _mm256_storeu_si256((__m256i *)(void *)(out + N / 2 + j), scaled1);
  }
}

static void ntt_inv_sub_from_mont_final_avx2(
    const poly256 minuend, poly256 out) {
  ntt_inv_mont_before_final_avx2(out);
  for (int j = 0; j < N / 2; j += 16) {
    __m256i a = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + j));
    __m256i b = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + N / 2 + j));
    __m256i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
    __m256i minuend0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(minuend + j));
    __m256i minuend1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(minuend + N / 2 + j));
    scaled0 = ntt_canonicalize_i16x16(
        _mm256_sub_epi16(minuend0, scaled0));
    scaled1 = ntt_canonicalize_i16x16(
        _mm256_sub_epi16(minuend1, scaled1));
    _mm256_storeu_si256((__m256i *)(void *)(out + j), scaled0);
    _mm256_storeu_si256((__m256i *)(void *)(out + N / 2 + j), scaled1);
  }
}
#endif

#if defined(MLKEM_HAVE_NEON)
/* Round 2^15 z / Q using 2^15/Q = 10 - 5138.148.../2^15.
 * For 0 <= z < Q the error is < 0.516, including rounding. */
static inline int16x8_t neon_factor(int16x8_t z) {
  return vsubq_s16(vmulq_n_s16(z, 10), vqrdmulhq_n_s16(z, 5138));
}

/* For |x| < 8Q, the quotient error is < 0.5 + 0.516 * 8Q/2^15 < 1.
 * The low halves therefore recover the signed remainder in (-Q, Q). */
static inline int16x8_t neon_mul(int16x8_t x, int16x8_t z, int16x8_t factor) {
  return vmlsq_n_s16(vmulq_s16(x, z), vqrdmulhq_s16(x, factor), Q);
}

/* 20159 is the nearest integer to 2^26 / Q. SQDMULH shifts by 15,
 * then SRSHR rounds the remaining 11 bits. */
static inline int16x8_t neon_center(int16x8_t x) {
  int16x8_t m = vrshrq_n_s16(vqdmulhq_n_s16(x, 20159), 11);
  return vmlsq_n_s16(x, m, Q);
}

static inline int16x8_t neon_canonical(int16x8_t x) {
  return vaddq_s16(x, vandq_s16(vshrq_n_s16(x, 15), vdupq_n_s16(Q)));
}

/* Each forward stage adds a value of magnitude < Q, starting at [0,Q).
 * The inverse reduces both outputs at every stage. */
static inline void neon_butterfly(int16x8_t *lo, int16x8_t *hi,
                                  int16x8_t z, int16x8_t factor, int inverse) {
  int16x8_t a = *lo, b = *hi;
  if (inverse) {
    *lo = neon_center(vaddq_s16(a, b));
    *hi = neon_mul(vsubq_s16(b, a), z, factor);
  } else {
    int16x8_t t = neon_mul(b, z, factor);
    *lo = vaddq_s16(a, t);
    *hi = vsubq_s16(a, t);
  }
}

static inline void neon_wide_stage(poly256 f, int len, int inverse) {
  int first = N / (2 * len);
  for (int i = 0; i < first; i++) {
    int k = inverse ? 2 * first - 1 - i : first + i;
    int16x8_t z = vdupq_n_s16(ZETA[k]);
    int16x8_t factor = neon_factor(z);
    int16_t *p = f + 2 * len * i;
    for (int j = 0; j < len; j += 8) {
      int16x8_t a = vld1q_s16(p + j), b = vld1q_s16(p + j + len);
      neon_butterfly(&a, &b, z, factor, inverse);
      vst1q_s16(p + j, a);
      vst1q_s16(p + j + len, b);
    }
  }
}

/* Process two length-4 or four length-2 butterflies in parallel. */
static inline void neon_short_stage(poly256 f, int len, int inverse) {
  for (int i = 0; i < N; i += 16) {
    int16x8_t x = vld1q_s16(f + i), y = vld1q_s16(f + i + 8);
    int16x8_t a, b, z;
    if (len == 4) {
      int k = inverse ? 63 - i / 8 : 32 + i / 8;
      z = vcombine_s16(vdup_n_s16(ZETA[k]),
                       vdup_n_s16(ZETA[k + (inverse ? -1 : 1)]));
      a = vcombine_s16(vget_low_s16(x), vget_low_s16(y));
      b = vcombine_s16(vget_high_s16(x), vget_high_s16(y));
    } else {
      uint16x4_t roots = vld1_u16(ZETA + (inverse ? 124 - i / 4 : 64 + i / 4));
      if (inverse) roots = vrev64_u16(roots);
      uint16x4x2_t pair = vzip_u16(roots, roots);
      z = vreinterpretq_s16_u16(vcombine_u16(pair.val[0], pair.val[1]));
      int32x4_t u = vreinterpretq_s32_s16(x), v = vreinterpretq_s32_s16(y);
      a = vreinterpretq_s16_s32(vuzp1q_s32(u, v));
      b = vreinterpretq_s16_s32(vuzp2q_s32(u, v));
    }
    neon_butterfly(&a, &b, z, neon_factor(z), inverse);
    if (len == 4) {
      x = vcombine_s16(vget_low_s16(a), vget_low_s16(b));
      y = vcombine_s16(vget_high_s16(a), vget_high_s16(b));
    } else {
      int32x4_t u = vreinterpretq_s32_s16(a), v = vreinterpretq_s32_s16(b);
      x = vreinterpretq_s16_s32(vzip1q_s32(u, v));
      y = vreinterpretq_s16_s32(vzip2q_s32(u, v));
    }
    vst1q_s16(f + i, x);
    vst1q_s16(f + i + 8, y);
  }
}

static void ntt_neon(poly256 f) {
  for (int len = 128; len >= 8; len /= 2) neon_wide_stage(f, len, 0);
  neon_short_stage(f, 4, 0);
  neon_short_stage(f, 2, 0);
  for (int i = 0; i < N; i += 8)
    vst1q_s16(f + i, neon_canonical(neon_center(vld1q_s16(f + i))));
}

static void ntt_inv_neon(poly256 f) {
  neon_short_stage(f, 2, 1);
  neon_short_stage(f, 4, 1);
  for (int len = 8; len <= 128; len *= 2) neon_wide_stage(f, len, 1);
  int16x8_t scale = vdupq_n_s16(3303);
  for (int i = 0; i < N; i += 8) {
    int16x8_t t = neon_mul(vld1q_s16(f + i), scale, neon_factor(scale));
    vst1q_s16(f + i, neon_canonical(t));
  }
}
#endif

/**
 * Performs a Number Theoretic Transform (NTT)
 */
static void ntt(const poly256 f_in, poly256 f_out) {
  if (f_in != f_out) {
    memcpy(f_out, f_in, sizeof(poly256));
  }
#if defined(__AVX2__)
  ntt_mont_lazy_avx2(f_out);
#elif defined(MLKEM_HAVE_NEON)
  ntt_neon(f_out);
#else
  int k = 1;
  for (int log2len = 7; log2len > 0; log2len--) {
    int length = (1 << log2len);
    for (int start = 0; start < N; start += (2 * length)) {
      uint16_t zeta = ZETA[k++];
#if defined(__clang__)
#pragma clang loop vectorize_width(16) interleave_count(1)
#endif
      for (int j = 0; j < length; j++) {
        int idx = start + j;
        uint32_t prod = (uint32_t)zeta * (uint32_t)(uint16_t)f_out[idx + length];
        int16_t t = mod_q_reduce_ntt_u32(prod);
        int16_t a = f_out[idx];
        f_out[idx + length] = mod_q_sub_i16(a, t);
        f_out[idx] = mod_q_add_i16(a, t);
      }
    }
  }
#endif
}

#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_lazy_mul_input_avx2(const poly256 f_in, poly256 f_out) {
  if (f_in != f_out) {
    memcpy(f_out, f_in, sizeof(poly256));
  }
  ntt_mont_lazy_avx2(f_out);
}
#endif

/* NTT^-1 */
static inline void ntt_inv_butterflies_inplace(poly256 out) {
#if defined(__AVX2__)
  ntt_inv_head_avx2(out);
#if defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_tail_avx512(out);
#else
  int k = 15;
  for (int log2len = 4; log2len <= 7; log2len++) {
    int length = (1 << log2len);
    for (int start = 0; start < N; start += (2 * length)) {
      uint16_t zeta = ZETA[k--];
#if defined(__clang__)
#pragma clang loop vectorize_width(16) interleave_count(1)
#endif
      for (int j = 0; j < length; j++) {
        int idx = start + j;
        int16_t t = out[idx];
        int16_t u = out[idx + length];
        out[idx] = mod_q_add_i16(t, u);
        int16_t tmp2 = mod_q_sub_i16(u, t);
        uint32_t tmp3 = (uint32_t)(uint16_t)tmp2 * (uint32_t)zeta;
        out[idx + length] = mod_q_reduce_ntt_u32(tmp3);
      }
    }
  }
#endif
#else
  int k = 127;
  for (int log2len = 1; log2len <= 7; log2len++) {
    int length = (1 << log2len);
    for (int start = 0; start < N; start += (2 * length)) {
      uint16_t zeta = ZETA[k--];
#if defined(__clang__)
#pragma clang loop vectorize_width(16) interleave_count(1)
#endif
      for (int j = 0; j < length; j++) {
        int idx = start + j;
        int16_t t = out[idx];
        int16_t u = out[idx + length];
        out[idx] = mod_q_add_i16(t, u);
        int16_t tmp2 = mod_q_sub_i16(u, t);
        uint32_t tmp3 = (uint32_t)(uint16_t)tmp2 * (uint32_t)zeta;
        out[idx + length] = mod_q_reduce_ntt_u32(tmp3);
      }
    }
  }
#endif
}

#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
static inline void ntt_inv_tail_pair_avx2(__m256i a, __m256i b,
                                          __m256i zeta, __m256i *lo,
                                          __m256i *hi) {
  *lo = mod_q_add_i32x8(a, b);
  *hi = mod_q_reduce_ntt_u32x8(
      _mm256_mullo_epi32(mod_q_sub_i32x8(b, a), zeta));
}

static void ntt_inv_tail_l4_l6_fused_after_head_avx2(poly256 out) {
  for (int start = 0, k4 = 15, k5 = 7, k6 = 3; start < N;
       start += 128, k4 -= 4, k5 -= 2, k6--) {
    const __m256i zeta_l4_0 = _mm256_set1_epi32(ZETA[k4]);
    const __m256i zeta_l4_1 = _mm256_set1_epi32(ZETA[k4 - 1]);
    const __m256i zeta_l4_2 = _mm256_set1_epi32(ZETA[k4 - 2]);
    const __m256i zeta_l4_3 = _mm256_set1_epi32(ZETA[k4 - 3]);
    const __m256i zeta_l5_0 = _mm256_set1_epi32(ZETA[k5]);
    const __m256i zeta_l5_1 = _mm256_set1_epi32(ZETA[k5 - 1]);
    const __m256i zeta_l6 = _mm256_set1_epi32(ZETA[k6]);
    for (int j = 0; j < 16; j += 8) {
      __m256i a0 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + j)));
      __m256i b0 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 16 + j)));
      __m256i a1 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 32 + j)));
      __m256i b1 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 48 + j)));
      __m256i a2 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 64 + j)));
      __m256i b2 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 80 + j)));
      __m256i a3 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 96 + j)));
      __m256i b3 = _mm256_cvtepu16_epi32(
          _mm_loadu_si128((const __m128i *)(out + start + 112 + j)));
      __m256i l4_lo0, l4_hi0, l4_lo1, l4_hi1;
      __m256i l4_lo2, l4_hi2, l4_lo3, l4_hi3;
      ntt_inv_tail_pair_avx2(a0, b0, zeta_l4_0, &l4_lo0, &l4_hi0);
      ntt_inv_tail_pair_avx2(a1, b1, zeta_l4_1, &l4_lo1, &l4_hi1);
      ntt_inv_tail_pair_avx2(a2, b2, zeta_l4_2, &l4_lo2, &l4_hi2);
      ntt_inv_tail_pair_avx2(a3, b3, zeta_l4_3, &l4_lo3, &l4_hi3);

      __m256i l5_0, l5_1, l5_2, l5_3, l5_4, l5_5, l5_6, l5_7;
      ntt_inv_tail_pair_avx2(l4_lo0, l4_lo1, zeta_l5_0, &l5_0,
                             &l5_2);
      ntt_inv_tail_pair_avx2(l4_hi0, l4_hi1, zeta_l5_0, &l5_1,
                             &l5_3);
      ntt_inv_tail_pair_avx2(l4_lo2, l4_lo3, zeta_l5_1, &l5_4,
                             &l5_6);
      ntt_inv_tail_pair_avx2(l4_hi2, l4_hi3, zeta_l5_1, &l5_5,
                             &l5_7);

      __m256i out0, out1, out2, out3, out4, out5, out6, out7;
      ntt_inv_tail_pair_avx2(l5_0, l5_4, zeta_l6, &out0, &out4);
      ntt_inv_tail_pair_avx2(l5_1, l5_5, zeta_l6, &out1, &out5);
      ntt_inv_tail_pair_avx2(l5_2, l5_6, zeta_l6, &out2, &out6);
      ntt_inv_tail_pair_avx2(l5_3, l5_7, zeta_l6, &out3, &out7);

      _mm_storeu_si128((__m128i *)(out + start + j),
                       pack_i32x8_to_i16x8(out0));
      _mm_storeu_si128((__m128i *)(out + start + 16 + j),
                       pack_i32x8_to_i16x8(out1));
      _mm_storeu_si128((__m128i *)(out + start + 32 + j),
                       pack_i32x8_to_i16x8(out2));
      _mm_storeu_si128((__m128i *)(out + start + 48 + j),
                       pack_i32x8_to_i16x8(out3));
      _mm_storeu_si128((__m128i *)(out + start + 64 + j),
                       pack_i32x8_to_i16x8(out4));
      _mm_storeu_si128((__m128i *)(out + start + 80 + j),
                       pack_i32x8_to_i16x8(out5));
      _mm_storeu_si128((__m128i *)(out + start + 96 + j),
                       pack_i32x8_to_i16x8(out6));
      _mm_storeu_si128((__m128i *)(out + start + 112 + j),
                       pack_i32x8_to_i16x8(out7));
    }
  }
}

static inline uint16_t ntt_inv_before_final_avx2(poly256 out) {
  ntt_inv_head_avx2(out);
  ntt_inv_tail_l4_l6_fused_after_head_avx2(out);
  return ZETA[1];
}

static inline void ntt_inv_add_fused_final_avx2(const poly256 add,
                                                poly256 out) {
  uint16_t zeta = ntt_inv_before_final_avx2(out);
  const __m256i scale = _mm256_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)zeta * 3303u);
  const __m256i zeta_scale = _mm256_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 8) {
    __m256i a = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + j)));
    __m256i b = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + N / 2 + j)));
    __m256i sum = mod_q_add_i32x8(a, b);
    __m256i diff = mod_q_sub_i32x8(b, a);
    __m256i scaled0 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(sum, scale));
    __m256i scaled1 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta_scale));
    __m256i a0 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add + j)));
    __m256i a1 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add + N / 2 + j)));
    _mm_storeu_si128((__m128i *)(out + j),
                     pack_i32x8_to_i16x8(mod_q_add_i32x8(scaled0, a0)));
    _mm_storeu_si128((__m128i *)(out + N / 2 + j),
                     pack_i32x8_to_i16x8(mod_q_add_i32x8(scaled1, a1)));
  }
}

static inline void ntt_inv_add2_fused_final_avx2(const poly256 add0,
                                                 const poly256 add1,
                                                 poly256 out) {
  uint16_t zeta = ntt_inv_before_final_avx2(out);
  const __m256i scale = _mm256_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)zeta * 3303u);
  const __m256i zeta_scale = _mm256_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 8) {
    __m256i a = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + j)));
    __m256i b = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + N / 2 + j)));
    __m256i sum = mod_q_add_i32x8(a, b);
    __m256i diff = mod_q_sub_i32x8(b, a);
    __m256i scaled0 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(sum, scale));
    __m256i scaled1 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta_scale));
    __m256i a00 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add0 + j)));
    __m256i a01 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add0 + N / 2 + j)));
    __m256i a10 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add1 + j)));
    __m256i a11 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(add1 + N / 2 + j)));
    __m256i out0 = mod_q_add_i32x8(mod_q_add_i32x8(scaled0, a00), a10);
    __m256i out1 = mod_q_add_i32x8(mod_q_add_i32x8(scaled1, a01), a11);
    _mm_storeu_si128((__m128i *)(out + j), pack_i32x8_to_i16x8(out0));
    _mm_storeu_si128((__m128i *)(out + N / 2 + j),
                     pack_i32x8_to_i16x8(out1));
  }
}

static inline void ntt_inv_sub_from_fused_final_avx2(const poly256 minuend,
                                                     poly256 out) {
  uint16_t zeta = ntt_inv_before_final_avx2(out);
  const __m256i scale = _mm256_set1_epi32(3303);
  const uint16_t zeta_scaled = mod_q_reduce_ntt_u32((uint32_t)zeta * 3303u);
  const __m256i zeta_scale = _mm256_set1_epi32(zeta_scaled);
  for (int j = 0; j < N / 2; j += 8) {
    __m256i a = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + j)));
    __m256i b = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(out + N / 2 + j)));
    __m256i sum = mod_q_add_i32x8(a, b);
    __m256i diff = mod_q_sub_i32x8(b, a);
    __m256i scaled0 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(sum, scale));
    __m256i scaled1 =
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(diff, zeta_scale));
    __m256i m0 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(minuend + j)));
    __m256i m1 = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(minuend + N / 2 + j)));
    _mm_storeu_si128((__m128i *)(out + j),
                     pack_i32x8_to_i16x8(mod_q_sub_i32x8(m0, scaled0)));
    _mm_storeu_si128((__m128i *)(out + N / 2 + j),
                     pack_i32x8_to_i16x8(mod_q_sub_i32x8(m1, scaled1)));
  }
}

#endif

#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
static inline uint8_t recover_bits_i32x8_avx2(__m256i v) {
  const __m256i one_lo = _mm256_set1_epi32((Q - 1) / 4);     /* 832 */
  const __m256i one_hi = _mm256_set1_epi32((3 * Q + 3) / 4); /* 2497 */
  __m256i is_one = _mm256_and_si256(_mm256_cmpgt_epi32(v, one_lo),
                                    _mm256_cmpgt_epi32(one_hi, v));
  return (uint8_t)_mm256_movemask_ps(_mm256_castsi256_ps(is_one));
}

static inline void ntt_inv_sub_recover_from_inplace_avx2(
    const poly256 minuend, poly256 out, uint8_t msg[32]) {
  ntt_inv_mont_before_final_avx2(out);
  for (int j = 0; j < N / 2; j += 16) {
    __m256i a = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + j));
    __m256i b = _mm256_loadu_si256(
        (const __m256i *)(const void *)(out + N / 2 + j));
    __m256i scaled0, scaled1;
    ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
    __m256i minuend0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(minuend + j));
    __m256i minuend1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(minuend + N / 2 + j));
    __m256i w0 = ntt_canonicalize_i16x16(
        _mm256_sub_epi16(minuend0, scaled0));
    __m256i w1 = ntt_canonicalize_i16x16(
        _mm256_sub_epi16(minuend1, scaled1));
    __m128i w0_lo = _mm256_castsi256_si128(w0);
    __m128i w0_hi = _mm256_extracti128_si256(w0, 1);
    __m128i w1_lo = _mm256_castsi256_si128(w1);
    __m128i w1_hi = _mm256_extracti128_si256(w1, 1);
    msg[(size_t)j / 8] =
        recover_bits_i32x8_avx2(_mm256_cvtepu16_epi32(w0_lo));
    msg[(size_t)j / 8 + 1] =
        recover_bits_i32x8_avx2(_mm256_cvtepu16_epi32(w0_hi));
    msg[16 + (size_t)j / 8] =
        recover_bits_i32x8_avx2(_mm256_cvtepu16_epi32(w1_lo));
    msg[16 + (size_t)j / 8 + 1] =
        recover_bits_i32x8_avx2(_mm256_cvtepu16_epi32(w1_hi));
  }
}
#endif

static inline void ntt_inv_scale(poly256 out) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_scale_avx512(out);
#else
  for (int i = 0; i < N; i++) {
    uint32_t tmp = (uint32_t)(uint16_t)out[i] * 3303u;
    out[i] = mod_q_reduce_ntt_u32(tmp);
  }
#endif
}

static inline void ntt_inv_add_inplace(const poly256 add, poly256 out) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_add_mont_final_avx512(add, out);
#elif defined(__AVX2__)
  ntt_inv_add_mont_final_avx2(add, out);
#elif defined(MLKEM_HAVE_NEON)
  ntt_inv_neon(out);
  poly256_add(out, add, out);
#else
  ntt_inv_butterflies_inplace(out);
  for (int i = 0; i < N; i++) {
    uint32_t tmp = (uint32_t)(uint16_t)out[i] * 3303u;
    out[i] = mod_q_add_i16(mod_q_reduce_ntt_u32(tmp), add[i]);
  }
#endif
}

static inline void ntt_inv_add_v_inplace(const poly256 add, poly256 out) {
  ntt_inv_add_inplace(add, out);
}

static inline void ntt_inv_add2_inplace(const poly256 add0,
                                        const poly256 add1,
                                        poly256 out) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_add2_mont_final_avx512(add0, add1, out);
#elif defined(__AVX2__)
  ntt_inv_add2_mont_final_avx2(add0, add1, out);
#elif defined(MLKEM_HAVE_NEON)
  ntt_inv_neon(out);
  poly256_add(out, add0, out);
  poly256_add(out, add1, out);
#else
  ntt_inv_butterflies_inplace(out);
  for (int i = 0; i < N; i++) {
    uint32_t tmp = (uint32_t)(uint16_t)out[i] * 3303u;
    int16_t sum = mod_q_add_i16(mod_q_reduce_ntt_u32(tmp), add0[i]);
    out[i] = mod_q_add_i16(sum, add1[i]);
  }
#endif
}

static inline void ntt_inv_add3_inplace(const poly256 add0,
                                        const poly256 add1,
                                        const poly256 add2,
                                        poly256 out0,
                                        poly256 out1,
                                        poly256 out2) {
  ntt_inv_add_inplace(add0, out0);
  ntt_inv_add_inplace(add1, out1);
  ntt_inv_add_inplace(add2, out2);
}

static inline void ntt_inv_sub_from_inplace(const poly256 minuend,
                                            poly256 out) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_sub_from_mont_final_avx512(minuend, out);
#elif defined(__AVX2__)
  ntt_inv_sub_from_mont_final_avx2(minuend, out);
#elif defined(MLKEM_HAVE_NEON)
  ntt_inv_neon(out);
  poly256_sub(minuend, out, out);
#else
  ntt_inv_butterflies_inplace(out);
  for (int i = 0; i < N; i++) {
    uint32_t tmp = (uint32_t)(uint16_t)out[i] * 3303u;
    out[i] = mod_q_sub_i16(minuend[i], mod_q_reduce_ntt_u32(tmp));
  }
#endif
}

static void ntt_inv(const poly256 f_in, poly256 f_out) {
  memcpy(f_out, f_in, sizeof(poly256));
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_mont_final_avx512(f_out);
#elif defined(__AVX2__)
  ntt_inv_mont_final_avx2(f_out);
#elif defined(MLKEM_HAVE_NEON)
  ntt_inv_neon(f_out);
#else
  ntt_inv_butterflies_inplace(f_out);
  // multiply by 3303 (128^1 mod Q)
  ntt_inv_scale(f_out);
#endif
}

static void ntt_inv_add(const poly256 f_in, const poly256 add, poly256 out) {
  memcpy(out, f_in, sizeof(poly256));
  ntt_inv_add_inplace(add, out);
}

static void ntt_inv_add2(const poly256 f_in, const poly256 add0,
                         const poly256 add1, poly256 out) {
  memcpy(out, f_in, sizeof(poly256));
  ntt_inv_add2_inplace(add0, add1, out);
}

static void ntt_inv_sub_from(const poly256 minuend, const poly256 f_in,
                             poly256 out) {
  memcpy(out, f_in, sizeof(poly256));
  ntt_inv_sub_from_inplace(minuend, out);
}

/* ntt_add function is just poly256_add in NTT domain.*/
static void ntt_add(const poly256 a, const poly256 b, poly256 out) {
  poly256_add(a, b, out);
}

/* ntt_mul_add accumulates pairwise base multiplication in the NTT domain. */
static void ntt_mul_add(const poly256 a, const poly256 b, poly256 accum) {
  for (int i = 0; i < 128; i++) {
    int idx0 = 2 * i, idx1 = 2 * i + 1;
    uint32_t a0 = (uint16_t)a[idx0], a1 = (uint16_t)a[idx1];
    uint32_t b0 = (uint16_t)b[idx0], b1 = (uint16_t)b[idx1];
    uint32_t g = GAMMA[i];
    uint64_t c0 = (uint64_t)a0 * b0 + (uint64_t)a1 * b1 * g;
    uint32_t c1 = a0 * b1 + a1 * b0;
    accum[idx0] = mod_q_add_i16(accum[idx0], (int16_t)(c0 % Q));
    accum[idx1] = mod_q_add_i16(accum[idx1], (int16_t)(c1 % Q));
  }
}

#if defined(__AVX2__)
static void ntt_mul_acc3_gamma_avx2(const poly256 a0, const poly256 b0,
                                    const poly256 a1, const poly256 b1,
                                    const poly256 a2, const poly256 b2,
                                    poly256 out);
#endif

#if defined(MLKEM_HAVE_NEON)
/* 645084 = round(2^31 / Q). Even for six products of 12-bit
 * coefficients the rounded quotient is within one of the exact value. */
static inline int32x4_t neon_reduce_i32(int32x4_t x) {
  return vmlsq_n_s32(x, vqrdmulhq_n_s32(x, 645084), Q);
}

static void ntt_mul_acc3_neon(const poly256 a0, const poly256 b0,
                              const poly256 a1, const poly256 b1,
                              const poly256 a2, const poly256 b2,
                              poly256 out) {
  const int16_t *a[K] = {a0, a1, a2}, *b[K] = {b0, b1, b2};
  for (int i = 0; i < N; i += 8) {
    int32x4_t even = vdupq_n_s32(0), odd = vdupq_n_s32(0), cross = vdupq_n_s32(0);
    for (int j = 0; j < K; j++) {
      int16x4x2_t x = vld2_s16(a[j] + i), y = vld2_s16(b[j] + i);
      even = vmlal_s16(even, x.val[0], y.val[0]);
      odd = vmlal_s16(odd, x.val[1], y.val[1]);
      cross = vmlal_s16(cross, x.val[0], y.val[1]);
      cross = vmlal_s16(cross, x.val[1], y.val[0]);
    }
    int16x4_t g = vreinterpret_s16_u16(vld1_u16(GAMMA + i / 2));
    even = vmlal_s16(even, vmovn_s32(neon_reduce_i32(odd)), g);
    int16x4x2_t pairs = vzip_s16(vmovn_s32(neon_reduce_i32(even)),
                                 vmovn_s32(neon_reduce_i32(cross)));
    vst1q_s16(out + i, neon_canonical(vcombine_s16(pairs.val[0], pairs.val[1])));
  }
}
#endif

static void ntt_mul_acc3(const poly256 a0, const poly256 b0,
                         const poly256 a1, const poly256 b1,
                         const poly256 a2, const poly256 b2,
                         poly256 out) {
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
  ntt_mul_acc3_gamma_avx2(a0, b0, a1, b1, a2, b2, out);
  return;
#elif defined(MLKEM_HAVE_NEON)
  ntt_mul_acc3_neon(a0, b0, a1, b1, a2, b2, out);
  return;
#endif
  for (int i = 0; i < 128; i++) {
    int idx0 = 2 * i, idx1 = idx0 + 1;
    uint32_t x00 = (uint16_t)a0[idx0], x01 = (uint16_t)a0[idx1];
    uint32_t y00 = (uint16_t)b0[idx0], y01 = (uint16_t)b0[idx1];
    uint32_t x10 = (uint16_t)a1[idx0], x11 = (uint16_t)a1[idx1];
    uint32_t y10 = (uint16_t)b1[idx0], y11 = (uint16_t)b1[idx1];
    uint32_t x20 = (uint16_t)a2[idx0], x21 = (uint16_t)a2[idx1];
    uint32_t y20 = (uint16_t)b2[idx0], y21 = (uint16_t)b2[idx1];
    uint32_t g = GAMMA[i];
    uint32_t c0_lo = x00 * y00 + x10 * y10 + x20 * y20;
    uint32_t c0_hi = x01 * y01 + x11 * y11 + x21 * y21;
    uint32_t c0 = c0_lo + mod_q_reduce_u32_recip(c0_hi) * g;
    uint32_t c1 = x00 * y01 + x01 * y00 + x10 * y11 + x11 * y10 +
                  x20 * y21 + x21 * y20;
    out[idx0] = (int16_t)mod_q_reduce_u32_recip(c0);
    out[idx1] = (int16_t)mod_q_reduce_u32_recip(c1);
  }
}

#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
static void ntt_mul_acc3_avx2(
    const poly256 a0, const poly256 b0, const poly256 a1, const poly256 b1,
    const poly256 a2, const poly256 b2, poly256 out) {
  const __m256i mask16 = _mm256_set1_epi32(0xffff);
  for (int i = 0; i < 128; i += 8) {
    __m256i va0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(a0 + 2 * i));
    __m256i vb0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b0 + 2 * i));
    __m256i va1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(a1 + 2 * i));
    __m256i vb1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b1 + 2 * i));
    __m256i va2 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(a2 + 2 * i));
    __m256i vb2 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b2 + 2 * i));

    __m256i x00 = _mm256_and_si256(va0, mask16);
    __m256i x01 = _mm256_srli_epi32(va0, 16);
    __m256i y00 = _mm256_and_si256(vb0, mask16);
    __m256i y01 = _mm256_srli_epi32(vb0, 16);
    __m256i x10 = _mm256_and_si256(va1, mask16);
    __m256i x11 = _mm256_srli_epi32(va1, 16);
    __m256i y10 = _mm256_and_si256(vb1, mask16);
    __m256i y11 = _mm256_srli_epi32(vb1, 16);
    __m256i x20 = _mm256_and_si256(va2, mask16);
    __m256i x21 = _mm256_srli_epi32(va2, 16);
    __m256i y20 = _mm256_and_si256(vb2, mask16);
    __m256i y21 = _mm256_srli_epi32(vb2, 16);

    __m256i c0_lo = mod_q_add_i32x8(
        mod_q_add_i32x8(
            mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x00, y00)),
            mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x10, y10))),
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x20, y20)));
    __m256i c0_hi = mod_q_add_i32x8(
        mod_q_add_i32x8(
            mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x01, y01)),
            mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x11, y11))),
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x21, y21)));
    __m256i gamma = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(const void *)(GAMMA + i)));
    __m256i c0 = mod_q_reduce_ntt_u32x8(
        _mm256_add_epi32(c0_lo, _mm256_mullo_epi32(c0_hi, gamma)));

    __m256i c1 = mod_q_add_i32x8(
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x00, y01)),
        mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x01, y00)));
    c1 = mod_q_add_i32x8(
        c1, mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x10, y11)));
    c1 = mod_q_add_i32x8(
        c1, mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x11, y10)));
    c1 = mod_q_add_i32x8(
        c1, mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x20, y21)));
    c1 = mod_q_add_i32x8(
        c1, mod_q_reduce_ntt_u32x8(_mm256_mullo_epi32(x21, y20)));

    __m128i c0_16 = pack_i32x8_to_i16x8(c0);
    __m128i c1_16 = pack_i32x8_to_i16x8(c1);
    _mm_storeu_si128((__m128i *)(void *)(out + 2 * i),
                     _mm_unpacklo_epi16(c0_16, c1_16));
    _mm_storeu_si128((__m128i *)(void *)(out + 2 * i + 8),
                     _mm_unpackhi_epi16(c0_16, c1_16));
  }
}
#endif

#if defined(__AVX2__)
/* Exact x mod Q for x < 8.0e7: q = (x * ceil(2^32/Q)) >> 32, verified
   exhaustively over that range. Products and three-term sums of canonical
   coefficients stay below 6.6e7, so one reduction per output suffices, unlike
   ntt_mul_acc3_avx2() which reduces every product. */
/* Same 40-bit reciprocal as the scalar path: exact for x < 346084868, so no
   fixup is needed (the basemul inputs are at most 6*(Q-1)^2 = 66448384). */
static inline __m256i mod_q_reduce_u32x8_wide(__m256i x) {
  const __m256i mul = _mm256_set1_epi64x(330282857);
  const __m256i q = _mm256_set1_epi32(Q);
  __m256i qe = _mm256_srli_epi64(_mm256_mul_epu32(x, mul), 40);
  __m256i qo = _mm256_srli_epi64(
      _mm256_mul_epu32(_mm256_srli_epi64(x, 32), mul), 40);
  __m256i quot = _mm256_blend_epi32(qe, _mm256_slli_epi64(qo, 32), 0xaa);
  return _mm256_sub_epi32(x, _mm256_mullo_epi32(quot, q));
}

/* Vectorized form of ntt_mul_acc3()/ntt_mul_acc3_factored_gamma(): one wide
   reduction for c0_hi, c0 and c1 instead of one per product. */
static void ntt_mul_acc3_gamma_avx2(const poly256 a0, const poly256 b0,
                                    const poly256 a1, const poly256 b1,
                                    const poly256 a2, const poly256 b2,
                                    poly256 out) {
  const __m256i mask16 = _mm256_set1_epi32(0xffff);
  for (int i = 0; i < 128; i += 8) {
    __m256i va0 = _mm256_loadu_si256((const __m256i *)(const void *)(a0 + 2 * i));
    __m256i vb0 = _mm256_loadu_si256((const __m256i *)(const void *)(b0 + 2 * i));
    __m256i va1 = _mm256_loadu_si256((const __m256i *)(const void *)(a1 + 2 * i));
    __m256i vb1 = _mm256_loadu_si256((const __m256i *)(const void *)(b1 + 2 * i));
    __m256i va2 = _mm256_loadu_si256((const __m256i *)(const void *)(a2 + 2 * i));
    __m256i vb2 = _mm256_loadu_si256((const __m256i *)(const void *)(b2 + 2 * i));

    __m256i x00 = _mm256_and_si256(va0, mask16);
    __m256i x01 = _mm256_srli_epi32(va0, 16);
    __m256i y00 = _mm256_and_si256(vb0, mask16);
    __m256i y01 = _mm256_srli_epi32(vb0, 16);
    __m256i x10 = _mm256_and_si256(va1, mask16);
    __m256i x11 = _mm256_srli_epi32(va1, 16);
    __m256i y10 = _mm256_and_si256(vb1, mask16);
    __m256i y11 = _mm256_srli_epi32(vb1, 16);
    __m256i x20 = _mm256_and_si256(va2, mask16);
    __m256i x21 = _mm256_srli_epi32(va2, 16);
    __m256i y20 = _mm256_and_si256(vb2, mask16);
    __m256i y21 = _mm256_srli_epi32(vb2, 16);

    __m256i c0_lo = _mm256_add_epi32(
        _mm256_add_epi32(_mm256_mullo_epi32(x00, y00),
                         _mm256_mullo_epi32(x10, y10)),
        _mm256_mullo_epi32(x20, y20));
    __m256i c0_hi = _mm256_add_epi32(
        _mm256_add_epi32(_mm256_mullo_epi32(x01, y01),
                         _mm256_mullo_epi32(x11, y11)),
        _mm256_mullo_epi32(x21, y21));
    __m256i gamma = _mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(const void *)(GAMMA + i)));
    __m256i c0 = _mm256_add_epi32(
        c0_lo, _mm256_mullo_epi32(mod_q_reduce_u32x8_wide(c0_hi), gamma));
    c0 = mod_q_reduce_u32x8_wide(c0);

    __m256i c1 = _mm256_add_epi32(
        _mm256_add_epi32(_mm256_add_epi32(_mm256_mullo_epi32(x00, y01),
                                          _mm256_mullo_epi32(x01, y00)),
                         _mm256_add_epi32(_mm256_mullo_epi32(x10, y11),
                                          _mm256_mullo_epi32(x11, y10))),
        _mm256_add_epi32(_mm256_mullo_epi32(x20, y21),
                         _mm256_mullo_epi32(x21, y20)));
    c1 = mod_q_reduce_u32x8_wide(c1);

    __m128i c0_16 = pack_i32x8_to_i16x8(c0);
    __m128i c1_16 = pack_i32x8_to_i16x8(c1);
    _mm_storeu_si128((__m128i *)(void *)(out + 2 * i),
                     _mm_unpacklo_epi16(c0_16, c1_16));
    _mm_storeu_si128((__m128i *)(void *)(out + 2 * i + 8),
                     _mm_unpackhi_epi16(c0_16, c1_16));
  }
}
#endif

#if defined(__AVX2__)
static void stage_ntt_head_avx2(poly256 f);
static void stage_ntt_inv_head_l1_avx2(poly256 f);
#if !(defined(__AVX512F__) && defined(__AVX512BW__))
static void stage_ntt_inv_head_l1_block_avx2(poly256 f);
#endif
#if defined(__AVX2__) && \
    !(defined(__AVX512F__) && defined(__AVX512BW__))
/* The same three right-hand factors feed four products. For each pair
 * use (b0, gamma*b1) for c0 and (b1, b0) for c1, reducing the finished
 * K=3 dot products together. */
static inline __m256i ntt_acc4_madd_block_avx2(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m256i y0, __m256i y1, __m256i y2,
    __m256i s0, __m256i s1, __m256i s2) {
  __m256i x0 = _mm256_loadu_si256((const __m256i *)(const void *)(a0 + offset));
  __m256i x1 = _mm256_loadu_si256((const __m256i *)(const void *)(a1 + offset));
  __m256i x2 = _mm256_loadu_si256((const __m256i *)(const void *)(a2 + offset));
  __m256i c0 = _mm256_add_epi32(
      _mm256_add_epi32(_mm256_madd_epi16(x0, y0),
                       _mm256_madd_epi16(x1, y1)),
      _mm256_madd_epi16(x2, y2));
  __m256i c1 = _mm256_add_epi32(
      _mm256_add_epi32(_mm256_madd_epi16(x0, s0),
                       _mm256_madd_epi16(x1, s1)),
      _mm256_madd_epi16(x2, s2));
  /* Interleave the low and high words separately to divide all 16 sums
   * by R at once. Each x is at most 4095, even for a noncanonical wire
   * key. Each y has magnitude < Q. Thus |c| < 6*4095*Q < R*Q/2, so the
   * signed Montgomery reduction lies strictly between -Q and Q. */
  __m256i lo = _mm256_blend_epi16(c0, _mm256_slli_epi32(c1, 16), 0xaa);
  __m256i hi = _mm256_blend_epi16(_mm256_srli_epi32(c0, 16), c1, 0xaa);
  __m256i t = _mm256_mullo_epi16(lo, _mm256_set1_epi16(-3327));
  return ntt_mont_canonical_i16x16(
      _mm256_sub_epi16(hi, _mm256_mulhi_epi16(t, MLKEM_AVX2_SET1_Q_I16())));
}

static void ntt_mul_acc4_madd_avx2(
    const poly256 ahat[K][K], const poly256 that[K],
    const poly256 b[K], poly256 out[K], poly256 outv) {
  const __m256i pair_swap = _mm256_setr_epi8(
      2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
      2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);

  /* Multiplying by R^2 enters the Montgomery domain with R = 2^16.
   * R^2 mod Q = 1353 and 1353 * Q^(-1) mod R = 20553. */
  const __m256i r2_hi = _mm256_set1_epi16(1353);
  const __m256i r2_lo = _mm256_set1_epi16(20553);
  for (int offset = 0, pair = 0; offset < N; offset += 16, pair += 8) {
    __m256i y0 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b[0] + offset));
    __m256i y1 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b[1] + offset));
    __m256i y2 = _mm256_loadu_si256(
        (const __m256i *)(const void *)(b[2] + offset));
    __m256i gamma = _mm256_slli_epi32(_mm256_cvtepu16_epi32(
        _mm_loadu_si128((const __m128i *)(const void *)(GAMMA + pair))), 16);
    __m256i gamma_hi = ntt_mont_mul_precomp_i16x16(gamma, r2_lo, r2_hi);
    __m256i gamma_lo = _mm256_mullo_epi16(gamma_hi, _mm256_set1_epi16(-3327));
    y0 = ntt_mont_mul_precomp_i16x16(y0, r2_lo, r2_hi);
    __m256i s0 = _mm256_shuffle_epi8(y0, pair_swap);
    y0 = _mm256_blend_epi16(y0,
        ntt_mont_mul_precomp_i16x16(y0, gamma_lo, gamma_hi), 0xaa);
    y1 = ntt_mont_mul_precomp_i16x16(y1, r2_lo, r2_hi);
    __m256i s1 = _mm256_shuffle_epi8(y1, pair_swap);
    y1 = _mm256_blend_epi16(y1,
        ntt_mont_mul_precomp_i16x16(y1, gamma_lo, gamma_hi), 0xaa);
    y2 = ntt_mont_mul_precomp_i16x16(y2, r2_lo, r2_hi);
    __m256i s2 = _mm256_shuffle_epi8(y2, pair_swap);
    y2 = _mm256_blend_epi16(y2,
        ntt_mont_mul_precomp_i16x16(y2, gamma_lo, gamma_hi), 0xaa);
    _mm256_storeu_si256((__m256i *)(void *)(out[0] + offset),
        ntt_acc4_madd_block_avx2(ahat[0][0], ahat[0][1], ahat[0][2], offset,
                                 y0, y1, y2, s0, s1, s2));
    _mm256_storeu_si256((__m256i *)(void *)(out[1] + offset),
        ntt_acc4_madd_block_avx2(ahat[1][0], ahat[1][1], ahat[1][2], offset,
                                 y0, y1, y2, s0, s1, s2));
    _mm256_storeu_si256((__m256i *)(void *)(out[2] + offset),
        ntt_acc4_madd_block_avx2(ahat[2][0], ahat[2][1], ahat[2][2], offset,
                                 y0, y1, y2, s0, s1, s2));
    _mm256_storeu_si256((__m256i *)(void *)(outv + offset),
        ntt_acc4_madd_block_avx2(that[0], that[1], that[2], offset,
                                 y0, y1, y2, s0, s1, s2));
  }
}
#endif
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
#if defined(__clang__)
#define MLKEM_NTT_HEAD_MINSIZE __attribute__((minsize))
#define MLKEM_NTT_HEAD_NOINLINE MLKEM_NOINLINE
#else
#define MLKEM_NTT_HEAD_MINSIZE
#define MLKEM_NTT_HEAD_NOINLINE
#endif
static MLKEM_NTT_HEAD_NOINLINE MLKEM_NTT_HEAD_MINSIZE void
ntt_before_final_l1_avx512(poly256 f) {
  /* Keep six levels lazy, then restore [0,Q) for the unsigned final l1. */
  ntt_head_mont_lazy_raw_avx512(f);
#if defined(__clang__)
  ntt_tail_before_l1_mont_lazy_raw_avx512(f);
#else
  ntt_tail_before_l1_mont_lazy_raw_avx2(f);
#endif
  ntt_canonicalize_signed_avx512(f);
}
#undef MLKEM_NTT_HEAD_MINSIZE
#undef MLKEM_NTT_HEAD_NOINLINE

#if defined(__GNUC__)
/* Exact from -6*(Q-1)*(Q/2) through 6*(Q-1)^2. */
static MLKEM_ALWAYS_INLINE __m512i
ntt_acc4_madd_reduce_i32x16(__m512i x) {
  const __m512i reciprocal = _mm512_set1_epi32(20159);
  const __m512i q = _mm512_set1_epi32(Q);
  const __m512i q_minus_1 = _mm512_set1_epi32(Q - 1);
  __m512i quot = _mm512_srai_epi32(
      _mm512_mullo_epi32(_mm512_srai_epi32(x, 10), reciprocal), 16);
  __m512i reduced = _mm512_sub_epi32(x, _mm512_mullo_epi32(quot, q));
  reduced = _mm512_add_epi32(
      reduced, _mm512_and_si512(_mm512_srai_epi32(reduced, 31), q));
  __mmask16 ge_q = _mm512_cmpgt_epi32_mask(reduced, q_minus_1);
  return _mm512_mask_sub_epi32(reduced, ge_q, reduced, q);
}

/* Congruent lazy output is in [-440,4570] over the full K=3 bound. */
static MLKEM_ALWAYS_INLINE __m512i
ntt_acc4_madd_reduce_lazy_i32x16(__m512i x) {
  const __m512i reciprocal = _mm512_set1_epi32(20159);
  const __m512i q = _mm512_set1_epi32(Q);
  __m512i quot = _mm512_srai_epi32(
      _mm512_mullo_epi32(_mm512_srai_epi32(x, 10), reciprocal), 16);
  return _mm512_sub_epi32(x, _mm512_mullo_epi32(quot, q));
}

static MLKEM_ALWAYS_INLINE void
ntt_full_mont_lazy_raw_avx512(poly256 f) {
  ntt_head_mont_lazy_raw_avx512(f);
  ntt_tail_mont_lazy_raw_avx512(f);
}

#if defined(__clang__)
static MLKEM_NOINLINE __attribute__((minsize)) void
ntt3_full_mont_lazy_raw_shared_clang_avx512(poly256 f[K]) {
  /* Share one tail body while amortizing the boundary over three transforms. */
#pragma clang loop unroll(disable)
  for (int i = 0; i < K; i++) {
    ntt_head_mont_lazy_raw_avx512(f[i]);
    ntt_tail_mont_lazy_raw_avx512_impl(f[i], 1);
  }
}

static MLKEM_NOINLINE __attribute__((minsize)) void
keygen_ntt6_mixed_shared_clang_avx512(poly256 shat[K], poly256 ehat[K]) {
  for (int row = 0; row < K; row++) {
    ntt_head_mont_lazy_raw_avx512(shat[row]);
    ntt_head_mont_lazy_raw_avx512(ehat[row]);
    ntt_tail_mont_lazy_raw_avx512_pair(shat[row], ehat[row]);
    ntt_canonicalize_signed_avx512(ehat[row]);
  }
}
#endif

/* The proved full-lazy range reduces to [0,Q]; only Q needs correction. */
static MLKEM_ALWAYS_INLINE __m512i ntt_canonicalize_lazy_block32_avx512(
    const poly256 f, int offset) {
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i q_minus_1 = _mm512_set1_epi16(Q - 1);
  __m512i v = ntt_barrett_reduce_i16x32_avx512(
      _mm512_loadu_si512((const void *)(f + offset)));
  __mmask32 ge_q = _mm512_cmpgt_epi16_mask(v, q_minus_1);
  return _mm512_mask_sub_epi16(v, ge_q, v, q);
}

/* Clang can retain redundant zero Q under the proved K=3 dot bound. */
static MLKEM_ALWAYS_INLINE __m512i
ntt_acc4_reduce_lazy_block32_avx512(const poly256 f, int offset) {
#if defined(__clang__)
  return ntt_barrett_reduce_i16x32_avx512(
      _mm512_loadu_si512((const void *)(f + offset)));
#else
  return ntt_canonicalize_lazy_block32_avx512(f, offset);
#endif
}

/* Preweight each common canonical odd lane once for all dot products. */
static MLKEM_ALWAYS_INLINE __m512i ntt_acc4_asym_c0_factor_avx512(
    __m512i y, __m512i y_odd, __m512i gamma_hi) {
  __m512i weighted =
      ntt_acc4_madd_reduce_i32x16(_mm512_madd_epi16(y_odd, gamma_hi));
  return _mm512_mask_mov_epi16(
      y, (__mmask32)0xaaaaaaaau, _mm512_slli_epi32(weighted, 16));
}

#if defined(__clang__)
/* Clang stores one value from each adjacent x,-x factor pair. */
static MLKEM_ALWAYS_INLINE __m512i
ntt_gamma_mont_expand16_clang_avx512(const int16_t factor[64], int pair) {
  const __m128i values = _mm_loadu_si128(
      (const __m128i *)(const void *)(factor + (pair >> 1)));
  const __m128i neg = _mm_sub_epi16(_mm_setzero_si128(), values);
  __m256i expanded = _mm256_castsi128_si256(
      _mm_unpacklo_epi16(values, neg));
  expanded = _mm256_inserti128_si256(
      expanded, _mm_unpackhi_epi16(values, neg), 1);
  return _mm512_slli_epi32(_mm512_cvtepu16_epi32(expanded), 16);
}

/* Keep the normal residue while allowing a centered Montgomery output. */
static MLKEM_ALWAYS_INLINE __m512i
ntt_acc4_asym_c0_factor_mont_clang_avx512(
    __m512i y, __m512i gamma_lo, __m512i gamma_hi) {
  __m512i weighted =
      ntt_mont_mul_precomp_i16x32_avx512(y, gamma_lo, gamma_hi);
  return _mm512_mask_mov_epi16(
      y, (__mmask32)0xaaaaaaaau, weighted);
}

/* Share each precomputed gamma vector across the three keygen factors. */
static MLKEM_ALWAYS_INLINE void
ntt_acc4_asym_c0_factors3_mont_clang_avx512(
    __m512i y0, __m512i y1, __m512i y2, int pair,
    __m512i *y0_c0, __m512i *y1_c0, __m512i *y2_c0) {
  __m512i gamma_lo = ntt_gamma_mont_expand16_clang_avx512(
      GAMMA_MONT_LO_CLANG_AVX512, pair);
  __m512i gamma_hi = ntt_gamma_mont_expand16_clang_avx512(
      GAMMA_MONT_HI_CLANG_AVX512_COMPACT, pair);
  *y0_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
      y0, gamma_lo, gamma_hi);
  *y1_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
      y1, gamma_lo, gamma_hi);
  *y2_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
      y2, gamma_lo, gamma_hi);
}
#else
static MLKEM_ALWAYS_INLINE __m512i
ntt_acc4_asym_c0_factor_mont_gcc_avx512(
    __m512i y, __m512i gamma_lo, __m512i gamma_hi) {
  __m512i weighted =
      ntt_mont_mul_precomp_i16x32_avx512(y, gamma_lo, gamma_hi);
  return _mm512_mask_mov_epi16(
      y, (__mmask32)0xaaaaaaaau, weighted);
}

static MLKEM_ALWAYS_INLINE void
ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
    __m512i y0, __m512i y1, __m512i y2, int pair,
    __m512i *y0_c0, __m512i *y1_c0, __m512i *y2_c0) {
  __m512i gamma_hi = _mm512_slli_epi32(
      _mm512_cvtepu16_epi32(_mm256_loadu_si256(
          (const __m256i *)(const void *)(
              GAMMA_MONT_HI_GCC_AVX512 + pair))),
      16);
  /* QINV recovers gamma_lo because Q * QINV == 1 mod 2^16. */
  const __m512i qinv = _mm512_set1_epi16((int16_t)-3327);
  __m512i gamma_lo = _mm512_mullo_epi16(gamma_hi, qinv);
  *y0_c0 = ntt_acc4_asym_c0_factor_mont_gcc_avx512(
      y0, gamma_lo, gamma_hi);
  *y1_c0 = ntt_acc4_asym_c0_factor_mont_gcc_avx512(
      y1, gamma_lo, gamma_hi);
  *y2_c0 = ntt_acc4_asym_c0_factor_mont_gcc_avx512(
      y2, gamma_lo, gamma_hi);
}
#endif

static MLKEM_ALWAYS_INLINE void ntt_acc4_asym_madd_block_avx512(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m512i y0_c0, __m512i y1_c0, __m512i y2_c0,
    __m512i y0_c1, __m512i y1_c1, __m512i y2_c1, poly256 out) {
  __m512i x = _mm512_loadu_si512((const void *)(a0 + offset));
  __m512i c0 = _mm512_madd_epi16(x, y0_c0);
  __m512i c1 = _mm512_madd_epi16(x, y0_c1);

  x = _mm512_loadu_si512((const void *)(a1 + offset));
  c0 = _mm512_add_epi32(c0, _mm512_madd_epi16(x, y1_c0));
  c1 = _mm512_add_epi32(c1, _mm512_madd_epi16(x, y1_c1));

  x = _mm512_loadu_si512((const void *)(a2 + offset));
  c0 = _mm512_add_epi32(c0, _mm512_madd_epi16(x, y2_c0));
  c1 = _mm512_add_epi32(c1, _mm512_madd_epi16(x, y2_c1));

  c0 = ntt_acc4_madd_reduce_i32x16(c0);
  c1 = ntt_acc4_madd_reduce_i32x16(c1);
  __m256i c0_16 = _mm512_cvtusepi32_epi16(c0);
  __m256i c1_16 = _mm512_cvtusepi32_epi16(c1);
  __m256i lo = _mm256_unpacklo_epi16(c0_16, c1_16);
  __m256i hi = _mm256_unpackhi_epi16(c0_16, c1_16);
  __m512i packed = _mm512_inserti64x4(
      _mm512_castsi256_si512(lo), hi, 1);
  const __m512i order = _mm512_setr_epi64(0, 1, 4, 5, 2, 3, 6, 7);
  packed = _mm512_permutexvar_epi64(order, packed);
  _mm512_storeu_si512((void *)(out + offset), packed);
}

/* Return one canonical accumulation tile without materializing it. */
static MLKEM_ALWAYS_INLINE __m512i ntt_acc4_asym_madd_value_avx512(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m512i y0_c0, __m512i y1_c0, __m512i y2_c0,
    __m512i y0_c1, __m512i y1_c1, __m512i y2_c1) {
  __m512i x = _mm512_loadu_si512((const void *)(a0 + offset));
  __m512i c0 = _mm512_madd_epi16(x, y0_c0);
  __m512i c1 = _mm512_madd_epi16(x, y0_c1);

  x = _mm512_loadu_si512((const void *)(a1 + offset));
  c0 = _mm512_add_epi32(c0, _mm512_madd_epi16(x, y1_c0));
  c1 = _mm512_add_epi32(c1, _mm512_madd_epi16(x, y1_c1));

  x = _mm512_loadu_si512((const void *)(a2 + offset));
  c0 = _mm512_add_epi32(c0, _mm512_madd_epi16(x, y2_c0));
  c1 = _mm512_add_epi32(c1, _mm512_madd_epi16(x, y2_c1));

  c0 = ntt_acc4_madd_reduce_i32x16(c0);
  c1 = ntt_acc4_madd_reduce_i32x16(c1);
  __m256i c0_16 = _mm512_cvtusepi32_epi16(c0);
  __m256i c1_16 = _mm512_cvtusepi32_epi16(c1);
  __m256i lo = _mm256_unpacklo_epi16(c0_16, c1_16);
  __m256i hi = _mm256_unpackhi_epi16(c0_16, c1_16);
  __m512i packed = _mm512_inserti64x4(
      _mm512_castsi256_si512(lo), hi, 1);
  const __m512i order = _mm512_setr_epi64(0, 1, 4, 5, 2, 3, 6, 7);
  return _mm512_permutexvar_epi64(order, packed);
}

#if defined(__AVX512VNNI__) || defined(__clang__)
/* Keep the proven K=3 dot products exact while delaying canonicalization. */
static MLKEM_ALWAYS_INLINE __m512i ntt_acc4_dot_lazy_i32x16_avx512(
    __m512i accum, __m512i x, __m512i y) {
#if defined(__clang__) && defined(__AVX512VNNI__)
  /* Clang can split the intrinsic here; retain the single VNNI instruction. */
  __asm__("vpdpwssd %2, %1, %0" : "+v"(accum) : "v"(x), "v"(y));
  return accum;
#elif defined(__AVX512VNNI__)
  return _mm512_dpwssd_epi32(accum, x, y);
#else
  return _mm512_add_epi32(accum, _mm512_madd_epi16(x, y));
#endif
}

static MLKEM_ALWAYS_INLINE void ntt_acc4_asym_lazy_block_avx512(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m512i y0_c0, __m512i y1_c0, __m512i y2_c0,
    __m512i y0_c1, __m512i y1_c1, __m512i y2_c1, poly256 out) {
  __m512i c0 = _mm512_setzero_si512();
  __m512i c1 = _mm512_setzero_si512();
  __m512i x = _mm512_loadu_si512((const void *)(a0 + offset));
  c0 = ntt_acc4_dot_lazy_i32x16_avx512(c0, x, y0_c0);
  c1 = ntt_acc4_dot_lazy_i32x16_avx512(c1, x, y0_c1);

  x = _mm512_loadu_si512((const void *)(a1 + offset));
  c0 = ntt_acc4_dot_lazy_i32x16_avx512(c0, x, y1_c0);
  c1 = ntt_acc4_dot_lazy_i32x16_avx512(c1, x, y1_c1);

  x = _mm512_loadu_si512((const void *)(a2 + offset));
  c0 = ntt_acc4_dot_lazy_i32x16_avx512(c0, x, y2_c0);
  c1 = ntt_acc4_dot_lazy_i32x16_avx512(c1, x, y2_c1);

  c0 = ntt_acc4_madd_reduce_lazy_i32x16(c0);
  c1 = ntt_acc4_madd_reduce_lazy_i32x16(c1);
  __m256i c0_16 = _mm512_cvtepi32_epi16(c0);
  __m256i c1_16 = _mm512_cvtepi32_epi16(c1);
  __m256i lo = _mm256_unpacklo_epi16(c0_16, c1_16);
  __m256i hi = _mm256_unpackhi_epi16(c0_16, c1_16);
  __m512i packed = _mm512_inserti64x4(
      _mm512_castsi256_si512(lo), hi, 1);
  const __m512i order = _mm512_setr_epi64(0, 1, 4, 5, 2, 3, 6, 7);
  packed = _mm512_permutexvar_epi64(order, packed);
  _mm512_storeu_si512((void *)(out + offset), packed);
}
#endif

/*
 * Seed row 0 with VPMADDWD, then fold rows 1-2 with exact VNNI dots.
 * The proved K=3 interval stays within signed 32-bit accumulation.
 */
static MLKEM_ALWAYS_INLINE __m512i ntt_acc4_asym_keygen_value_avx512(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m512i y0_c0, __m512i y1_c0, __m512i y2_c0,
    __m512i y0_c1, __m512i y1_c1, __m512i y2_c1) {
#if defined(__AVX512VNNI__)
  __m512i x = _mm512_loadu_si512((const void *)(a0 + offset));
  __m512i c0 = _mm512_madd_epi16(x, y0_c0);
  __m512i c1 = _mm512_madd_epi16(x, y0_c1);

  x = _mm512_loadu_si512((const void *)(a1 + offset));
  c0 = ntt_acc4_dot_lazy_i32x16_avx512(c0, x, y1_c0);
  c1 = ntt_acc4_dot_lazy_i32x16_avx512(c1, x, y1_c1);

  x = _mm512_loadu_si512((const void *)(a2 + offset));
  c0 = ntt_acc4_dot_lazy_i32x16_avx512(c0, x, y2_c0);
  c1 = ntt_acc4_dot_lazy_i32x16_avx512(c1, x, y2_c1);

  c0 = ntt_acc4_madd_reduce_i32x16(c0);
  c1 = ntt_acc4_madd_reduce_i32x16(c1);
  __m256i c0_16 = _mm512_cvtusepi32_epi16(c0);
  __m256i c1_16 = _mm512_cvtusepi32_epi16(c1);
  __m256i lo = _mm256_unpacklo_epi16(c0_16, c1_16);
  __m256i hi = _mm256_unpackhi_epi16(c0_16, c1_16);
  __m512i packed = _mm512_inserti64x4(
      _mm512_castsi256_si512(lo), hi, 1);
  const __m512i order = _mm512_setr_epi64(0, 1, 4, 5, 2, 3, 6, 7);
  return _mm512_permutexvar_epi64(order, packed);
#else
  return ntt_acc4_asym_madd_value_avx512(
      a0, a1, a2, offset,
      y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1);
#endif
}

static MLKEM_ALWAYS_INLINE void ntt_acc4_asym_keygen_block_avx512(
    const poly256 a0, const poly256 a1, const poly256 a2, int offset,
    __m512i y0_c0, __m512i y1_c0, __m512i y2_c0,
    __m512i y0_c1, __m512i y1_c1, __m512i y2_c1, poly256 out) {
#if defined(__AVX512VNNI__)
  __m512i packed = ntt_acc4_asym_keygen_value_avx512(
      a0, a1, a2, offset,
      y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1);
  _mm512_storeu_si512((void *)(out + offset), packed);
#else
  ntt_acc4_asym_madd_block_avx512(
      a0, a1, a2, offset,
      y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out);
#endif
}

static MLKEM_ALWAYS_INLINE void
ntt3_mul_acc4_fused_final_madd512_avx512(
    const poly256 ahat[K][K], const poly256 that[K], poly256 b[K],
    poly256 out[K], poly256 outv) {
#if defined(__clang__) || defined(__AVX512VNNI__)
  const __m512i even_mask = _mm512_set1_epi32(0xffff);
#endif

  ntt_full_mont_lazy_raw_avx512(b[0]);
  ntt_full_mont_lazy_raw_avx512(b[1]);
  ntt_full_mont_lazy_raw_avx512(b[2]);

  for (int offset = 0, pair = 0; offset < N;
       offset += 32, pair += 16) {
    __m512i y0 = ntt_canonicalize_lazy_block32_avx512(
        b[0], offset);
    __m512i y1 = ntt_canonicalize_lazy_block32_avx512(
        b[1], offset);
    __m512i y2 = ntt_canonicalize_lazy_block32_avx512(
        b[2], offset);
#if defined(__clang__) || defined(__AVX512VNNI__)
    __m512i y0_odd = _mm512_andnot_si512(even_mask, y0);
    __m512i y1_odd = _mm512_andnot_si512(even_mask, y1);
    __m512i y2_odd = _mm512_andnot_si512(even_mask, y2);
    __m512i gamma = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(const void *)(GAMMA + pair)));
    __m512i gamma_hi = _mm512_slli_epi32(gamma, 16);
    __m512i y0_c0 =
        ntt_acc4_asym_c0_factor_avx512(y0, y0_odd, gamma_hi);
    __m512i y1_c0 =
        ntt_acc4_asym_c0_factor_avx512(y1, y1_odd, gamma_hi);
    __m512i y2_c0 =
        ntt_acc4_asym_c0_factor_avx512(y2, y2_odd, gamma_hi);
#else
    __m512i y0_c0;
    __m512i y1_c0;
    __m512i y2_c0;
    ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#endif
    __m512i y0_c1 = _mm512_rol_epi32(y0, 16);
    __m512i y1_c1 = _mm512_rol_epi32(y1, 16);
    __m512i y2_c1 = _mm512_rol_epi32(y2, 16);

    ntt_acc4_asym_madd_block_avx512(
        ahat[0][0], ahat[0][1], ahat[0][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[0]);
    ntt_acc4_asym_madd_block_avx512(
        ahat[1][0], ahat[1][1], ahat[1][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[1]);
    ntt_acc4_asym_madd_block_avx512(
        ahat[2][0], ahat[2][1], ahat[2][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[2]);
    ntt_acc4_asym_madd_block_avx512(
        that[0], that[1], that[2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, outv);
  }
}

#if defined(__clang__)
/* Isolate Clang's ZMM kernel from prepared-encryption instruction footprint. */
static MLKEM_NOINLINE void
ntt3_mul_acc4_fused_final_madd512_clang_avx512(
    const poly256 ahat[K][K], const poly256 that[K], poly256 b[K],
    poly256 out[K], poly256 outv) {
  ntt3_mul_acc4_fused_final_madd512_avx512(
      ahat, that, b, out, outv);
}
#endif

#if defined(__AVX512VNNI__) || defined(__clang__)
static MLKEM_ALWAYS_INLINE void
ntt3_mul_acc4_fused_final_lazy512_avx512(
    const poly256 ahat[K][K], const poly256 that[K], poly256 b[K],
    poly256 out[K], poly256 outv) {
#if defined(__clang__)
  ntt3_full_mont_lazy_raw_shared_clang_avx512(b);
#else
  ntt_full_mont_lazy_raw_avx512(b[0]);
  ntt_full_mont_lazy_raw_avx512(b[1]);
  ntt_full_mont_lazy_raw_avx512(b[2]);
#endif

  for (int offset = 0, pair = 0; offset < N;
       offset += 32, pair += 16) {
    __m512i y0 = ntt_acc4_reduce_lazy_block32_avx512(
        b[0], offset);
    __m512i y1 = ntt_acc4_reduce_lazy_block32_avx512(
        b[1], offset);
    __m512i y2 = ntt_acc4_reduce_lazy_block32_avx512(
        b[2], offset);
#if defined(__clang__)
    __m512i gamma_lo = ntt_gamma_mont_expand16_clang_avx512(
        GAMMA_MONT_LO_CLANG_AVX512, pair);
    __m512i gamma_hi = ntt_gamma_mont_expand16_clang_avx512(
        GAMMA_MONT_HI_CLANG_AVX512_COMPACT, pair);
    __m512i y0_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
        y0, gamma_lo, gamma_hi);
    __m512i y1_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
        y1, gamma_lo, gamma_hi);
    __m512i y2_c0 = ntt_acc4_asym_c0_factor_mont_clang_avx512(
        y2, gamma_lo, gamma_hi);
#else
    __m512i y0_c0;
    __m512i y1_c0;
    __m512i y2_c0;
    ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#endif
    __m512i y0_c1 = _mm512_rol_epi32(y0, 16);
    __m512i y1_c1 = _mm512_rol_epi32(y1, 16);
    __m512i y2_c1 = _mm512_rol_epi32(y2, 16);

    ntt_acc4_asym_lazy_block_avx512(
        ahat[0][0], ahat[0][1], ahat[0][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[0]);
    ntt_acc4_asym_lazy_block_avx512(
        ahat[1][0], ahat[1][1], ahat[1][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[1]);
    ntt_acc4_asym_lazy_block_avx512(
        ahat[2][0], ahat[2][1], ahat[2][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[2]);
    ntt_acc4_asym_lazy_block_avx512(
        that[0], that[1], that[2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, outv);
  }
}
#endif

#if defined(__clang__)
/* Keep Clang's lazy accumulator kernel out of the prepared-encryption caller. */
static MLKEM_NOINLINE void
ntt3_mul_acc4_fused_final_lazy512_clang_avx512(
    const poly256 ahat[K][K], const poly256 that[K], poly256 b[K],
    poly256 out[K], poly256 outv) {
  ntt3_mul_acc4_fused_final_lazy512_avx512(
      ahat, that, b, out, outv);
}
#endif

/* Reuse gamma-weighted secret factors across all A^T columns. */
static MLKEM_ALWAYS_INLINE void
ntt_mul_acc3_cols3_asym_madd512_avx512(
    const poly256 ahat[K][K], const poly256 b[K], poly256 out[K]) {
  for (int offset = 0, pair = 0; offset < N; offset += 32, pair += 16) {
    __m512i y0 =
        _mm512_loadu_si512((const void *)(b[0] + offset));
    __m512i y1 =
        _mm512_loadu_si512((const void *)(b[1] + offset));
    __m512i y2 =
        _mm512_loadu_si512((const void *)(b[2] + offset));
    __m512i y0_c0, y1_c0, y2_c0;
#if defined(__clang__)
    ntt_acc4_asym_c0_factors3_mont_clang_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#else
    ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#endif
    __m512i y0_c1 = _mm512_rol_epi32(y0, 16);
    __m512i y1_c1 = _mm512_rol_epi32(y1, 16);
    __m512i y2_c1 = _mm512_rol_epi32(y2, 16);

    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][0], ahat[1][0], ahat[2][0], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[0]);
    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][1], ahat[1][1], ahat[2][1], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[1]);
    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][2], ahat[1][2], ahat[2][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[2]);
  }
}

/* Final l1 is canonical [0,Q), so d12 packing needs no range mask. */
static MLKEM_ALWAYS_INLINE void
byte_encode_d12_i16x16_register_avx512(__m256i v, uint8_t *out) {
  const __m256i pack = _mm256_set1_epi32((4096 << 16) | 1);
  const __m256i shuf = _mm256_setr_epi8(
      0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1,
      0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);
  __m256i bytes = _mm256_shuffle_epi8(_mm256_madd_epi16(v, pack), shuf);
  __m128i lo = _mm256_castsi256_si128(bytes);
  __m128i hi = _mm256_extracti128_si256(bytes, 1);
  _mm_storel_epi64((__m128i *)(void *)out, lo);
  _mm_storeu_si32((void *)(out + 8), _mm_srli_si128(lo, 8));
  _mm_storel_epi64((__m128i *)(void *)(out + 12), hi);
  _mm_storeu_si32((void *)(out + 20), _mm_srli_si128(hi, 8));
}

static MLKEM_ALWAYS_INLINE __m512i ntt_add_canonical_i16x32_avx512(
    __m512i a, __m512i b) {
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i q_minus_1 = _mm512_set1_epi16(Q - 1);
  __m512i sum = _mm512_add_epi16(a, b);
  __mmask32 ge_q = _mm512_cmpgt_epi16_mask(sum, q_minus_1);
  return _mm512_mask_sub_epi16(sum, ge_q, sum, q);
}

static MLKEM_ALWAYS_INLINE void
byte_encode_d12_i16x32_register_avx512(__m512i v, uint8_t *out) {
  byte_encode_d12_i16x16_register_avx512(
      _mm512_castsi512_si256(v), out);
  byte_encode_d12_i16x16_register_avx512(
      _mm512_extracti64x4_epi64(v, 1), out + 24);
}

/* Finalize shat once and feed both the column products and d12 output. */
static MLKEM_ALWAYS_INLINE void
ntt_mul_acc3_cols3_fused_final_encode_madd512_avx512(
    const poly256 ahat[K][K], const poly256 b[K], poly256 out[K],
    uint8_t encoded_b[K * 384]) {
  for (int offset = 0, pair = 0; offset < N;
       offset += 32, pair += 16) {
    __m512i y0 = ntt_canonicalize_lazy_block32_avx512(
        b[0], offset);
    __m512i y1 = ntt_canonicalize_lazy_block32_avx512(
        b[1], offset);
    __m512i y2 = ntt_canonicalize_lazy_block32_avx512(
        b[2], offset);
    size_t encoded_offset = (size_t)offset * 3 / 2;
    byte_encode_d12_i16x16_register_avx512(
        _mm512_castsi512_si256(y0), encoded_b + encoded_offset);
    byte_encode_d12_i16x16_register_avx512(
        _mm512_extracti64x4_epi64(y0, 1), encoded_b + encoded_offset + 24);
    byte_encode_d12_i16x16_register_avx512(
        _mm512_castsi512_si256(y1), encoded_b + 384 + encoded_offset);
    byte_encode_d12_i16x16_register_avx512(
        _mm512_extracti64x4_epi64(y1, 1),
        encoded_b + 384 + encoded_offset + 24);
    byte_encode_d12_i16x16_register_avx512(
        _mm512_castsi512_si256(y2), encoded_b + 768 + encoded_offset);
    byte_encode_d12_i16x16_register_avx512(
        _mm512_extracti64x4_epi64(y2, 1),
        encoded_b + 768 + encoded_offset + 24);

    __m512i y0_c0, y1_c0, y2_c0;
#if defined(__clang__)
    ntt_acc4_asym_c0_factors3_mont_clang_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#else
    ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#endif
    __m512i y0_c1 = _mm512_rol_epi32(y0, 16);
    __m512i y1_c1 = _mm512_rol_epi32(y1, 16);
    __m512i y2_c1 = _mm512_rol_epi32(y2, 16);

    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][0], ahat[1][0], ahat[2][0], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[0]);
    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][1], ahat[1][1], ahat[2][1], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[1]);
    ntt_acc4_asym_keygen_block_avx512(
        ahat[0][2], ahat[1][2], ahat[2][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1, out[2]);
  }
}

/* Keep both keygen encodings and the final public coefficients in-register. */
static MLKEM_ALWAYS_INLINE void
ntt_mul_acc3_cols3_fused_final_encode_add_madd512_avx512(
    const poly256 ahat[K][K], const poly256 b[K], const poly256 ehat[K],
    poly256 out[K], uint8_t encoded_b[K * 384],
    uint8_t encoded_out[K * 384]) {
  for (int offset = 0, pair = 0; offset < N;
       offset += 32, pair += 16) {
    __m512i y0 = ntt_canonicalize_lazy_block32_avx512(
        b[0], offset);
    __m512i y1 = ntt_canonicalize_lazy_block32_avx512(
        b[1], offset);
    __m512i y2 = ntt_canonicalize_lazy_block32_avx512(
        b[2], offset);
    size_t encoded_offset = (size_t)offset * 3 / 2;
    byte_encode_d12_i16x32_register_avx512(
        y0, encoded_b + encoded_offset);
    byte_encode_d12_i16x32_register_avx512(
        y1, encoded_b + 384 + encoded_offset);
    byte_encode_d12_i16x32_register_avx512(
        y2, encoded_b + 768 + encoded_offset);

    __m512i y0_c0, y1_c0, y2_c0;
#if defined(__clang__)
    ntt_acc4_asym_c0_factors3_mont_clang_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#else
    ntt_acc4_asym_c0_factors3_mont_gcc_avx512(
        y0, y1, y2, pair, &y0_c0, &y1_c0, &y2_c0);
#endif
    __m512i y0_c1 = _mm512_rol_epi32(y0, 16);
    __m512i y1_c1 = _mm512_rol_epi32(y1, 16);
    __m512i y2_c1 = _mm512_rol_epi32(y2, 16);

    __m512i c0 = ntt_acc4_asym_keygen_value_avx512(
        ahat[0][0], ahat[1][0], ahat[2][0], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1);
    __m512i c1 = ntt_acc4_asym_keygen_value_avx512(
        ahat[0][1], ahat[1][1], ahat[2][1], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1);
    __m512i c2 = ntt_acc4_asym_keygen_value_avx512(
        ahat[0][2], ahat[1][2], ahat[2][2], offset,
        y0_c0, y1_c0, y2_c0, y0_c1, y1_c1, y2_c1);

    c0 = ntt_add_canonical_i16x32_avx512(
        c0, _mm512_loadu_si512((const void *)(ehat[0] + offset)));
    c1 = ntt_add_canonical_i16x32_avx512(
        c1, _mm512_loadu_si512((const void *)(ehat[1] + offset)));
    c2 = ntt_add_canonical_i16x32_avx512(
        c2, _mm512_loadu_si512((const void *)(ehat[2] + offset)));
    _mm512_storeu_si512((void *)(out[0] + offset), c0);
    _mm512_storeu_si512((void *)(out[1] + offset), c1);
    _mm512_storeu_si512((void *)(out[2] + offset), c2);
    byte_encode_d12_i16x32_register_avx512(
        c0, encoded_out + encoded_offset);
    byte_encode_d12_i16x32_register_avx512(
        c1, encoded_out + 384 + encoded_offset);
    byte_encode_d12_i16x32_register_avx512(
        c2, encoded_out + 768 + encoded_offset);
  }
}

#endif

static inline void ntt_mul_acc3_pair_values(
    const poly256 a0, uint32_t y00, uint32_t y01, const poly256 a1,
    uint32_t y10, uint32_t y11, const poly256 a2, uint32_t y20,
    uint32_t y21, int pair_idx, poly256 out) {
  int idx0 = 2 * pair_idx, idx1 = idx0 + 1;
  uint32_t x00 = (uint16_t)a0[idx0], x01 = (uint16_t)a0[idx1];
  uint32_t x10 = (uint16_t)a1[idx0], x11 = (uint16_t)a1[idx1];
  uint32_t x20 = (uint16_t)a2[idx0], x21 = (uint16_t)a2[idx1];
  uint32_t g = GAMMA[pair_idx];
  uint32_t c0_lo = x00 * y00 + x10 * y10 + x20 * y20;
  uint32_t c0_hi = x01 * y01 + x11 * y11 + x21 * y21;
  uint32_t c0 = c0_lo + (c0_hi % Q) * g;
  uint32_t c1 = x00 * y01 + x01 * y00 + x10 * y11 + x11 * y10 +
                x20 * y21 + x21 * y20;
  out[idx0] = (int16_t)(c0 % Q);
  out[idx1] = (int16_t)(c1 % Q);
}

static inline void ntt_final_l1_pair_values(poly256 f, int start,
                                            uint16_t zeta, uint32_t out[4]) {
  uint32_t t0 = mod_q_reduce_ntt_u32(
      (uint32_t)zeta * (uint32_t)(uint16_t)f[start + 2]);
  uint32_t t1 = mod_q_reduce_ntt_u32(
      (uint32_t)zeta * (uint32_t)(uint16_t)f[start + 3]);
  int16_t a0 = f[start + 0];
  int16_t a1 = f[start + 1];
  out[0] = (uint16_t)mod_q_add_i16(a0, (int16_t)t0);
  out[1] = (uint16_t)mod_q_add_i16(a1, (int16_t)t1);
  out[2] = (uint16_t)mod_q_sub_i16(a0, (int16_t)t0);
  out[3] = (uint16_t)mod_q_sub_i16(a1, (int16_t)t1);
}

#if defined(__FILC__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
/* Final NTT level (length 2) over 16 coefficients at a time:
   y = [a0+t0, a1+t1, a0-t0, a1-t1] per group of four with one zeta per group,
   matching ntt_final_l1_pair_values() exactly. */
static void ntt_final_l1_avx512(poly256 f) {
  const __m512i idx_a = _mm512_setr_epi32(0, 1, 0, 1, 4, 5, 4, 5,
                                          8, 9, 8, 9, 12, 13, 12, 13);
  const __m512i idx_t = _mm512_setr_epi32(2, 3, 2, 3, 6, 7, 6, 7,
                                          10, 11, 10, 11, 14, 15, 14, 15);
  const __mmask16 diff_mask = (__mmask16)0xcccc;
  int k = 64;
  for (int offset = 0; offset < N; offset += 16) {
    __m512i zeta = _mm512_setr_epi32(0, 0, ZETA[k + 0], ZETA[k + 0],
                                     0, 0, ZETA[k + 1], ZETA[k + 1],
                                     0, 0, ZETA[k + 2], ZETA[k + 2],
                                     0, 0, ZETA[k + 3], ZETA[k + 3]);
    k += 4;
    __m512i v = _mm512_cvtepu16_epi32(
        _mm256_loadu_si256((const __m256i *)(const void *)(f + offset)));
    __m512i t = mod_q_reduce_ntt_u32x16(_mm512_mullo_epi32(v, zeta));
    __m512i a = _mm512_permutexvar_epi32(idx_a, v);
    __m512i u = _mm512_permutexvar_epi32(idx_t, t);
    __m512i r = _mm512_mask_blend_epi32(diff_mask, mod_q_add_i32x16(a, u),
                                        mod_q_sub_i32x16(a, u));
    _mm256_storeu_si256((__m256i *)(void *)(f + offset),
                        _mm512_cvtusepi32_epi16(r));
  }
}
#endif

static void ntt3_mul_acc3_fused_final_avx512(
    const poly256 a0, poly256 b0, const poly256 a1, poly256 b1,
    const poly256 a2, poly256 b2, poly256 out) {
  ntt_before_final_l1_avx512(b0);
  ntt_before_final_l1_avx512(b1);
  ntt_before_final_l1_avx512(b2);

#if defined(__FILC__) && defined(__AVX512F__) && defined(__AVX512BW__)
  /* Fil-C charges a check per memory access, so the scalar per-pair helpers
     below cost it an order of magnitude more than the vectorized form. */
  ntt_final_l1_avx512(b0);
  ntt_final_l1_avx512(b1);
  ntt_final_l1_avx512(b2);
  ntt_mul_acc3_gamma_avx2(a0, b0, a1, b1, a2, b2, out);
#else
  int pair_idx = 0;
  for (int start = 0, k = 64; start < N; start += 4, k++, pair_idx += 2) {
    uint16_t zeta = ZETA[k];
    uint32_t y0[4], y1[4], y2[4];
    ntt_final_l1_pair_values(b0, start, zeta, y0);
    ntt_final_l1_pair_values(b1, start, zeta, y1);
    ntt_final_l1_pair_values(b2, start, zeta, y2);
    ntt_mul_acc3_pair_values(a0, y0[0], y0[1], a1, y1[0], y1[1], a2,
                             y2[0], y2[1], pair_idx, out);
    ntt_mul_acc3_pair_values(a0, y0[2], y0[3], a1, y1[2], y1[3], a2,
                             y2[2], y2[3], pair_idx + 1, out);
  }
#endif
}

static void ntt3_mul_acc4_fused_final_avx512(
    const poly256 a00, const poly256 a01, const poly256 a02,
    const poly256 a10, const poly256 a11, const poly256 a12,
    const poly256 a20, const poly256 a21, const poly256 a22,
    const poly256 a30, const poly256 a31, const poly256 a32,
    poly256 b0, poly256 b1, poly256 b2,
    poly256 out0, poly256 out1, poly256 out2, poly256 out3) {
  ntt_before_final_l1_avx512(b0);
  ntt_before_final_l1_avx512(b1);
  ntt_before_final_l1_avx512(b2);

  int pair_idx = 0;
  for (int start = 0, k = 64; start < N; start += 4, k++, pair_idx += 2) {
    uint16_t zeta = ZETA[k];
    uint32_t y0[4], y1[4], y2[4];
    ntt_final_l1_pair_values(b0, start, zeta, y0);
    ntt_final_l1_pair_values(b1, start, zeta, y1);
    ntt_final_l1_pair_values(b2, start, zeta, y2);
    ntt_mul_acc3_pair_values(a00, y0[0], y0[1], a01, y1[0], y1[1],
                             a02, y2[0], y2[1], pair_idx, out0);
    ntt_mul_acc3_pair_values(a10, y0[0], y0[1], a11, y1[0], y1[1],
                             a12, y2[0], y2[1], pair_idx, out1);
    ntt_mul_acc3_pair_values(a20, y0[0], y0[1], a21, y1[0], y1[1],
                             a22, y2[0], y2[1], pair_idx, out2);
    ntt_mul_acc3_pair_values(a30, y0[0], y0[1], a31, y1[0], y1[1],
                             a32, y2[0], y2[1], pair_idx, out3);
    ntt_mul_acc3_pair_values(a00, y0[2], y0[3], a01, y1[2], y1[3],
                             a02, y2[2], y2[3], pair_idx + 1, out0);
    ntt_mul_acc3_pair_values(a10, y0[2], y0[3], a11, y1[2], y1[3],
                             a12, y2[2], y2[3], pair_idx + 1, out1);
    ntt_mul_acc3_pair_values(a20, y0[2], y0[3], a21, y1[2], y1[3],
                             a22, y2[2], y2[3], pair_idx + 1, out2);
    ntt_mul_acc3_pair_values(a30, y0[2], y0[3], a31, y1[2], y1[3],
                             a32, y2[2], y2[3], pair_idx + 1, out3);
  }
}
#endif

static void ntt_mul_acc3_factored_gamma(const poly256 a0, const poly256 b0,
                                        const poly256 a1, const poly256 b1,
                                        const poly256 a2, const poly256 b2,
                                        poly256 out) {
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
  ntt_mul_acc3_gamma_avx2(a0, b0, a1, b1, a2, b2, out);
  return;
#elif defined(MLKEM_HAVE_NEON)
  ntt_mul_acc3_neon(a0, b0, a1, b1, a2, b2, out);
  return;
#endif
  for (int i = 0; i < 128; i++) {
    int idx0 = 2 * i, idx1 = idx0 + 1;
    uint32_t x00 = (uint16_t)a0[idx0], x01 = (uint16_t)a0[idx1];
    uint32_t y00 = (uint16_t)b0[idx0], y01 = (uint16_t)b0[idx1];
    uint32_t x10 = (uint16_t)a1[idx0], x11 = (uint16_t)a1[idx1];
    uint32_t y10 = (uint16_t)b1[idx0], y11 = (uint16_t)b1[idx1];
    uint32_t x20 = (uint16_t)a2[idx0], x21 = (uint16_t)a2[idx1];
    uint32_t y20 = (uint16_t)b2[idx0], y21 = (uint16_t)b2[idx1];
    uint32_t g = GAMMA[i];
    uint32_t c0_lo = x00 * y00 + x10 * y10 + x20 * y20;
    uint32_t c0_hi = x01 * y01 + x11 * y11 + x21 * y21;
    uint32_t c0 = c0_lo + mod_q_reduce_u32_recip(c0_hi) * g;
    uint32_t c1 = x00 * y01 + x01 * y00 + x10 * y11 + x11 * y10 +
                  x20 * y21 + x21 * y20;
    out[idx0] = (int16_t)mod_q_reduce_u32_recip(c0);
    out[idx1] = (int16_t)mod_q_reduce_u32_recip(c1);
  }
}

/**
 * =============================================================================
 * 4) Helpers for sampling polynomials (sample_poly_cbd, sample_ntt, etc.)
 * =============================================================================
 */
static void mlkem_prf(int eta, const uint8_t *data, size_t dlen, uint8_t b,
                      uint8_t *out) {
  /* hash = shake256( data||b ) => 64*eta */
  if (dlen == 32) {
    shake256_32_suffix1(data, b, out, 64 * eta);
    return;
  }

  uint8_t inbuf[256];
  /* dlen <= 32 typically, but let's be safe. */
  if (dlen > 255) dlen = 255;
  memcpy(inbuf, data, dlen);
  inbuf[dlen] = b;
  pq_shake256(out, 64 * eta, inbuf, dlen + 1);
  MLKEM_WIPE(inbuf);
}

static inline uint32_t load32_le(const uint8_t *x) {
  return ((uint32_t)x[0]) | ((uint32_t)x[1] << 8) | ((uint32_t)x[2] << 16) |
         ((uint32_t)x[3] << 24);
}

#if defined(__AVX2__)
static inline __m256i cbd_eta2_canonicalize_i8x16(__m128i v8) {
  __m256i v = _mm256_cvtepi8_epi16(v8);
  __m256i neg = _mm256_cmpgt_epi16(_mm256_setzero_si256(), v);
  return _mm256_add_epi16(v, _mm256_and_si256(neg, MLKEM_AVX2_SET1_Q_I16()));
}

static inline void sample_poly_cbd_eta2_bytes_avx2(const uint8_t *data,
                                                   poly256 out) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  for (int i = 0; i < N / 32; i++) {
    __m128i bytes = _mm_loadu_si128((const __m128i *)(data + 16 * i));
    __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
    __m128i hi8 = _mm_shuffle_epi8(lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
    __m256i lo = cbd_eta2_canonicalize_i8x16(lo8);
    __m256i hi = cbd_eta2_canonicalize_i8x16(hi8);
    __m256i a = _mm256_unpacklo_epi16(lo, hi);
    __m256i b = _mm256_unpackhi_epi16(lo, hi);
    _mm256_storeu_si256((__m256i *)(out + 32 * i),
                        _mm256_permute2x128_si256(a, b, 0x20));
    _mm256_storeu_si256((__m256i *)(out + 32 * i + 16),
                        _mm256_permute2x128_si256(a, b, 0x31));
  }
}

static inline void sample_poly_cbd_eta2_store2_avx2(__m128i bytes,
                                                    int16_t *out0,
                                                    int16_t *out1) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  __m256i lo = cbd_eta2_canonicalize_i8x16(lo8);
  __m256i hi = cbd_eta2_canonicalize_i8x16(hi8);
  __m256i a = _mm256_unpacklo_epi16(lo, hi);
  __m256i b = _mm256_unpackhi_epi16(lo, hi);
  _mm256_storeu_si256((__m256i *)out0,
                      _mm256_permute2x128_si256(a, b, 0x20));
  _mm256_storeu_si256((__m256i *)out1,
                      _mm256_permute2x128_si256(a, b, 0x31));
}

static inline void sample_poly_cbd_eta2_store2_signed_avx2(
    __m128i bytes, int16_t *out0, int16_t *out1) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  __m256i lo = _mm256_cvtepi8_epi16(lo8);
  __m256i hi = _mm256_cvtepi8_epi16(hi8);
  __m256i a = _mm256_unpacklo_epi16(lo, hi);
  __m256i b = _mm256_unpackhi_epi16(lo, hi);
  _mm256_storeu_si256((__m256i *)out0,
                      _mm256_permute2x128_si256(a, b, 0x20));
  _mm256_storeu_si256((__m256i *)out1,
                      _mm256_permute2x128_si256(a, b, 0x31));
}

static inline void sample_poly_cbd_eta2_store1_avx2(__m128i bytes,
                                                    int16_t *out) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  __m128i coeffs = _mm_unpacklo_epi8(lo8, hi8);
  _mm256_storeu_si256((__m256i *)out,
                      cbd_eta2_canonicalize_i8x16(coeffs));
}

static inline void sample_poly_cbd_eta2_store1_signed_avx2(
    __m128i bytes, int16_t *out) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  __m128i coeffs = _mm_unpacklo_epi8(lo8, hi8);
  _mm256_storeu_si256((__m256i *)out, _mm256_cvtepi8_epi16(coeffs));
}

#if defined(__AVX512F__) && defined(__AVX512BW__)
static inline void sample_poly_cbd_eta2_store1_i8_avx2(
    __m128i bytes, int8_t *out) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  _mm_storeu_si128((__m128i *)(void *)out,
                   _mm_unpacklo_epi8(lo8, hi8));
}

static inline void sample_poly_cbd_eta2_store2_i8_avx2(
    __m128i bytes, int8_t *out0, int8_t *out1) {
  const __m128i lut = _mm_setr_epi8(0, 1, 1, 2, -1, 0, 0, 1,
                                   -1, 0, 0, 1, -2, -1, -1, 0);
  const __m128i mask = _mm_set1_epi8(0x0f);
  __m128i lo8 = _mm_shuffle_epi8(lut, _mm_and_si128(bytes, mask));
  __m128i hi8 = _mm_shuffle_epi8(
      lut, _mm_and_si128(_mm_srli_epi16(bytes, 4), mask));
  _mm_storeu_si128((__m128i *)(void *)out0,
                   _mm_unpacklo_epi8(lo8, hi8));
  _mm_storeu_si128((__m128i *)(void *)out1,
                   _mm_unpackhi_epi8(lo8, hi8));
}
#endif
static void sample_poly_cbd_eta2x4_state_avx2(const __m256i st[25],
                                              poly256 out0, poly256 out1,
                                              poly256 out2, poly256 out3) {
  /* A null fourth output turns the x4 permutation into an x3 decoder. */
  if (out3 == NULL) {
    for (int i = 0; i < 16; i++) {
      sample_poly_cbd_eta2_store2_avx2(
          _mm256_castsi256_si128(st[i]), out0 + 16 * i, out1 + 16 * i);
      sample_poly_cbd_eta2_store1_avx2(
          _mm256_extracti128_si256(st[i], 1), out2 + 16 * i);
    }
    return;
  }
  for (int i = 0; i < 16; i++) {
    __m128i lo = _mm256_castsi256_si128(st[i]);
    __m128i hi = _mm256_extracti128_si256(st[i], 1);
    sample_poly_cbd_eta2_store2_avx2(lo, out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store2_avx2(hi, out2 + 16 * i, out3 + 16 * i);
  }
}

#if defined(__AVX512F__)
#if defined(__clang__) && defined(__AVX512BW__) && defined(__AVX512DQ__)
static MLKEM_ALWAYS_INLINE void
cbd_eta2_decode4_i8_clang_avx512(__m256i bytes, __m256i *values01,
                                 __m256i *values23);

static MLKEM_ALWAYS_INLINE void
cbd_eta2_store2_signed_i8x32_clang_avx512(__m256i values8, int16_t *out0,
                                          int16_t *out1) {
  __m512i values = _mm512_cvtepi8_epi16(values8);
  _mm256_storeu_si256((__m256i *)(void *)out0,
                      _mm512_castsi512_si256(values));
  _mm256_storeu_si256((__m256i *)(void *)out1,
                      _mm512_extracti64x4_epi64(values, 1));
}
#endif

static void sample_poly_cbd_eta2x6_signed_state_avx512(
    const __m512i st[25], poly256 out0, poly256 out1, poly256 out2,
    poly256 out3, poly256 out4, poly256 out5) {
  /* Keygen feeds all six centered outputs directly to signed-lazy NTTs. */
#if defined(__clang__) && defined(__AVX512BW__) && defined(__AVX512DQ__)
  /* Eight-way unrolling bloats Clang's already large keygen caller. */
#pragma clang loop unroll_count(4)
#endif
#if defined(__clang__) && defined(__AVX512BW__) && defined(__AVX512DQ__)
  for (int i = 0; i < 16; i++) {
    __m256i values01, values23, values45, values67;
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_castsi512_si256(st[i]), &values01, &values23);
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_extracti64x4_epi64(st[i], 1), &values45, &values67);
    cbd_eta2_store2_signed_i8x32_clang_avx512(
        values01, out0 + 16 * i, out1 + 16 * i);
    cbd_eta2_store2_signed_i8x32_clang_avx512(
        values23, out2 + 16 * i, out3 + 16 * i);
    cbd_eta2_store2_signed_i8x32_clang_avx512(
        values45, out4 + 16 * i, out5 + 16 * i);
  }
#else
  for (int i = 0; i < 16; i++) {
    uint64_t words[8];
    _mm512_storeu_si512((__m512i *)words, st[i]);
    sample_poly_cbd_eta2_store2_signed_avx2(
        _mm_loadu_si128((const __m128i *)&words[0]),
        out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store2_signed_avx2(
        _mm_loadu_si128((const __m128i *)&words[2]),
        out2 + 16 * i, out3 + 16 * i);
    sample_poly_cbd_eta2_store2_signed_avx2(
        _mm_loadu_si128((const __m128i *)&words[4]),
        out4 + 16 * i, out5 + 16 * i);
  }
#endif
}

#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512BW__) && defined(__AVX512DQ__)
static MLKEM_ALWAYS_INLINE __m512i
cbd_eta2_canonicalize_i8x32_clang_avx512(__m256i values8) {
  __m512i values = _mm512_cvtepi8_epi16(values8);
  return _mm512_mask_add_epi16(
      values, _mm512_movepi16_mask(values), values, _mm512_set1_epi16(Q));
}

static MLKEM_ALWAYS_INLINE void
cbd_eta2_store2_i8x32_clang_avx512(__m256i values8, int16_t *out0,
                                   int16_t *out1) {
  __m512i values = cbd_eta2_canonicalize_i8x32_clang_avx512(values8);
  _mm256_storeu_si256((__m256i *)(void *)out0,
                      _mm512_castsi512_si256(values));
  _mm256_storeu_si256((__m256i *)(void *)out1,
                      _mm512_extracti64x4_epi64(values, 1));
}

/* Decode four lane-local ETA2 streams before widening their coefficients. */
static MLKEM_ALWAYS_INLINE void
cbd_eta2_decode4_i8_clang_avx512(__m256i bytes, __m256i *values01,
                                 __m256i *values23) {
  const __m256i lut = _mm256_setr_epi8(
      0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0,
      0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0);
  const __m256i mask = _mm256_set1_epi8(0x0f);
  __m256i lo = _mm256_shuffle_epi8(lut, _mm256_and_si256(bytes, mask));
  __m256i hi = _mm256_shuffle_epi8(
      lut, _mm256_and_si256(_mm256_srli_epi16(bytes, 4), mask));
  __m256i even = _mm256_unpacklo_epi8(lo, hi);
  __m256i odd = _mm256_unpackhi_epi8(lo, hi);
  *values01 = _mm256_permute2x128_si256(even, odd, 0x20);
  *values23 = _mm256_permute2x128_si256(even, odd, 0x31);
}
#endif

static void sample_poly_cbd_eta2x7_state_avx512(const __m512i st[16],
                                                poly256 out0, poly256 out1,
                                                poly256 out2, poly256 out3,
                                                poly256 out4, poly256 out5,
                                                poly256 out6) {
#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512BW__) && defined(__AVX512DQ__)
#pragma clang loop unroll_count(4)
#endif
  for (int i = 0; i < 16; i++) {
#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512BW__) && defined(__AVX512DQ__)
    __m256i values01, values23, values45, values67;
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_castsi512_si256(st[i]), &values01, &values23);
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_extracti64x4_epi64(st[i], 1), &values45, &values67);
    cbd_eta2_store2_i8x32_clang_avx512(
        values01, out0 + 16 * i, out1 + 16 * i);
    cbd_eta2_store2_i8x32_clang_avx512(
        values23, out2 + 16 * i, out3 + 16 * i);
    cbd_eta2_store2_i8x32_clang_avx512(
        values45, out4 + 16 * i, out5 + 16 * i);
    _mm256_storeu_si256(
        (__m256i *)(void *)(out6 + 16 * i),
        cbd_eta2_canonicalize_i8x16(_mm256_castsi256_si128(values67)));
#else
    uint64_t words[8];
    _mm512_storeu_si512((__m512i *)words, st[i]);
    sample_poly_cbd_eta2_store2_avx2(
        _mm_loadu_si128((const __m128i *)&words[0]),
        out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store2_avx2(
        _mm_loadu_si128((const __m128i *)&words[2]),
        out2 + 16 * i, out3 + 16 * i);
    sample_poly_cbd_eta2_store2_avx2(
        _mm_loadu_si128((const __m128i *)&words[4]),
        out4 + 16 * i, out5 + 16 * i);
    sample_poly_cbd_eta2_store1_avx2(
        _mm_loadl_epi64((const __m128i *)&words[6]), out6 + 16 * i);
#endif
  }
}
#endif

#if defined(__AVX512BW__)
static void sample_poly_cbd_eta2x3x4_i8_state_avx512(
    const __m512i st[16], poly256 out0, poly256 out1, poly256 out2,
    int8_t out3[N], int8_t out4[N], int8_t out5[N], int8_t out6[N]) {
#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512BW__) && defined(__AVX512DQ__)
#pragma clang loop unroll_count(4)
#endif
  for (int i = 0; i < 16; i++) {
#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512BW__) && defined(__AVX512DQ__)
    __m256i values01, values23, values45, values67;
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_castsi512_si256(st[i]), &values01, &values23);
    cbd_eta2_decode4_i8_clang_avx512(
        _mm512_extracti64x4_epi64(st[i], 1), &values45, &values67);
    cbd_eta2_store2_i8x32_clang_avx512(
        values01, out0 + 16 * i, out1 + 16 * i);
    _mm256_storeu_si256(
        (__m256i *)(void *)(out2 + 16 * i),
        cbd_eta2_canonicalize_i8x16(_mm256_castsi256_si128(values23)));
    _mm_storeu_si128((__m128i *)(void *)(out3 + 16 * i),
                     _mm256_extracti128_si256(values23, 1));
    _mm_storeu_si128((__m128i *)(void *)(out4 + 16 * i),
                     _mm256_castsi256_si128(values45));
    _mm_storeu_si128((__m128i *)(void *)(out5 + 16 * i),
                     _mm256_extracti128_si256(values45, 1));
    _mm_storeu_si128((__m128i *)(void *)(out6 + 16 * i),
                     _mm256_castsi256_si128(values67));
#else
    uint64_t words[8];
    _mm512_storeu_si512((void *)words, st[i]);
#if defined(__GNUC__) && !defined(__clang__)
    sample_poly_cbd_eta2_store2_signed_avx2(
        _mm_loadu_si128((const __m128i *)(const void *)&words[0]),
        out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store1_signed_avx2(
        _mm_loadl_epi64((const __m128i *)(const void *)&words[2]),
        out2 + 16 * i);
#else
    sample_poly_cbd_eta2_store2_avx2(
        _mm_loadu_si128((const __m128i *)(const void *)&words[0]),
        out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store1_avx2(
        _mm_loadl_epi64((const __m128i *)(const void *)&words[2]),
        out2 + 16 * i);
#endif
    sample_poly_cbd_eta2_store2_i8_avx2(
        _mm_loadu_si128((const __m128i *)(const void *)&words[3]),
        out3 + 16 * i, out4 + 16 * i);
    sample_poly_cbd_eta2_store2_i8_avx2(
        _mm_loadu_si128((const __m128i *)(const void *)&words[5]),
        out5 + 16 * i, out6 + 16 * i);
#endif
  }
}
#endif
#endif

static inline void sample_poly_cbd_eta2_bytes(const uint8_t *data,
                                                poly256 out) {
#if defined(__AVX2__)
  sample_poly_cbd_eta2_bytes_avx2(data, out);
  return;
#elif defined(MLKEM_HAVE_NEON)
  /* Two eta=2 differences per byte, in low then high nibble order. */
  for (int i = 0; i < N; i += 32) {
    uint8x16_t x = vld1q_u8(data + i / 2);
    int8x16_t lo = vreinterpretq_s8_u8(vsubq_u8(
        vcntq_u8(vandq_u8(x, vdupq_n_u8(0x03))),
        vcntq_u8(vandq_u8(x, vdupq_n_u8(0x0c)))));
    int8x16_t hi = vreinterpretq_s8_u8(vsubq_u8(
        vcntq_u8(vandq_u8(x, vdupq_n_u8(0x30))),
        vcntq_u8(vandq_u8(x, vdupq_n_u8(0xc0)))));
    int8x16x2_t pairs = vzipq_s8(lo, hi);
    for (int j = 0; j < 2; j++) {
      int8x16_t v = pairs.val[j];
      vst1q_s16(out + i + 16 * j, neon_canonical(vmovl_s8(vget_low_s8(v))));
      vst1q_s16(out + i + 16 * j + 8, neon_canonical(vmovl_high_s8(v)));
    }
  }
  return;
#endif
  for (int i = 0; i < N / 8; i++) {
    uint32_t t = load32_le(data + 4 * i);
    uint32_t d = t & 0x55555555u;
    d += (t >> 1) & 0x55555555u;
    for (int j = 0; j < 8; j++) {
      int a = (d >> (4 * j)) & 0x3;
      int b = (d >> (4 * j + 2)) & 0x3;
      int val = a - b;
      if (val < 0) val += Q;
      out[8 * i + j] = (int16_t)val;
    }
  }
}

#if defined(MLKEM_HAVE_ARM_SHA3)
/* SHAKE256(seed || nonce) for the two eta=2 noise polynomials at
 * position i. Both 128-byte outputs fit in the first 136-byte rate. */
static void sample_noise_pair_neon(const uint8_t seed[32], int i,
                                   poly256 first, poly256 second) {
  uint64x2_t st[25] = {0};
  for (int j = 0; j < 4; j++) st[j] = vdupq_n_u64(load64_le(seed + 8 * j));
  const uint64_t suffix[2] = {0x1f00u + i, 0x1f00u + i + K};
  st[4] = vld1q_u64(suffix);
  st[16] = vdupq_n_u64(UINT64_C(1) << 63);
  keccakf2_neon(st);
  uint64_t left[16], right[16];
  for (int j = 0; j < 16; j += 2) {
    vst1q_u64(left + j, vuzp1q_u64(st[j], st[j + 1]));
    vst1q_u64(right + j, vuzp2q_u64(st[j], st[j + 1]));
  }
  sample_poly_cbd_eta2_bytes((const uint8_t *)left, first);
  sample_poly_cbd_eta2_bytes((const uint8_t *)right, second);
  MLKEM_WIPE(st);
  MLKEM_WIPE(left);
  MLKEM_WIPE(right);
}
#endif

#if defined(__AVX2__)
#if defined(__AVX512F__)
static inline void mlkem_prf_cbd_eta2x8_init_32(const uint8_t seed[32],
                                                  const uint8_t nonce[8],
                                                  __m512i st[25]) {
  for (int i = 0; i < 25; i++) {
    st[i] = _mm512_setzero_si512();
  }
  st[0] = _mm512_set1_epi64((long long)load64_le(seed + 0));
  st[1] = _mm512_set1_epi64((long long)load64_le(seed + 8));
  st[2] = _mm512_set1_epi64((long long)load64_le(seed + 16));
  st[3] = _mm512_set1_epi64((long long)load64_le(seed + 24));
  st[4] = _mm512_set_epi64(
      (long long)((uint64_t)nonce[7] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[6] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[5] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[4] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
  st[16] = _mm512_set1_epi64((long long)(0x80ULL << 56));
}

static void mlkem_prf_cbd_eta2x6_32(const uint8_t seed[32],
                                    const uint8_t nonce[8],
                                    poly256 out0, poly256 out1,
                                    poly256 out2, poly256 out3,
                                    poly256 out4, poly256 out5) {
  __m512i st[25];
  mlkem_prf_cbd_eta2x8_init_32(seed, nonce, st);
  keccakf8(st);
  sample_poly_cbd_eta2x6_signed_state_avx512(st, out0, out1, out2, out3,
                                      out4, out5);
  MLKEM_WIPE(st);
}

static void mlkem_prf_cbd_eta2x7_32(const uint8_t seed[32],
                                    const uint8_t nonce[8],
                                    poly256 out0, poly256 out1,
                                    poly256 out2, poly256 out3,
                                    poly256 out4, poly256 out5,
                                    poly256 out6) {
#if defined(__clang__)
  __m512i st[16];
  keccakf8_sparse_eta2x7_32(seed, nonce, st);
#elif defined(__GNUC__)
  __m512i st[16];
  keccakf8_sparse_32(seed, nonce, NULL, st);
#else
  __m512i st[25];
  mlkem_prf_cbd_eta2x8_init_32(seed, nonce, st);
  keccakf8(st);
#endif
  sample_poly_cbd_eta2x7_state_avx512(st, out0, out1, out2, out3,
                                      out4, out5, out6);
  MLKEM_WIPE(st);
}

#if defined(__AVX512BW__)
static void mlkem_prf_cbd_eta2x3x4_i8_32(
    const uint8_t seed[32], const uint8_t nonce[8],
    poly256 out0, poly256 out1, poly256 out2,
    int8_t out3[N], int8_t out4[N], int8_t out5[N], int8_t out6[N]) {
#if defined(__clang__)
  __m512i st[16];
  keccakf8_sparse_eta2x7_32(seed, nonce, st);
#elif defined(__GNUC__)
  __m512i st[16];
  keccakf8_sparse_32(seed, nonce, NULL, st);
#else
  __m512i st[25];
  mlkem_prf_cbd_eta2x8_init_32(seed, nonce, st);
  keccakf8(st);
#endif
  sample_poly_cbd_eta2x3x4_i8_state_avx512(
      st, out0, out1, out2, out3, out4, out5, out6);
  MLKEM_WIPE(st);
}
#endif
#endif

static MLKEM_NOINLINE void mlkem_prf_cbd_eta2x4_32(const uint8_t seed[32],
                                    const uint8_t nonce[4],
                                    poly256 out0,
                                    poly256 out1,
                                    poly256 out2,
                                    poly256 out3) {
  __m256i st[25];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set1_epi64x((long long)load64_le(seed + 0));
  st[1] = _mm256_set1_epi64x((long long)load64_le(seed + 8));
  st[2] = _mm256_set1_epi64x((long long)load64_le(seed + 16));
  st[3] = _mm256_set1_epi64x((long long)load64_le(seed + 24));
  st[4] = _mm256_set_epi64x(
      (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
  st[16] = _mm256_set1_epi64x((long long)(0x80ULL << 56));

  keccakf4_mem(st);

  sample_poly_cbd_eta2x4_state_avx2(st, out0, out1, out2, out3);
  MLKEM_WIPE(st);
}


static MLKEM_NOINLINE void mlkem_prf_cbd_eta2x2_32(const uint8_t seed[32],
                                    const uint8_t nonce[4],
                                    poly256 out0,
                                    poly256 out1) {
  __m256i st[25];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set1_epi64x((long long)load64_le(seed + 0));
  st[1] = _mm256_set1_epi64x((long long)load64_le(seed + 8));
  st[2] = _mm256_set1_epi64x((long long)load64_le(seed + 16));
  st[3] = _mm256_set1_epi64x((long long)load64_le(seed + 24));
  st[4] = _mm256_set_epi64x(
      (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
  st[16] = _mm256_set1_epi64x((long long)(0x80ULL << 56));

  keccakf4(st);

  for (int i = 0; i < 16; i++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[i]),
                                     out0 + 16 * i, out1 + 16 * i);
  }
  MLKEM_WIPE(st);
}

static MLKEM_NOINLINE void mlkem_prf_cbd_eta2x3_32(const uint8_t seed[32],
                                    const uint8_t nonce[4],
                                    poly256 out0,
                                    poly256 out1,
                                    poly256 out2) {
  __m256i st[25];
#if defined(__AVX512F__)
  uint8_t stream[3][128];
#endif

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set1_epi64x((long long)load64_le(seed + 0));
  st[1] = _mm256_set1_epi64x((long long)load64_le(seed + 8));
  st[2] = _mm256_set1_epi64x((long long)load64_le(seed + 16));
  st[3] = _mm256_set1_epi64x((long long)load64_le(seed + 24));
  st[4] = _mm256_set_epi64x(
      (long long)((uint64_t)nonce[3] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[2] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[1] | (0x1FULL << 8)),
      (long long)((uint64_t)nonce[0] | (0x1FULL << 8)));
  st[16] = _mm256_set1_epi64x((long long)(0x80ULL << 56));

#if defined(__AVX512F__)
  keccakf4(st);
#else
  keccakf4_mem(st);
#endif

#if defined(__AVX512F__)
  for (int lane = 0; lane < 16; lane++) {
    uint64_t words[4];
    _mm256_storeu_si256((__m256i *)words, st[lane]);
    memcpy(stream[0] + (size_t)lane * 8, &words[0], 8);
    memcpy(stream[1] + (size_t)lane * 8, &words[1], 8);
    memcpy(stream[2] + (size_t)lane * 8, &words[2], 8);
  }

  sample_poly_cbd_eta2_bytes(stream[0], out0);
  sample_poly_cbd_eta2_bytes(stream[1], out1);
  sample_poly_cbd_eta2_bytes(stream[2], out2);
  MLKEM_WIPE(stream);
#else
  for (int i = 0; i < 16; i++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[i]),
                                     out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store1_avx2(_mm256_extracti128_si256(st[i], 1),
                                     out2 + 16 * i);
  }
#endif
  MLKEM_WIPE(st);
}

static void mlkem_keygen_prf_cbd_eta2_32(const uint8_t seed[32],
                                         poly256 s0,
                                         poly256 s1,
                                         poly256 s2,
                                         poly256 e0,
                                         poly256 e1,
                                         poly256 e2) {
#if defined(__AVX512F__)
  const uint8_t nonce[8] = {0, 1, 2, 3, 4, 5, 0, 0};
  mlkem_prf_cbd_eta2x6_32(seed, nonce, s0, s1, s2, e0, e1, e2);
#else
  const uint8_t n0[4] = {0, 1, 2, 3};
  const uint8_t n1[4] = {4, 5, 0, 0};
  mlkem_prf_cbd_eta2x4_32(seed, n0, s0, s1, s2, e0);
  mlkem_prf_cbd_eta2x2_32(seed, n1, e1, e2);
#endif
}

static void mlkem_encrypt_prf_cbd_eta2_32(const uint8_t seed[32],
                                          poly256 r0,
                                          poly256 r1,
                                          poly256 r2,
                                          poly256 e10,
                                          poly256 e11,
                                          poly256 e12,
                                          poly256 e2) {
#if defined(__AVX512F__)
  const uint8_t nonce[8] = {0, 1, 2, 3, 4, 5, 6, 0};
  mlkem_prf_cbd_eta2x7_32(seed, nonce, r0, r1, r2, e10, e11, e12, e2);
#else
  const uint8_t n0[4] = {0, 1, 2, 3};
  const uint8_t n1[4] = {4, 5, 6, 0};
  mlkem_prf_cbd_eta2x4_32(seed, n0, r0, r1, r2, e10);
  mlkem_prf_cbd_eta2x4_32(seed, n1, e11, e12, e2, NULL);
#endif
}

#endif

/* sample_poly_cbd */
static void sample_poly_cbd(int eta, const uint8_t *data, poly256 out) {
  if (eta == 2) {
    sample_poly_cbd_eta2_bytes(data, out);
    return;
  }

  /* data len=64*eta => 512*eta bits => 2*N*eta => exactly enough bits. */
  for (int i = 0; i < N; i++) {
    int x = 0, y = 0;
    for (int j = 0; j < eta; j++) {
      int bit_idx_x = (2 * i * eta) + j;
      int byte_x = (bit_idx_x >> 3);
      int off_x = (bit_idx_x & 7);
      int bit_x = (data[byte_x] >> off_x) & 1;
      x += bit_x;

      int bit_idx_y = (2 * i * eta + eta) + j;
      int byte_y = (bit_idx_y >> 3);
      int off_y = (bit_idx_y & 7);
      int bit_y = (data[byte_y] >> off_y) & 1;
      y += bit_y;
    }
    int val = x - y;
    val %= Q;
    if (val < 0) val += Q;
    out[i] = (int16_t)val;
  }
}

#if defined(__AVX2__)
static uint8_t sample_ntt_parse_idx_avx2[256][8];
static int sample_ntt_parse_idx_ready = 0; /* 0 = not started, 1 = initialising, 2 = ready */

static void sample_ntt_parse_init_avx2(void) {
  if (__atomic_load_n(&sample_ntt_parse_idx_ready, __ATOMIC_ACQUIRE) == 2) {
    return;
  }
  {
    int expected = 0;
    if (!__atomic_compare_exchange_n(&sample_ntt_parse_idx_ready, &expected, 1,
                                     0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      while (__atomic_load_n(&sample_ntt_parse_idx_ready, __ATOMIC_ACQUIRE) != 2) {
        /* another thread is filling the table */
      }
      return;
    }
  }
  for (int mask = 0; mask < 256; mask++) {
    int pos = 0;
    for (int lane = 0; lane < 8; lane++) {
      if ((mask >> lane) & 1) {
        sample_ntt_parse_idx_avx2[mask][pos++] = (uint8_t)(2 * lane);
      }
    }
    while (pos < 8) {
      sample_ntt_parse_idx_avx2[mask][pos++] = 0xffu;
    }
  }
  __atomic_store_n(&sample_ntt_parse_idx_ready, 2, __ATOMIC_RELEASE);
}

static inline __m256i sample_ntt_cmpgt_epi16_avx2(__m256i a, __m256i b) {
#if defined(__GNUC__) && !defined(__clang__) && defined(__AVX512F__)
  /* Avoid GCC lowering the AVX2 compare to min-plus-equality. */
  __m256i result;
  __asm__("vpcmpgtw {%2, %1, %0|%0, %1, %2}"
          : "=x"(result)
          : "x"(a), "x"(b));
  return result;
#else
  return _mm256_cmpgt_epi16(a, b);
#endif
}

#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
/* The AVX2 parser is called from several fixed matrix helpers. */
#define MLKEM_SAMPLE_NTT_PARSE_NOINLINE MLKEM_CLANG_AVX2_NOINLINE_MINSIZE
#elif defined(__clang__) && defined(__AVX512VBMI2__) && defined(__AVX512VL__)
/* Clang otherwise clones the shorter VBMI parser into every sampler. */
#define MLKEM_SAMPLE_NTT_PARSE_NOINLINE MLKEM_NOINLINE
#else
#define MLKEM_SAMPLE_NTT_PARSE_NOINLINE
#endif
#if defined(__clang__) && defined(__AVX512F__) && \
    defined(__AVX512VBMI2__) && defined(__AVX512VL__)
#define MLKEM_SAMPLE_NTT_PARSE_MINSIZE __attribute__((minsize))
#else
#define MLKEM_SAMPLE_NTT_PARSE_MINSIZE
#endif
static MLKEM_SAMPLE_NTT_PARSE_NOINLINE MLKEM_SAMPLE_NTT_PARSE_MINSIZE int
sample_ntt_parse_stream_avx2_ready(const uint8_t *stream, size_t stream_len,
                                  poly256 out, int count) {
  size_t pos = 0;
  const __m256i bound = MLKEM_AVX2_SET1_Q_I16();
#if !(defined(__AVX512VBMI2__) && defined(__AVX512VL__))
  const __m256i ones = _mm256_set1_epi8(1);
#endif
  const __m256i mask = _mm256_set1_epi16(0x0fff);
  const __m256i idx8 = _mm256_set_epi8(
      15, 14, 14, 13, 12, 11, 11, 10,
       9,  8,  8,  7,  6,  5,  5,  4,
      11, 10, 10,  9,  8,  7,  7,  6,
       5,  4,  4,  3,  2,  1,  1,  0);

#if defined(__AVX512VBMI2__) && defined(__AVX512VL__)
  const __m512i bound512 = _mm512_set1_epi16(Q);

#if defined(__AVX512VBMI__) && defined(__AVX512BW__)
  const __m512i mask512 = _mm512_set1_epi16(0x0fff);
  /* Expand each [a,b,c] group to [a,b,b,c] before 12-bit extraction. */
  const __m512i idx48 = _mm512_set_epi64(
      (long long)UINT64_C(0x2f2e2e2d2c2b2b2a),
      (long long)UINT64_C(0x2928282726252524),
      (long long)UINT64_C(0x23222221201f1f1e),
      (long long)UINT64_C(0x1d1c1c1b1a191918),
      (long long)UINT64_C(0x1716161514131312),
      (long long)UINT64_C(0x1110100f0e0d0d0c),
      (long long)UINT64_C(0x0b0a0a0908070706),
      (long long)UINT64_C(0x0504040302010100));

  while (count <= N - 32 && pos + 48 <= stream_len) {
    __m512i values = _mm512_maskz_loadu_epi8(
        (__mmask64)UINT64_C(0x0000ffffffffffff), stream + pos);
    values = _mm512_permutexvar_epi8(idx48, values);
    __m512i shifted = _mm512_srli_epi16(values, 4);
    values = _mm512_mask_mov_epi16(values, (__mmask32)0xaaaaaaaau,
                                   shifted);
    values = _mm512_and_si512(values, mask512);
    pos += 48;

    __mmask32 good =
        _mm512_cmp_epu16_mask(values, bound512, _MM_CMPINT_LT);
    __m512i packed = _mm512_maskz_compress_epi16(good, values);
    _mm512_storeu_si512((void *)(out + count), packed);
    count += __builtin_popcount(good);
  }
#else
  while (count <= N - 32 && pos + 56 <= stream_len) {
    __m256i f0 = _mm256_loadu_si256((const __m256i *)(stream + pos));
    __m256i f1 = _mm256_loadu_si256((const __m256i *)(stream + pos + 24));
    f0 = _mm256_permute4x64_epi64(f0, 0x94);
    f1 = _mm256_permute4x64_epi64(f1, 0x94);
    f0 = _mm256_shuffle_epi8(f0, idx8);
    f1 = _mm256_shuffle_epi8(f1, idx8);
    __m256i g0 = _mm256_srli_epi16(f0, 4);
    __m256i g1 = _mm256_srli_epi16(f1, 4);
    f0 = _mm256_and_si256(_mm256_blend_epi16(f0, g0, 0xaa), mask);
    f1 = _mm256_and_si256(_mm256_blend_epi16(f1, g1, 0xaa), mask);
    pos += 48;

    __m512i values = _mm512_castsi256_si512(f0);
    values = _mm512_inserti64x4(values, f1, 1);
    __mmask32 good =
        _mm512_cmp_epu16_mask(values, bound512, _MM_CMPINT_LT);
    __m512i packed = _mm512_maskz_compress_epi16(good, values);
    _mm512_storeu_si512((void *)(out + count), packed);
    count += __builtin_popcount(good);
  }

#endif

  while (count <= N - 8 && pos + 16 <= stream_len) {
    __m128i f = _mm_loadu_si128((const __m128i *)(stream + pos));
    f = _mm_shuffle_epi8(f, _mm256_castsi256_si128(idx8));
    __m128i t = _mm_srli_epi16(f, 4);
    f = _mm_and_si128(_mm_blend_epi16(f, t, 0xaa),
                      _mm256_castsi256_si128(mask));
    pos += 12;

    __mmask8 good = _mm_cmp_epu16_mask(
        f, _mm256_castsi256_si128(bound), _MM_CMPINT_LT);
    __m128i packed = _mm_maskz_compress_epi16(good, f);
    _mm_storeu_si128((__m128i *)(void *)(out + count), packed);
    count += __builtin_popcount((unsigned)good);
  }
#else
  size_t accepted = (size_t)count;
  while (accepted <= N - 32 && pos + 56 <= stream_len) {
    __m256i f0 = _mm256_loadu_si256((const __m256i *)(stream + pos));
    __m256i f1 = _mm256_loadu_si256((const __m256i *)(stream + pos + 24));
    f0 = _mm256_permute4x64_epi64(f0, 0x94);
    f1 = _mm256_permute4x64_epi64(f1, 0x94);
    f0 = _mm256_shuffle_epi8(f0, idx8);
    f1 = _mm256_shuffle_epi8(f1, idx8);
    __m256i g0 = _mm256_srli_epi16(f0, 4);
    __m256i g1 = _mm256_srli_epi16(f1, 4);
    f0 = _mm256_and_si256(_mm256_blend_epi16(f0, g0, 0xaa), mask);
    f1 = _mm256_and_si256(_mm256_blend_epi16(f1, g1, 0xaa), mask);
    pos += 48;

    g0 = sample_ntt_cmpgt_epi16_avx2(bound, f0);
    g1 = sample_ntt_cmpgt_epi16_avx2(bound, f1);
    uint32_t good =
        (uint32_t)_mm256_movemask_epi8(_mm256_packs_epi16(g0, g1));

    g0 = _mm256_castsi128_si256(_mm_loadl_epi64(
        (const __m128i *)sample_ntt_parse_idx_avx2[(good >> 0) & 0xff]));
    __m256i g2 = _mm256_castsi128_si256(_mm_loadl_epi64(
        (const __m128i *)sample_ntt_parse_idx_avx2[(good >> 8) & 0xff]));
    g0 = _mm256_inserti128_si256(
        g0, _mm_loadl_epi64((const __m128i *)sample_ntt_parse_idx_avx2
                                [(good >> 16) & 0xff]),
        1);
    g2 = _mm256_inserti128_si256(
        g2, _mm_loadl_epi64((const __m128i *)sample_ntt_parse_idx_avx2
                                [(good >> 24) & 0xff]),
        1);

    __m256i g1idx = _mm256_add_epi8(g0, ones);
    __m256i g3idx = _mm256_add_epi8(g2, ones);
    g0 = _mm256_unpacklo_epi8(g0, g1idx);
    g2 = _mm256_unpacklo_epi8(g2, g3idx);

    f0 = _mm256_shuffle_epi8(f0, g0);
    f1 = _mm256_shuffle_epi8(f1, g2);

    /* packs_epi16 orders the mask bytes as f0.low, f1.low, f0.high,
     * f1.high. Compute prefix lengths independently in stream order.
     * Overlapping stores may write at most 32 words including padding. */
    int16_t *dst = out + accepted;
    unsigned n0 = __builtin_popcount(good & 0x0000ffu);
    unsigned n1 = __builtin_popcount(good & 0xff00ffu);
    unsigned n2 = __builtin_popcount(good & 0xffffffu);
    _mm_storeu_si128((__m128i *)dst, _mm256_castsi256_si128(f0));
    _mm_storeu_si128((__m128i *)(dst + n0), _mm256_extracti128_si256(f0, 1));
    _mm_storeu_si128((__m128i *)(dst + n1), _mm256_castsi256_si128(f1));
    _mm_storeu_si128((__m128i *)(dst + n2), _mm256_extracti128_si256(f1, 1));
    accepted += __builtin_popcount(good);
  }

  while (accepted <= N - 8 && pos + 16 <= stream_len) {
    __m128i f = _mm_loadu_si128((const __m128i *)(stream + pos));
    f = _mm_shuffle_epi8(f, _mm256_castsi256_si128(idx8));
    __m128i t = _mm_srli_epi16(f, 4);
    f = _mm_and_si128(_mm_blend_epi16(f, t, 0xaa),
                      _mm256_castsi256_si128(mask));
    pos += 12;

    t = _mm_cmpgt_epi16(_mm256_castsi256_si128(bound), f);
    /* Pack each 0/-1 compare result to one byte before extracting its bit. */
    uint32_t good = (uint32_t)_mm_movemask_epi8(_mm_packs_epi16(t, t)) & 0xffu;
    __m128i pilo = _mm_loadl_epi64(
        (const __m128i *)sample_ntt_parse_idx_avx2[good]);
    __m128i pihi = _mm_add_epi8(pilo, _mm256_castsi256_si128(ones));
    pilo = _mm_unpacklo_epi8(pilo, pihi);
    f = _mm_shuffle_epi8(f, pilo);
    _mm_storeu_si128((__m128i *)(out + accepted), f);
    accepted += __builtin_popcount(good);
  }
  count = (int)accepted;
#endif

  const uint8_t *ip = stream + pos;
  int16_t *op = out + count;
  int16_t *const end = out + N;
  size_t remaining = stream_len - pos;
  while (remaining >= 3 && op < end) {
    uint8_t a = ip[0];
    uint8_t b = ip[1];
    uint8_t c = ip[2];
    int d1 = ((b & 0xF) << 8) | a;
    int d2 = (c << 4) | (b >> 4);
    if (d1 < Q) *op++ = (int16_t)d1;
    if (d2 < Q && op < end) *op++ = (int16_t)d2;
    ip += 3;
    remaining -= 3;
  }
  return (int)(op - out);
}
#undef MLKEM_SAMPLE_NTT_PARSE_MINSIZE
#undef MLKEM_SAMPLE_NTT_PARSE_NOINLINE

static int sample_ntt_parse_stream_avx2(const uint8_t *stream,
                                        size_t stream_len,
                                        poly256 out,
                                        int count) {
  sample_ntt_parse_init_avx2();
  return sample_ntt_parse_stream_avx2_ready(stream, stream_len, out, count);
}

#if defined(__clang__) && !defined(__AVX512F__)
/* Share the rare scalar continuation instead of cloning the AVX2 parser into
 * every matrix sampler. Callers have already consumed the first three rates. */
static MLKEM_NOINLINE __attribute__((minsize)) void
sample_ntt_scalar_refill_shared_clang_avx2(uint64_t st[25], poly256 out,
                                           int count) {
  while (count < N) {
    keccakf(st);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)(const void *)st, 21 * sizeof(uint64_t), out, count);
  }
}
#endif
#endif

#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
/* For each 8-bit acceptance mask, list the accepted byte pairs in input
 * order. Each expansion enumerates masks without and then with its lane.
 * Unused entries are zero and overwritten by the next store. */
#define MLKEM_MASK1(...) {__VA_ARGS__ 0}, {0x0100, __VA_ARGS__}
#define MLKEM_MASK2(...) MLKEM_MASK1(__VA_ARGS__), MLKEM_MASK1(0x0302, __VA_ARGS__)
#define MLKEM_MASK3(...) MLKEM_MASK2(__VA_ARGS__), MLKEM_MASK2(0x0504, __VA_ARGS__)
#define MLKEM_MASK4(...) MLKEM_MASK3(__VA_ARGS__), MLKEM_MASK3(0x0706, __VA_ARGS__)
#define MLKEM_MASK5(...) MLKEM_MASK4(__VA_ARGS__), MLKEM_MASK4(0x0908, __VA_ARGS__)
#define MLKEM_MASK6(...) MLKEM_MASK5(__VA_ARGS__), MLKEM_MASK5(0x0b0a, __VA_ARGS__)
#define MLKEM_MASK7(...) MLKEM_MASK6(__VA_ARGS__), MLKEM_MASK6(0x0d0c, __VA_ARGS__)
static const uint16_t sample_ntt_idx_neon[256][8] = {
    MLKEM_MASK7(), MLKEM_MASK7(0x0f0e,)
};
#undef MLKEM_MASK1
#undef MLKEM_MASK2
#undef MLKEM_MASK3
#undef MLKEM_MASK4
#undef MLKEM_MASK5
#undef MLKEM_MASK6
#undef MLKEM_MASK7

/* Low nibble = accepted count, high bits = acceptance mask. Since the
 * count cannot exceed eight, the high bits are unaffected by carries. */
static inline int16_t *sample_ntt_pack8_neon(int16_t *op, uint8x16_t bytes) {
  const int16x8_t shifts = {0, -4, 0, -4, 0, -4, 0, -4};
  const uint16x8_t bits = {17, 33, 65, 129, 257, 513, 1025, 2049};
  uint16x8_t x = vshlq_u16(vreinterpretq_u16_u8(bytes), shifts);
  x = vandq_u16(x, vdupq_n_u16(4095));
  uint16x8_t good = vcltq_u16(x, vdupq_n_u16(Q));
  unsigned info = vaddvq_u16(vandq_u16(good, bits));
  uint8x16_t idx = vreinterpretq_u8_u16(vld1q_u16(sample_ntt_idx_neon[info >> 4]));
  uint8x16_t packed = vqtbl1q_u8(vreinterpretq_u8_u16(x), idx);
  vst1q_s16(op, vreinterpretq_s16_u8(packed));
  return op + (info & 15);
}
#endif

static int sample_ntt_parse_stream(const uint8_t *stream,
                                   size_t stream_len,
                                   poly256 out,
                                   int count) {
#if defined(__AVX2__)
  return sample_ntt_parse_stream_avx2(stream, stream_len, out, count);
#endif
  const uint8_t *ip = stream;
  int16_t *op = out + count;
  int16_t *const end = out + N;
#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
  /* Two overlapping loads consume exactly 24 bytes, including the end
   * of a 168-byte SHAKE128 rate. Only public seed data drives shuffles
   * and output positions. Reserve a full store for each eight candidates. */
  const uint8x16_t first = {0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11};
  const uint8x16_t second = vaddq_u8(first, vdupq_n_u8(4));
  while (stream_len >= 24 && end - op >= 16) {
    uint8x16_t x = vqtbl1q_u8(vld1q_u8(ip), first);
    uint8x16_t y = vqtbl1q_u8(vld1q_u8(ip + 8), second);
    op = sample_ntt_pack8_neon(op, x);
    op = sample_ntt_pack8_neon(op, y);
    ip += 24;
    stream_len -= 24;
  }
  while (stream_len >= 16 && end - op >= 8) {
    op = sample_ntt_pack8_neon(op, vqtbl1q_u8(vld1q_u8(ip), first));
    ip += 12;
    stream_len -= 12;
  }
  while (stream_len >= 3 && end - op >= 2) {
    unsigned x = ip[0] | ((ip[1] & 15u) << 8);
    unsigned y = (ip[1] >> 4) | (ip[2] << 4);
    *op = (int16_t)x;
    op += x < Q;
    *op = (int16_t)y;
    op += y < Q;
    ip += 3;
    stream_len -= 3;
  }
#else
  while (stream_len >= 12 && (end - op) >= 8) {
    uint8_t a0 = ip[0], b0 = ip[1], c0 = ip[2];
    int d0 = ((b0 & 0xF) << 8) | a0;
    int d1 = (c0 << 4) | (b0 >> 4);
    if (d0 < Q) *op++ = (int16_t)d0;
    if (d1 < Q) *op++ = (int16_t)d1;

    uint8_t a1 = ip[3], b1 = ip[4], c1 = ip[5];
    int d2 = ((b1 & 0xF) << 8) | a1;
    int d3 = (c1 << 4) | (b1 >> 4);
    if (d2 < Q) *op++ = (int16_t)d2;
    if (d3 < Q) *op++ = (int16_t)d3;

    uint8_t a2 = ip[6], b2 = ip[7], c2 = ip[8];
    int d4 = ((b2 & 0xF) << 8) | a2;
    int d5 = (c2 << 4) | (b2 >> 4);
    if (d4 < Q) *op++ = (int16_t)d4;
    if (d5 < Q) *op++ = (int16_t)d5;

    uint8_t a3 = ip[9], b3 = ip[10], c3 = ip[11];
    int d6 = ((b3 & 0xF) << 8) | a3;
    int d7 = (c3 << 4) | (b3 >> 4);
    if (d6 < Q) *op++ = (int16_t)d6;
    if (d7 < Q) *op++ = (int16_t)d7;

    ip += 12;
    stream_len -= 12;
  }
  while (stream_len >= 6 && (end - op) >= 4) {
    uint8_t a0 = ip[0], b0 = ip[1], c0 = ip[2];
    int d0 = ((b0 & 0xF) << 8) | a0;
    int d1 = (c0 << 4) | (b0 >> 4);
    if (d0 < Q) *op++ = (int16_t)d0;
    if (d1 < Q) *op++ = (int16_t)d1;

    uint8_t a1 = ip[3], b1 = ip[4], c1 = ip[5];
    int d2 = ((b1 & 0xF) << 8) | a1;
    int d3 = (c1 << 4) | (b1 >> 4);
    if (d2 < Q) *op++ = (int16_t)d2;
    if (d3 < Q) *op++ = (int16_t)d3;
    ip += 6;
    stream_len -= 6;
  }
#endif
  while (stream_len >= 3 && op < end) {
    uint8_t a = ip[0];
    uint8_t b = ip[1];
    uint8_t c = ip[2];
    int d1 = ((b & 0xF) << 8) | a;
    int d2 = (c << 4) | (b >> 4);
    if (d1 < Q) *op++ = (int16_t)d1;
    if (d2 < Q && op < end) *op++ = (int16_t)d2;
    ip += 3;
    stream_len -= 3;
  }
  return (int)(op - out);
}

/* sample_ntt => SHAKE128 rejection sampling for one A-hat polynomial. */
static void sample_ntt(const uint8_t *seed, int i, int j, poly256 out) {
#if defined(__AVX2__) && !defined(__AVX512F__)
  uint64_t st[25] = {0};
  uint64_t stream[SAMPLE_NTT_STREAM_CHUNK / 8];
  st[0] = load64_le(seed + 0);
  st[1] = load64_le(seed + 8);
  st[2] = load64_le(seed + 16);
  st[3] = load64_le(seed + 24);
  st[4] = (uint64_t)(uint8_t)i | ((uint64_t)(uint8_t)j << 8) |
          (0x1FULL << 16);
  st[20] = 0x80ULL << 56;

  for (int block = 0; block < 3; block++) {
    keccakf(st);
    memcpy(stream + (size_t)block * 21, st, 21 * sizeof(uint64_t));
  }

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)(const void *)stream, sizeof(stream), out, 0);
#if defined(__clang__) && !defined(__AVX512F__)
  sample_ntt_scalar_refill_shared_clang_avx2(st, out, count);
#else
  while (count < N) {
    keccakf(st);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)(const void *)st, 168, out, count);
  }
#endif
#else
  keccak_ctx ctx;
  keccak_init(&ctx, 168);
  keccak_absorb_32_suffix2(&ctx, seed, (uint8_t)i, (uint8_t)j);
  keccak_finalize(&ctx, 0x1F);

  uint8_t stream[SAMPLE_NTT_STREAM_CHUNK];
  int count = 0;
  int first = 1;
  while (count < N) {
    size_t chunk = first ? sizeof(stream) : 168;
    if (chunk > sizeof(stream)) chunk = sizeof(stream);
    keccak_squeeze(&ctx, stream, chunk);
    count = sample_ntt_parse_stream(stream, chunk, out, count);
    first = 0;
  }
#endif
}

#if defined(__AVX2__)
static inline void sample_ntt4_store4x4(uint8_t *s0, uint8_t *s1,
                                         uint8_t *s2, uint8_t *s3,
                                         __m256i v0, __m256i v1,
                                         __m256i v2, __m256i v3) {
  __m256i t0 = _mm256_unpacklo_epi64(v0, v1);
  __m256i t1 = _mm256_unpackhi_epi64(v0, v1);
  __m256i t2 = _mm256_unpacklo_epi64(v2, v3);
  __m256i t3 = _mm256_unpackhi_epi64(v2, v3);
  if (s0 != NULL) {
    _mm256_storeu_si256((__m256i *)s0, _mm256_permute2x128_si256(t0, t2, 0x20));
  }
  _mm256_storeu_si256((__m256i *)s2, _mm256_permute2x128_si256(t0, t2, 0x31));
  _mm256_storeu_si256((__m256i *)s1, _mm256_permute2x128_si256(t1, t3, 0x20));
  _mm256_storeu_si256((__m256i *)s3, _mm256_permute2x128_si256(t1, t3, 0x31));
}

static inline void sample_ntt4_store_last(uint8_t *s0, uint8_t *s1,
                                          uint8_t *s2, uint8_t *s3,
                                          __m256i v) {
  __m128i lo = _mm256_castsi256_si128(v);
  __m128i hi = _mm256_extracti128_si256(v, 1);
  uint64_t w0 = (uint64_t)_mm_cvtsi128_si64(lo);
  uint64_t w1 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(lo, 8));
  uint64_t w2 = (uint64_t)_mm_cvtsi128_si64(hi);
  uint64_t w3 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(hi, 8));
  memcpy(s0 + 160, &w0, 8);
  memcpy(s1 + 160, &w1, 8);
  memcpy(s2 + 160, &w2, 8);
  memcpy(s3 + 160, &w3, 8);
}

static void sample_ntt4_store_rate(uint8_t *s0, uint8_t *s1,
                                   uint8_t *s2, uint8_t *s3,
                                   const __m256i st[25]) {
  for (int lane = 0; lane < 20; lane += 4) {
    size_t off = (size_t)lane * 8;
    sample_ntt4_store4x4(s0 + off, s1 + off, s2 + off, s3 + off,
                         st[lane], st[lane + 1], st[lane + 2],
                         st[lane + 3]);
  }

  uint64_t last[4];
  _mm256_storeu_si256((__m256i *)last, st[20]);
  memcpy(s0 + 160, &last[0], 8);
  memcpy(s1 + 160, &last[1], 8);
  memcpy(s2 + 160, &last[2], 8);
  memcpy(s3 + 160, &last[3], 8);
}

static void sample_ntt4_store_block(uint8_t stream[4][504], size_t off,
                                    const __m256i st[25]) {
  sample_ntt4_store_rate(stream[0] + off, stream[1] + off,
                         stream[2] + off, stream[3] + off, st);
}

static void sample_ntt4(const uint8_t *seed,
                        const uint8_t row[4],
                        const uint8_t col[4],
                        poly256 out0,
                        poly256 out1,
                        poly256 out2,
                        poly256 out3) {
  __m256i st[25];
  __m256i parity[5];
  /* Keep the x4 stream scratch off the stack; this file already uses global
     scratch/caches. */
  static MLKEM_SCRATCH uint8_t stream[4][504];
  int16_t *outs[4] = {out0, out1, out2, out3};

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set1_epi64x((long long)load64_le(seed + 0));
  st[1] = _mm256_set1_epi64x((long long)load64_le(seed + 8));
  st[2] = _mm256_set1_epi64x((long long)load64_le(seed + 16));
  st[3] = _mm256_set1_epi64x((long long)load64_le(seed + 24));
  st[4] = _mm256_set_epi64x(
      (long long)((uint64_t)row[3] | ((uint64_t)col[3] << 8) | (0x1FULL << 16)),
      (long long)((uint64_t)row[2] | ((uint64_t)col[2] << 8) | (0x1FULL << 16)),
      (long long)((uint64_t)row[1] | ((uint64_t)col[1] << 8) | (0x1FULL << 16)),
      (long long)((uint64_t)row[0] | ((uint64_t)col[0] << 8) | (0x1FULL << 16)));
  st[20] = _mm256_set1_epi64x((long long)(0x80ULL << 56));
  parity[0] = _mm256_xor_si256(st[0], st[20]);
  parity[1] = st[1];
  parity[2] = st[2];
  parity[3] = st[3];
  parity[4] = st[4];

  for (int block = 0; block < 3; block++) {
    keccakf4_mem_parity(st, parity);
    sample_ntt4_store_block(stream, (size_t)block * 168, st);
  }

  sample_ntt_parse_init_avx2();
  int count[4];
  int need_more = 0;
  for (int lane = 0; lane < 4; lane++) {
    count[lane] = sample_ntt_parse_stream_avx2_ready(
        stream[lane], sizeof(stream[lane]), outs[lane], 0);
    need_more |= count[lane] < N;
  }

  if (need_more) {
    uint64_t scalar_st[25];
    for (int lane = 0; lane < 4; lane++) {
      if (count[lane] >= N) continue;
      for (int word = 0; word < 25; word++) {
        uint64_t words[4];
        _mm256_storeu_si256((__m256i *)(void *)words, st[word]);
        scalar_st[word] = words[lane];
      }
#if defined(__clang__) && !defined(__AVX512F__)
      sample_ntt_scalar_refill_shared_clang_avx2(
          scalar_st, outs[lane], count[lane]);
#else
      while (count[lane] < N) {
        keccakf(scalar_st);
        count[lane] = sample_ntt_parse_stream_avx2_ready(
            (const uint8_t *)(const void *)scalar_st, 168, outs[lane],
            count[lane]);
      }
#endif
    }
  }
}

#if defined(__AVX512F__)
static inline __m256i sample_ntt8_hi256(__m512i x) {
#if defined(__AVX512DQ__)
  return _mm512_extracti64x4_epi64(x, 1);
#else
  return _mm512_castsi512_si256(_mm512_shuffle_i64x2(x, x, 0xee));
#endif
}

static void sample_ntt8_store_rate(uint8_t *s0, uint8_t *s1,
                                   uint8_t *s2, uint8_t *s3,
                                   uint8_t *s4, uint8_t *s5,
                                   uint8_t *s6, uint8_t *s7,
                                   const __m512i st[25]) {
  for (int lane = 0; lane < 20; lane += 4) {
    size_t off = (size_t)lane * 8;
    sample_ntt4_store4x4(s0 + off, s1 + off, s2 + off, s3 + off,
                         _mm512_castsi512_si256(st[lane]),
                         _mm512_castsi512_si256(st[lane + 1]),
                         _mm512_castsi512_si256(st[lane + 2]),
                         _mm512_castsi512_si256(st[lane + 3]));
    sample_ntt4_store4x4(s4 + off, s5 + off, s6 + off, s7 + off,
                         sample_ntt8_hi256(st[lane]),
                         sample_ntt8_hi256(st[lane + 1]),
                         sample_ntt8_hi256(st[lane + 2]),
                         sample_ntt8_hi256(st[lane + 3]));
  }

  sample_ntt4_store_last(s0, s1, s2, s3,
                         _mm512_castsi512_si256(st[20]));
  sample_ntt4_store_last(s4, s5, s6, s7, sample_ntt8_hi256(st[20]));
}

static void sample_ntt8_store_block(uint8_t stream[8][504], size_t off,
                                    const __m512i st[25]) {
  sample_ntt8_store_rate(stream[0] + off, stream[1] + off,
                         stream[2] + off, stream[3] + off,
                         stream[4] + off, stream[5] + off,
                         stream[6] + off, stream[7] + off, st);
}

#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
/* The third rate already contains words 0..20. On a rare rejection refill,
 * continue only deficient lanes with the existing single-state permutation. */
#if defined(__clang__)
static MLKEM_NOINLINE int sample_ntt8_refill_lane_clang(
    const uint8_t lane_stream[504], const uint64_t capacity[4][8],
    int lane, int16_t out[N], int count) {
  uint64_t lane_st[25];
  memcpy(lane_st, lane_stream + 2 * 168, 21 * sizeof(uint64_t));
  for (int word = 0; word < 4; word++) {
    lane_st[21 + word] = capacity[word][lane];
  }
  do {
    keccakf(lane_st);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)(const void *)lane_st, 168, out, count);
  } while (count < N);
  return count;
}
#endif

static MLKEM_NOINLINE void sample_ntt8_refill_lanes(
    const uint8_t stream[8][504], const __m512i st[25],
    int16_t *const outs[8], int count[8]) {
  uint64_t capacity[4][8];
  for (int word = 0; word < 4; word++) {
    _mm512_storeu_si512((void *)capacity[word], st[21 + word]);
  }

#if defined(__clang__)
  /* Keep the eight cheap common-path tests fixed while sharing only the
   * continuation that runs for a deficient lane. */
#pragma clang loop unroll(full)
#endif
  for (int lane = 0; lane < 8; lane++) {
    if (count[lane] < N) {
#if defined(__clang__)
      count[lane] = sample_ntt8_refill_lane_clang(
          stream[lane], capacity, lane, outs[lane], count[lane]);
#else
      uint64_t lane_st[25];
      memcpy(lane_st, stream[lane] + 2 * 168, 21 * sizeof(uint64_t));
      for (int word = 0; word < 4; word++) {
        lane_st[21 + word] = capacity[word][lane];
      }
      do {
        keccakf(lane_st);
        count[lane] = sample_ntt_parse_stream_avx2_ready(
            (const uint8_t *)(const void *)lane_st, 168,
            outs[lane], count[lane]);
      } while (count[lane] < N);
#endif
    }
  }
}
#endif

static void sample_ntt8_matrix(const uint8_t *seed,
                               poly256 out0,
                               poly256 out1,
                               poly256 out2,
                               poly256 out3,
                               poly256 out4,
                               poly256 out5,
                               poly256 out6,
                               poly256 out7) {
  __m512i st[25];
  uint8_t stream[8][504];
  int16_t *outs[8] = {out0, out1, out2, out3, out4, out5, out6, out7};

#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
  mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512(seed, st, stream);
#elif defined(__GNUC__) && !defined(__clang__)
  keccakf8_sparse_matrix_3_store_blocks(seed, st, stream);
#else
  for (int i = 0; i < 25; i++) {
    st[i] = _mm512_setzero_si512();
  }
  st[0] = _mm512_set1_epi64((long long)load64_le(seed + 0));
  st[1] = _mm512_set1_epi64((long long)load64_le(seed + 8));
  st[2] = _mm512_set1_epi64((long long)load64_le(seed + 16));
  st[3] = _mm512_set1_epi64((long long)load64_le(seed + 24));
  /* Fixed lanes for A[0][0]..A[2][1], in high-to-low order. */
  st[4] = _mm512_set_epi64(
      0x1f0102LL, 0x1f0002LL, 0x1f0201LL, 0x1f0101LL,
      0x1f0001LL, 0x1f0200LL, 0x1f0100LL, 0x1f0000LL);
  st[20] = _mm512_set1_epi64((long long)(0x80ULL << 56));
  for (int block = 0; block < 3; block++) {
    keccakf8(st);
    sample_ntt8_store_block(stream, (size_t)block * 168, st);
  }
#endif

  sample_ntt_parse_init_avx2();
  int count[8];
  int need_more = 0;
  for (int lane = 0; lane < 8; lane++) {
    count[lane] = sample_ntt_parse_stream_avx2_ready(
        stream[lane], sizeof(stream[lane]), outs[lane], 0);
    need_more |= count[lane] < N;
  }

#if defined(MLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM)
  if (need_more) sample_ntt8_refill_lanes(stream, st, outs, count);
#else
  while (need_more) {
    uint8_t extra[8][168];
    keccakf8(st);
    sample_ntt8_store_rate(extra[0], extra[1], extra[2], extra[3],
                           extra[4], extra[5], extra[6], extra[7], st);
    need_more = 0;
    for (int lane = 0; lane < 8; lane++) {
      if (count[lane] < N) {
        count[lane] = sample_ntt_parse_stream_avx2_ready(
            extra[lane], sizeof(extra[lane]), outs[lane], count[lane]);
        need_more |= count[lane] < N;
      }
    }
  }
#endif
}

/* Keygen PRF uses six AVX512 lanes; lane 6 can carry the matrix tail XOF. */
static inline uint64_t sample_ntt8_lane6_u64(__m512i v) {
  __m256i hi = sample_ntt8_hi256(v);
  return (uint64_t)_mm_cvtsi128_si64(_mm256_extracti128_si256(hi, 1));
}

#if defined(__GNUC__) && !defined(__clang__)
/* Keep the established x4 continuation isolated to mixed encryption. */
static MLKEM_NOINLINE void sample_ntt_tail_lane0_state_avx2(
    __m256i st[25], const uint64_t first_rate[21], poly256 out) {
  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)first_rate, 21 * sizeof(*first_rate), out, 0);
  while (count < N) {
    uint64_t extra[21];
    keccakf4(st);
    for (int word = 0; word < 21; word++) {
      extra[word] = (uint64_t)_mm_cvtsi128_si64(
          _mm256_castsi256_si128(st[word]));
    }
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), out, count);
  }
}

#endif

/* A single surviving XOF stream should not occupy four Keccak lanes. */
static MLKEM_ALWAYS_INLINE void sample_ntt_tail_scalar_state(
    uint64_t st[25], poly256 out) {
  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)st, 21 * sizeof(*st), out, 0);
  while (count < N) {
    keccakf(st);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)st, 21 * sizeof(*st), out, count);
  }
}

#if defined(__AVX512BW__) && defined(__GNUC__) && !defined(__clang__)
static inline uint64_t sample_ntt8_lane7_u64(__m512i v) {
  __m128i hi = _mm256_extracti128_si256(sample_ntt8_hi256(v), 1);
  return (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(hi, 8));
}

/* Co-schedule seven SHAKE256 noise streams with one SHAKE128 matrix tail. */
static void mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx512(
    const uint8_t seed[32], const uint8_t rho[32], poly256 tail,
    poly256 r0, poly256 r1, poly256 r2,
    int8_t e10[N], int8_t e11[N], int8_t e12[N], int8_t e2[N]) {
  __m512i st[25];
  __m256i tail_st[25];
  const uint8_t nonce[8] = {0, 1, 2, 3, 4, 5, 6, 0};
  uint64_t stream[21];

  keccakf8_sparse_32(seed, nonce, rho, st);
  for (int word = 0; word < 25; word++) {
    uint64_t value = sample_ntt8_lane7_u64(st[word]);
    tail_st[word] = _mm256_set_epi64x(0, 0, 0, (long long)value);
    if (word < 21) stream[word] = value;
  }

  sample_poly_cbd_eta2x3x4_i8_state_avx512(
      st, r0, r1, r2, e10, e11, e12, e2);
  sample_ntt_tail_lane0_state_avx2(tail_st, stream, tail);
  MLKEM_WIPE(st);
}
#endif

#if defined(__AVX512BW__) && defined(__clang__)
/* Keep ETA2 noise compact while sharing the idle eighth SHAKE256 lane with
 * the final SHAKE128 matrix stream. */
static MLKEM_NOINLINE void
mlkem_encrypt_prf_cbd_eta2_32_sample_tail_clang_avx512(
    const uint8_t seed[32], const uint8_t rho[32], poly256 tail,
    poly256 r0, poly256 r1, poly256 r2, int8_t e10[N],
    int8_t e11[N], int8_t e12[N], int8_t e2[N]) {
  __m512i st[25];
  uint64_t tail_st[25];

  for (int word = 0; word < 25; word++) {
    st[word] = _mm512_setzero_si512();
  }
  st[0] = _mm512_set_epi64(
      (long long)load64_le(rho + 0), (long long)load64_le(seed + 0),
      (long long)load64_le(seed + 0), (long long)load64_le(seed + 0),
      (long long)load64_le(seed + 0), (long long)load64_le(seed + 0),
      (long long)load64_le(seed + 0), (long long)load64_le(seed + 0));
  st[1] = _mm512_set_epi64(
      (long long)load64_le(rho + 8), (long long)load64_le(seed + 8),
      (long long)load64_le(seed + 8), (long long)load64_le(seed + 8),
      (long long)load64_le(seed + 8), (long long)load64_le(seed + 8),
      (long long)load64_le(seed + 8), (long long)load64_le(seed + 8));
  st[2] = _mm512_set_epi64(
      (long long)load64_le(rho + 16), (long long)load64_le(seed + 16),
      (long long)load64_le(seed + 16), (long long)load64_le(seed + 16),
      (long long)load64_le(seed + 16), (long long)load64_le(seed + 16),
      (long long)load64_le(seed + 16), (long long)load64_le(seed + 16));
  st[3] = _mm512_set_epi64(
      (long long)load64_le(rho + 24), (long long)load64_le(seed + 24),
      (long long)load64_le(seed + 24), (long long)load64_le(seed + 24),
      (long long)load64_le(seed + 24), (long long)load64_le(seed + 24),
      (long long)load64_le(seed + 24), (long long)load64_le(seed + 24));
  st[4] = _mm512_set_epi64(
      0x1f0202LL, 0x1f06LL, 0x1f05LL, 0x1f04LL,
      0x1f03LL, 0x1f02LL, 0x1f01LL, 0x1f00LL);
  st[16] = _mm512_set_epi64(
      0, (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
      (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
      (long long)(0x80ULL << 56), (long long)(0x80ULL << 56),
      (long long)(0x80ULL << 56));
  st[20] = _mm512_set_epi64(
      (long long)(0x80ULL << 56), 0, 0, 0, 0, 0, 0, 0);

  keccakf8(st);
  for (int word = 0; word < 25; word++) {
    __m128i hi = _mm256_extracti128_si256(sample_ntt8_hi256(st[word]), 1);
    uint64_t value = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(hi, 8));
    tail_st[word] = value;
  }

  sample_poly_cbd_eta2x3x4_i8_state_avx512(
      st, r0, r1, r2, e10, e11, e12, e2);
  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)tail_st, 21 * sizeof(*tail_st), tail, 0);
  while (count < N) {
    keccakf(tail_st);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)tail_st, 21 * sizeof(*tail_st), tail, count);
  }
  MLKEM_WIPE(st);
}
#endif

#if defined(__clang__)
static MLKEM_NOINLINE __attribute__((minsize)) void
#else
static void
#endif
mlkem_keygen_prf_cbd_eta2_32_sample_tail_avx512(
    const uint8_t sigma[32], const uint8_t rho[32], poly256 tail,
    poly256 s0, poly256 s1, poly256 s2,
    poly256 e0, poly256 e1, poly256 e2) {
  __m512i st[25];
  uint64_t tail_st[25];
#if defined(__GNUC__) && !defined(__clang__)
  keccakf8_sparse_32(sigma, NULL, rho, st);
#else
  for (int i = 0; i < 25; i++) {
    st[i] = _mm512_setzero_si512();
  }
  st[0] = _mm512_set_epi64(0, (long long)load64_le(rho + 0),
                           (long long)load64_le(sigma + 0),
                           (long long)load64_le(sigma + 0),
                           (long long)load64_le(sigma + 0),
                           (long long)load64_le(sigma + 0),
                           (long long)load64_le(sigma + 0),
                           (long long)load64_le(sigma + 0));
  st[1] = _mm512_set_epi64(0, (long long)load64_le(rho + 8),
                           (long long)load64_le(sigma + 8),
                           (long long)load64_le(sigma + 8),
                           (long long)load64_le(sigma + 8),
                           (long long)load64_le(sigma + 8),
                           (long long)load64_le(sigma + 8),
                           (long long)load64_le(sigma + 8));
  st[2] = _mm512_set_epi64(0, (long long)load64_le(rho + 16),
                           (long long)load64_le(sigma + 16),
                           (long long)load64_le(sigma + 16),
                           (long long)load64_le(sigma + 16),
                           (long long)load64_le(sigma + 16),
                           (long long)load64_le(sigma + 16),
                           (long long)load64_le(sigma + 16));
  st[3] = _mm512_set_epi64(0, (long long)load64_le(rho + 24),
                           (long long)load64_le(sigma + 24),
                           (long long)load64_le(sigma + 24),
                           (long long)load64_le(sigma + 24),
                           (long long)load64_le(sigma + 24),
                           (long long)load64_le(sigma + 24),
                           (long long)load64_le(sigma + 24));
  st[4] = _mm512_set_epi64(
      0, 0x1f0202LL,
      (long long)((uint64_t)5 | (0x1FULL << 8)),
      (long long)((uint64_t)4 | (0x1FULL << 8)),
      (long long)((uint64_t)3 | (0x1FULL << 8)),
      (long long)((uint64_t)2 | (0x1FULL << 8)),
      (long long)((uint64_t)1 | (0x1FULL << 8)),
      (long long)((uint64_t)0 | (0x1FULL << 8)));
  st[16] = _mm512_set_epi64(0, 0,
                            (long long)(0x80ULL << 56),
                            (long long)(0x80ULL << 56),
                            (long long)(0x80ULL << 56),
                            (long long)(0x80ULL << 56),
                            (long long)(0x80ULL << 56),
                            (long long)(0x80ULL << 56));
  st[20] = _mm512_set_epi64(0, (long long)(0x80ULL << 56),
                            0, 0, 0, 0, 0, 0);

  keccakf8(st);
#endif
  sample_poly_cbd_eta2x6_signed_state_avx512(st, s0, s1, s2, e0, e1, e2);

  for (int lane = 0; lane < 25; lane++) {
    tail_st[lane] = sample_ntt8_lane6_u64(st[lane]);
  }

  sample_ntt_tail_scalar_state(tail_st, tail);
  MLKEM_WIPE(st);
}
#endif

static void sample_ntt4_one(const uint8_t *seed, uint8_t row, uint8_t col,
                            poly256 out) {
  __m256i st[25];
  uint64_t stream[63];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set1_epi64x((long long)load64_le(seed + 0));
  st[1] = _mm256_set1_epi64x((long long)load64_le(seed + 8));
  st[2] = _mm256_set1_epi64x((long long)load64_le(seed + 16));
  st[3] = _mm256_set1_epi64x((long long)load64_le(seed + 24));
  st[4] = _mm256_set1_epi64x(
      (long long)((uint64_t)row | ((uint64_t)col << 8) | (0x1FULL << 16)));
  st[20] = _mm256_set1_epi64x((long long)(0x80ULL << 56));

  for (int block = 0; block < 3; block++) {
    keccakf4(st);
    for (int lane = 0; lane < 21; lane++) {
      uint64_t words[4];
      _mm256_storeu_si256((__m256i *)words, st[lane]);
      stream[(size_t)block * 21 + (size_t)lane] = words[0];
    }
  }

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), out, 0);
  while (count < N) {
    uint64_t extra[21];
    keccakf4(st);
    for (int lane = 0; lane < 21; lane++) {
      uint64_t words[4];
      _mm256_storeu_si256((__m256i *)words, st[lane]);
      extra[lane] = words[0];
    }
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), out, count);
  }
}

static inline __m256i keccak_xor_lane0_u64(__m256i v, uint64_t x) {
  return _mm256_xor_si256(v, _mm256_set_epi64x(0, 0, 0, (long long)x));
}

static inline uint64_t keccak_lane0_u64(__m256i v) {
  return (uint64_t)_mm_cvtsi128_si64(_mm256_castsi256_si128(v));
}

static inline uint64_t keccak_lane1_u64(__m256i v) {
  return (uint64_t)_mm_extract_epi64(_mm256_castsi256_si128(v), 1);
}

static inline uint64_t keccak_lane2_u64(__m256i v) {
  return (uint64_t)_mm_cvtsi128_si64(_mm256_extracti128_si256(v, 1));
}

static void sample_ntt_tail_lane2_accum3_parse_avx2(const __m256i st[25],
                                                    poly256 tail) {
  uint64_t tail_state[25];
  uint64_t stream[63];

  for (int lane = 0; lane < 21; lane++) {
    uint64_t w = keccak_lane2_u64(st[lane]);
    tail_state[lane] = w;
    stream[lane] = w;
  }
  for (int lane = 21; lane < 25; lane++) {
    tail_state[lane] = keccak_lane2_u64(st[lane]);
  }
  for (int block = 1; block < 3; block++) {
    keccakf(tail_state);
    for (int lane = 0; lane < 21; lane++) {
      stream[(size_t)block * 21 + (size_t)lane] = tail_state[lane];
    }
  }

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), tail, 0);
#if defined(__clang__) && !defined(__AVX512F__)
  sample_ntt_scalar_refill_shared_clang_avx2(tail_state, tail, count);
#else
  while (count < N) {
    uint64_t extra[21];
    keccakf(tail_state);
    for (int lane = 0; lane < 21; lane++) {
      extra[lane] = tail_state[lane];
    }
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), tail, count);
  }
#endif
}

#if defined(__clang__) && defined(__AVX512F__)
/* Share the three-permutation hash/matrix-tail body without crossing a
 * permutation boundary and spilling all 25 x4 lanes at every round. */
static MLKEM_NOINLINE void sha3_sample_ntt_tail_shared_clang_avx512(
    const uint8_t *in0, const uint8_t *in1, const uint8_t *rho,
    poly256 out, uint8_t *hash, int public_key_hash) {
  __m256i st[25];
  uint64_t hst[25];
  uint64_t stream[63];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  if (__builtin_expect(public_key_hash, 1)) {
    st[0] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 0), 0);
    st[1] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 8), 0);
    st[2] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 16), 0);
    st[3] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 24), 0);
    st[4] = _mm256_set_epi64x(0, 0, 0x1f0202LL, 0);
  } else {
    st[0] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 0),
                              (long long)load64_le(in0 + 0));
    st[1] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 8),
                              (long long)load64_le(in0 + 8));
    st[2] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 16),
                              (long long)load64_le(in0 + 16));
    st[3] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 24),
                              (long long)load64_le(in0 + 24));
    st[4] = _mm256_set_epi64x(0, 0, 0x1f0202LL,
                              (long long)load64_le(in1 + 0));
    st[5] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 8));
    st[6] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 16));
    st[7] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 24));
    st[8] = _mm256_set_epi64x(
        0, 0, 0, (long long)0x8000000000000006ULL);
  }
  st[20] = _mm256_set_epi64x(0, 0, (long long)(0x80ULL << 56), 0);

  for (int block = 0; block < 3; block++) {
    if (__builtin_expect(public_key_hash, 1)) {
      const uint8_t *p = in0 + (size_t)block * 136;
      for (int lane = 0; lane < 16; lane++) {
        st[lane] = keccak_xor_lane0_u64(st[lane],
                                        load64_le(p + 8 * lane));
      }
      st[16] = keccak_xor_lane0_u64(st[16], load64_le(p + 128));
    }
    keccakf4(st);
    if (__builtin_expect(!public_key_hash, 0) && block == 0) {
      for (int lane = 0; lane < 8; lane++) {
        uint64_t word = keccak_lane0_u64(st[lane]);
        memcpy(hash + 8 * lane, &word, sizeof(word));
      }
    }
    for (int lane = 0; lane < 21; lane++) {
      stream[(size_t)block * 21 + (size_t)lane] =
          keccak_lane1_u64(st[lane]);
    }
  }

  if (__builtin_expect(public_key_hash, 1)) {
    for (int lane = 0; lane < 25; lane++) {
      hst[lane] = keccak_lane0_u64(st[lane]);
    }
  }

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), out, 0);
  if (__builtin_expect(count < N, 0)) {
    for (int lane = 0; lane < 25; lane++) {
      stream[lane] = keccak_lane1_u64(st[lane]);
    }
  }
  while (__builtin_expect(count < N, 0)) {
    keccakf(stream);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)stream, 21 * sizeof(uint64_t), out, count);
  }

  if (__builtin_expect(public_key_hash, 1)) {
    for (int block = 3; block < 8; block++) {
      const uint8_t *p = in0 + (size_t)block * 136;
      keccak_xor_lanes16_avx512(hst, p);
      hst[16] ^= load64_le(p + 128);
      keccakf(hst);
    }

    const uint8_t *tail = in0 + 8 * 136;
    keccak_xor_lanes12_avx512(hst, tail);
    hst[12] ^= 0x06u;
    hst[16] ^= 0x8000000000000000ULL;
    keccakf(hst);
    memcpy(hash, hst, 32);
  }
  MLKEM_WIPE(st);
  MLKEM_WIPE(hst);
}

static void sha3_256_sample_ntt_tail_avx2(const uint8_t *pk,
                                          const uint8_t *rho,
                                          poly256 out,
                                          uint8_t h[32]) {
  sha3_sample_ntt_tail_shared_clang_avx512(
      pk, NULL, rho, out, h, 1);
}
#else
static void sha3_256_sample_ntt_tail_avx2(const uint8_t *pk,
                                          const uint8_t *rho,
                                          poly256 out,
                                          uint8_t h[32]) {
  __m256i st[25];
#if !defined(MLKEM_HAVE_SHA3_256_1184_SUFFIX6_AVX512VL)
  uint64_t hst[25];
#endif
  uint64_t stream[63];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 0), 0);
  st[1] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 8), 0);
  st[2] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 16), 0);
  st[3] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 24), 0);
  st[4] = _mm256_set_epi64x(0, 0, 0x1f0202LL, 0);
  st[20] = _mm256_set_epi64x(0, 0, (long long)(0x80ULL << 56), 0);

  for (int block = 0; block < 3; block++) {
    const uint8_t *p = pk + (size_t)block * 136;
    for (int lane = 0; lane < 16; lane++) {
      st[lane] = keccak_xor_lane0_u64(st[lane], load64_le(p + 8 * lane));
    }
    st[16] = keccak_xor_lane0_u64(st[16], load64_le(p + 128));
    keccakf4(st);
    for (int lane = 0; lane < 21; lane++) {
      stream[(size_t)block * 21 + (size_t)lane] = keccak_lane1_u64(st[lane]);
    }
  }

#if !defined(MLKEM_HAVE_SHA3_256_1184_SUFFIX6_AVX512VL)
  for (int lane = 0; lane < 25; lane++) {
    hst[lane] = keccak_lane0_u64(st[lane]);
  }
#endif

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), out, 0);
#if defined(MLKEM_HAVE_SHA3_256_1184_SUFFIX6_AVX512VL)
  // Preserve lane 0 before a rare matrix-tail refill advances x4 state.
  mlkem_sha3_256_1184_suffix6_avx512vl(st, pk + 3 * 136, h);
#endif
  while (count < N) {
    uint64_t extra[21];
    keccakf4(st);
    for (int lane = 0; lane < 21; lane++) {
      extra[lane] = keccak_lane1_u64(st[lane]);
    }
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), out, count);
  }

#if !defined(MLKEM_HAVE_SHA3_256_1184_SUFFIX6_AVX512VL)
  for (int block = 3; block < 8; block++) {
    const uint8_t *p = pk + (size_t)block * 136;
#if defined(__AVX512F__)
    keccak_xor_lanes16_avx512(hst, p);
#else
    keccak_xor_lanes16_avx2(hst, p);
#endif
    hst[16] ^= load64_le(p + 128);
    keccakf(hst);
  }

  const uint8_t *tail = pk + 8 * 136;
#if defined(__AVX512F__)
  keccak_xor_lanes12_avx512(hst, tail);
#else
  for (int lane = 0; lane < 12; lane += 4) {
    __m256i s = _mm256_loadu_si256((const __m256i *)(hst + lane));
    __m256i x = _mm256_loadu_si256(
        (const __m256i *)(const void *)(tail + 8 * lane));
    _mm256_storeu_si256((__m256i *)(hst + lane), _mm256_xor_si256(s, x));
  }
#endif
  hst[12] ^= 0x06u;
  hst[16] ^= 0x8000000000000000ULL;
  keccakf(hst);
  memcpy(h, hst, 32);
#endif
}
#endif

static inline void hash_matrix_x3_init_group(
    __m256i st[25], const uint8_t *seed, uint8_t row) {
  const __m256i hash_lane = _mm256_set_epi64x(0, 0, 0, -1LL);
  const uint64_t pad = 0x80ULL << 56;

  if (row != 0) {
    for (int i = 0; i < 25; i++) {
      st[i] = _mm256_and_si256(st[i], hash_lane);
    }
  }
  for (int i = 0; i < 4; i++) {
    uint64_t word = load64_le(seed + 8 * i);
    st[i] = _mm256_or_si256(
        st[i], _mm256_set_epi64x((long long)word, (long long)word,
                                 (long long)word, 0));
  }
  st[4] = _mm256_or_si256(
      st[4], _mm256_set_epi64x(
                 (long long)((uint64_t)row | (2ULL << 8) | (0x1FULL << 16)),
                 (long long)((uint64_t)row | (1ULL << 8) | (0x1FULL << 16)),
                 (long long)((uint64_t)row | (0x1FULL << 16)), 0));
  st[20] = _mm256_or_si256(
      st[20], _mm256_set_epi64x((long long)pad, (long long)pad,
                                (long long)pad, 0));
}

static inline void hash_matrix_x3_absorb_hash(
    __m256i st[25], const uint8_t *pk, int block) {
  if (block < 8) {
    const uint8_t *p = pk + (size_t)block * 136;
    for (int lane = 0; lane < 17; lane++) {
      st[lane] = keccak_xor_lane0_u64(st[lane], load64_le(p + 8 * lane));
    }
    return;
  }

  const uint8_t *tail = pk + 8 * 136;
  for (int lane = 0; lane < 12; lane++) {
    st[lane] = keccak_xor_lane0_u64(st[lane], load64_le(tail + 8 * lane));
  }
  st[12] = keccak_xor_lane0_u64(st[12], 0x06u);
  st[16] = keccak_xor_lane0_u64(st[16], 0x8000000000000000ULL);
}

static inline void hash_matrix_x3_store_block(
    uint64_t stream[3][63], int block, const __m256i st[25]) {
  /* Lane zero is the co-scheduled H(pk). Only transpose the three XOF lanes. */
  const size_t offset = (size_t)block * 21;
#if defined(__clang__) && !defined(__AVX512F__)
#pragma clang loop unroll(disable)
#endif
  for (int word = 0; word < 20; word += 4) {
    size_t off = offset + (size_t)word;
    sample_ntt4_store4x4(NULL, (uint8_t *)(stream[0] + off),
                         (uint8_t *)(stream[1] + off),
                         (uint8_t *)(stream[2] + off),
                         st[word], st[word + 1], st[word + 2], st[word + 3]);
  }
  uint64_t lanes[4];
  _mm256_storeu_si256((__m256i *)(void *)lanes, st[20]);
  for (int lane = 0; lane < 3; lane++) {
    stream[lane][offset + 20] = lanes[lane + 1];
  }
}

static MLKEM_CLANG_AVX2_NOINLINE_MINSIZE void
hash_matrix_x3_parse_group(const __m256i st[25], uint64_t stream[3][63],
                           poly256 out0, poly256 out1, poly256 out2) {
  int16_t *outs[3] = {out0, out1, out2};

  for (int lane = 0; lane < 3; lane++) {
    int count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)(const void *)stream[lane], sizeof(stream[lane]),
        outs[lane], 0);
    if (count >= N) continue;

    /* A refill must not advance the already co-scheduled hash lane. */
    uint64_t scalar_st[25];
    for (int word = 0; word < 25; word++) {
      uint64_t lanes[4];
      _mm256_storeu_si256((__m256i *)(void *)lanes, st[word]);
      scalar_st[word] = lanes[lane + 1];
    }
#if defined(__clang__) && !defined(__AVX512F__)
    sample_ntt_scalar_refill_shared_clang_avx2(
        scalar_st, outs[lane], count);
#else
    while (count < N) {
      uint64_t extra[21];
      keccakf(scalar_st);
      memcpy(extra, scalar_st, sizeof(extra));
      count = sample_ntt_parse_stream_avx2_ready(
          (const uint8_t *)(const void *)extra, sizeof(extra), outs[lane],
          count);
    }
#endif
  }
}

/* Nine x4 permutations cover all nine H(pk) blocks while lanes 1..3
 * squeeze three blocks for each of the three matrix rows. */
static void sha3_256_sample_matrix_x3_avx2(
    const uint8_t *pk, const uint8_t *rho, poly256 out[K][K], uint8_t h[32]) {
  __m256i st[25];
  uint64_t stream[3][63];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  sample_ntt_parse_init_avx2();

  for (int row = 0; row < K; row++) {
    hash_matrix_x3_init_group(st, rho, (uint8_t)row);
    for (int block = 0; block < 3; block++) {
      hash_matrix_x3_absorb_hash(st, pk, 3 * row + block);
#if defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
      keccakf4_mem_mode(st, 1);
#else
      keccakf4_mem(st);
#endif
      hash_matrix_x3_store_block(stream, block, st);
    }
    hash_matrix_x3_parse_group(st, stream, out[row][0], out[row][1],
                               out[row][2]);
  }

  for (int word = 0; word < 4; word++) {
    uint64_t value = keccak_lane0_u64(st[word]);
    memcpy(h + 8 * word, &value, sizeof(value));
  }
}

#if defined(__clang__) && defined(__AVX512F__)
static void sha3_512_sample_ntt_tail_avx2(const uint8_t *in0,
                                          const uint8_t *in1,
                                          const uint8_t *rho,
                                          poly256 out,
                                          uint8_t ghash[64]) {
  sha3_sample_ntt_tail_shared_clang_avx512(
      in0, in1, rho, out, ghash, 0);
}
#else
static void sha3_512_sample_ntt_tail_avx2(const uint8_t *in0,
                                          const uint8_t *in1,
                                          const uint8_t *rho,
                                          poly256 out,
                                          uint8_t ghash[64]) {
  __m256i st[25];
  uint64_t stream[63];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 0),
                            (long long)load64_le(in0 + 0));
  st[1] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 8),
                            (long long)load64_le(in0 + 8));
  st[2] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 16),
                            (long long)load64_le(in0 + 16));
  st[3] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 24),
                            (long long)load64_le(in0 + 24));
  st[4] = _mm256_set_epi64x(0, 0, 0x1f0202LL,
                            (long long)load64_le(in1 + 0));
  st[5] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 8));
  st[6] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 16));
  st[7] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 24));
  st[8] = _mm256_set_epi64x(0, 0, 0, (long long)0x8000000000000006ULL);
  st[20] = _mm256_set_epi64x(0, 0, (long long)(0x80ULL << 56), 0);

  for (int block = 0; block < 3; block++) {
    keccakf4(st);
    if (block == 0) {
      for (int lane = 0; lane < 8; lane++) {
        uint64_t word = keccak_lane0_u64(st[lane]);
        memcpy(ghash + 8 * lane, &word, 8);
      }
    }
    for (int lane = 0; lane < 21; lane++) {
      stream[(size_t)block * 21 + (size_t)lane] = keccak_lane1_u64(st[lane]);
    }
  }

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), out, 0);
  while (count < N) {
    uint64_t extra[21];
    keccakf4(st);
    for (int lane = 0; lane < 21; lane++) {
      extra[lane] = keccak_lane1_u64(st[lane]);
    }
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), out, count);
  }
  MLKEM_WIPE(st);
}
#endif

#if defined(__AVX512BW__) && defined(__GNUC__) && !defined(__clang__)
static MLKEM_ALWAYS_INLINE void sha3_tail_set_noise3_avx2(
    __m256i st[25], const uint8_t seed[32], uint8_t nonce0,
    uint8_t nonce1, uint8_t nonce2) {
  const __m256i keep_tail_lane = _mm256_set_epi64x(0, 0, -1LL, 0);

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_and_si256(st[word], keep_tail_lane);
  }
  for (int word = 0; word < 4; word++) {
    uint64_t seed_word = load64_le(seed + 8 * word);
    st[word] = _mm256_or_si256(
        st[word], _mm256_set_epi64x((long long)seed_word,
                                   (long long)seed_word, 0,
                                   (long long)seed_word));
  }
  st[4] = _mm256_or_si256(
      st[4], _mm256_set_epi64x(
                 (long long)((uint64_t)nonce2 | (0x1fULL << 8)),
                 (long long)((uint64_t)nonce1 | (0x1fULL << 8)), 0,
                 (long long)((uint64_t)nonce0 | (0x1fULL << 8))));
  st[16] = _mm256_or_si256(
      st[16], _mm256_set_epi64x((long long)(0x80ULL << 56),
                                (long long)(0x80ULL << 56), 0,
                                (long long)(0x80ULL << 56)));
}

static MLKEM_ALWAYS_INLINE void mlkem_prf_cbd_eta2_i8_scalar_32(
    const uint8_t seed[32], uint8_t nonce, int8_t out[N]) {
  uint64_t st[25] = {0};
  st[0] = load64_le(seed + 0);
  st[1] = load64_le(seed + 8);
  st[2] = load64_le(seed + 16);
  st[3] = load64_le(seed + 24);
  st[4] = (uint64_t)nonce | (0x1fULL << 8);
  st[16] = 0x80ULL << 56;
  keccakf(st);
  for (int block = 0; block < 8; block++) {
    __m128i bytes = _mm_loadu_si128(
        (const __m128i *)(const void *)(st + 2 * block));
    sample_poly_cbd_eta2_store2_i8_avx2(
        bytes, out + 32 * block, out + 32 * block + 16);
  }
  MLKEM_WIPE(st);
}

static MLKEM_NOINLINE void mlkem_decaps_keccakf4_avx2(__m256i st[25]) {
  keccakf4(st);
}

/* Hash first, then fill the tail continuation's six idle x4 lanes with
 * dependent encryption noise. Only nonce 6 remains for scalar Keccak. */
static MLKEM_NOINLINE void sha3_512_sample_ntt_tail_noise6_gcc_avx512(
    const uint8_t in0[32], const uint8_t in1[32], const uint8_t rho[32],
    poly256 tail, uint8_t ghash[64], poly256 r0, poly256 r1, poly256 r2,
    int8_t e10[N], int8_t e11[N], int8_t e12[N], int8_t e2[N]) {
  __m256i st[25];
  uint64_t stream[63];

  for (int word = 0; word < 25; word++) st[word] = _mm256_setzero_si256();
  st[0] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 0),
                            (long long)load64_le(in0 + 0));
  st[1] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 8),
                            (long long)load64_le(in0 + 8));
  st[2] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 16),
                            (long long)load64_le(in0 + 16));
  st[3] = _mm256_set_epi64x(0, 0, (long long)load64_le(rho + 24),
                            (long long)load64_le(in0 + 24));
  st[4] = _mm256_set_epi64x(0, 0, 0x1f0202LL,
                            (long long)load64_le(in1 + 0));
  st[5] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 8));
  st[6] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 16));
  st[7] = _mm256_set_epi64x(0, 0, 0, (long long)load64_le(in1 + 24));
  st[8] = _mm256_set_epi64x(0, 0, 0,
                            (long long)0x8000000000000006ULL);
  st[20] = _mm256_set_epi64x(0, 0, (long long)(0x80ULL << 56), 0);

  mlkem_decaps_keccakf4_avx2(st);
  for (int word = 0; word < 8; word++) {
    uint64_t value = keccak_lane0_u64(st[word]);
    memcpy(ghash + 8 * word, &value, sizeof(value));
  }
  for (int word = 0; word < 21; word++) stream[word] = keccak_lane1_u64(st[word]);

  sha3_tail_set_noise3_avx2(st, ghash + 32, 0, 1, 2);
  mlkem_decaps_keccakf4_avx2(st);
  for (int word = 0; word < 16; word++) {
    sample_poly_cbd_eta2_store1_signed_avx2(
        _mm256_castsi256_si128(st[word]), r0 + 16 * word);
    sample_poly_cbd_eta2_store2_signed_avx2(
        _mm256_extracti128_si256(st[word], 1),
        r1 + 16 * word, r2 + 16 * word);
  }
  for (int word = 0; word < 21; word++) stream[21 + word] = keccak_lane1_u64(st[word]);

  sha3_tail_set_noise3_avx2(st, ghash + 32, 3, 4, 5);
  mlkem_decaps_keccakf4_avx2(st);
  for (int word = 0; word < 16; word++) {
    sample_poly_cbd_eta2_store1_i8_avx2(_mm256_castsi256_si128(st[word]),
                                        e10 + 16 * word);
    sample_poly_cbd_eta2_store2_i8_avx2(_mm256_extracti128_si256(st[word], 1),
                                        e11 + 16 * word, e12 + 16 * word);
  }
  for (int word = 0; word < 21; word++) stream[42 + word] = keccak_lane1_u64(st[word]);
  mlkem_prf_cbd_eta2_i8_scalar_32(ghash + 32, 6, e2);

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)stream, sizeof(stream), tail, 0);
  while (count < N) {
    uint64_t extra[21];
    mlkem_decaps_keccakf4_avx2(st);
    for (int word = 0; word < 21; word++) extra[word] = keccak_lane1_u64(st[word]);
    count = sample_ntt_parse_stream_avx2_ready(
        (const uint8_t *)extra, sizeof(extra), tail, count);
  }
  MLKEM_WIPE(st);
}
#endif
#endif

#if defined(MLKEM_HAVE_ARM_SHA3)
/* Generate two consecutive matrix entries. Rejection counts depend only
 * on the public seed. Either stream can require extra rate blocks. */
static void sample_ntt2_neon(const uint8_t seed[32], int index,
                             poly256 first, poly256 second) {
  uint64x2_t st[25] = {0};
  for (int i = 0; i < 4; i++) st[i] = vdupq_n_u64(load64_le(seed + 8 * i));
  uint64_t suffix[2];
  for (int lane = 0; lane < 2; lane++) {
    int pos = index + lane;
    suffix[lane] = (pos / K) | ((pos % K) << 8) | (0x1f << 16);
  }
  st[4] = vld1q_u64(suffix);
  st[20] = vdupq_n_u64(UINT64_C(1) << 63);

  /* Two rates contain at most 224 candidates. Squeeze three rates
   * before the first parse, then refill one rate at a time. */
  uint64_t left[3 * 21], right[3 * 21];
  int n0 = 0, n1 = 0;
  int blocks = 3;
  do {
    for (int j = 0; j < blocks; j++) {
      keccakf2_neon(st);
      for (int i = 0; i < 20; i += 2) {
        vst1q_u64(left + 21 * j + i, vuzp1q_u64(st[i], st[i + 1]));
        vst1q_u64(right + 21 * j + i, vuzp2q_u64(st[i], st[i + 1]));
      }
      left[21 * j + 20] = vgetq_lane_u64(st[20], 0);
      right[21 * j + 20] = vgetq_lane_u64(st[20], 1);
    }
    n0 = sample_ntt_parse_stream((const uint8_t *)left, blocks * 168, first, n0);
    n1 = sample_ntt_parse_stream((const uint8_t *)right, blocks * 168, second, n1);
    blocks = 1;
  } while (n0 < N || n1 < N);
}

/* For ML-KEM-768 both H(ek) and J(z || c) take nine 136-byte blocks.
 * Pair those nine permutations with the first three SHAKE128 blocks of
 * each entry in the last matrix row. Only the public matrix stream may
 * need a refill. Keep the other lane at exactly nine permutations.
 * With a z prefix, input is the 1088-byte ciphertext. Without one,
 * input is the 1184-byte public key. */
static MLKEM_NOINLINE void sample_matrix_hash_neon(
    const uint8_t rho[32], const uint8_t *input, const uint8_t *z,
    poly256 out[K][K], uint8_t hash[32]) {
  for (int i = 0; i < 6; i += 2)
    sample_ntt2_neon(rho, i, out[i / K][i % K], out[(i + 1) / K][(i + 1) % K]);

  uint64x2_t st[25] = {0};
  const uint8_t *p = input + (z ? 0 : 32);
  /* Absorb the first block directly, without concatenating z and ct. */
  for (int i = 0; i < 4; i++) {
    uint64_t word = load64_le((z ? z : input) + 8 * i);
    st[i] = vsetq_lane_u64(word, st[i], 1);
  }
  for (int i = 4; i < 17; i++, p += 8)
    st[i] = vsetq_lane_u64(load64_le(p), st[i], 1);

  for (int col = 0; col < K; col++) {
    /* Replace only the matrix lane. The hash continues across columns. */
    for (int i = 0; i < 4; i++)
      st[i] = vsetq_lane_u64(load64_le(rho + i * 8), st[i], 0);
    st[4] = vsetq_lane_u64(2 | (col << 8) | (0x1f << 16), st[4], 0);
    for (int i = 5; i < 25; i++) st[i] = vsetq_lane_u64(0, st[i], 0);
    st[20] = vsetq_lane_u64(UINT64_C(1) << 63, st[20], 0);

    uint64_t stream[3 * 21];
    for (int j = 0; j < 3; j++) {
      int block = 3 * col + j;
      if (block != 0) {
        int words = block != 8 ? 17 : (z ? 4 : 12);
        for (int i = 0; i < words; i++, p += 8) {
          uint64x2_t data = vsetq_lane_u64(load64_le(p), vdupq_n_u64(0), 1);
          st[i] = veorq_u64(st[i], data);
        }
        if (block == 8) {
          uint64x2_t suffix = vsetq_lane_u64(z ? 0x1f : 0x06, vdupq_n_u64(0), 1);
          st[words] = veorq_u64(st[words], suffix);
          st[16] = veorq_u64(st[16], vsetq_lane_u64(UINT64_C(1) << 63,
                                                    vdupq_n_u64(0), 1));
        }
      }
      keccakf2_neon(st);
      for (int i = 0; i < 20; i += 2)
        vst1q_u64(stream + 21 * j + i, vuzp1q_u64(st[i], st[i + 1]));
      stream[21 * j + 20] = vgetq_lane_u64(st[20], 0);
    }
    int n = sample_ntt_parse_stream((const uint8_t *)stream, sizeof stream,
                                    out[2][col], 0);
    if (n < N) {
      uint64_t extra[25];
      for (int i = 0; i < 25; i++) extra[i] = vgetq_lane_u64(st[i], 0);
      do {
        keccakf(extra);
        n = sample_ntt_parse_stream((const uint8_t *)extra, 168, out[2][col], n);
      } while (n < N);
    }
  }
  for (int i = 0; i < 4; i += 2)
    vst1q_u8(hash + 8 * i, vreinterpretq_u8_u64(vuzp2q_u64(st[i], st[i + 1])));
  MLKEM_WIPE(st);
}

#endif

static void sample_matrix(const uint8_t *seed, poly256 out[K][K]) {
#if defined(__AVX2__)
#if defined(__AVX512F__)
  sample_ntt8_matrix(seed, out[0][0], out[0][1], out[0][2], out[1][0],
                     out[1][1], out[1][2], out[2][0], out[2][1]);
#else
  const uint8_t r0[4] = {0, 0, 0, 1};
  const uint8_t c0[4] = {0, 1, 2, 0};
  const uint8_t r1[4] = {1, 1, 2, 2};
  const uint8_t c1[4] = {1, 2, 0, 2};
  sample_ntt4(seed, r0, c0, out[0][0], out[0][1], out[0][2], out[1][0]);
  sample_ntt4(seed, r1, c1, out[1][1], out[1][2], out[2][0], out[2][2]);
#endif
#if defined(__AVX512F__)
  sample_ntt4_one(seed, 2, 2, out[2][2]);
#else
  sample_ntt(seed, 2, 1, out[2][1]);
#endif
#elif defined(MLKEM_HAVE_ARM_SHA3)
  for (int i = 0; i < K * K - 1; i += 2) {
    sample_ntt2_neon(seed, i, out[i / K][i % K], out[(i + 1) / K][(i + 1) % K]);
  }
  sample_ntt(seed, K - 1, K - 1, out[K - 1][K - 1]);
#else
  for (int i = 0; i < K; i++) {
    for (int j = 0; j < K; j++) {
      sample_ntt(seed, i, j, out[i][j]);
    }
  }
#endif
}

/**
 * =============================================================================
 * 5) Byte/Bit encode/decode, compress, etc.
 * =============================================================================
 */
#if defined(__AVX2__)
static inline void store_i8x12(uint8_t *out, __m128i v) {
  _mm_storel_epi64((__m128i *)(void *)out, v);
  _mm_storeu_si32((void *)(out + 8), _mm_srli_si128(v, 8));
}

static void byte_encode_d12_avx2(const poly256 f, uint8_t *out) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
  const __m256i mask = _mm256_set1_epi16(0x0fff);
#endif
  const __m256i pack = _mm256_set1_epi32((4096 << 16) | 1);
  const __m256i shuf = _mm256_setr_epi8(
      0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1,
      0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);

  for (int i = 0; i < N; i += 16) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
    __m256i v = _mm256_and_si256(
        _mm256_loadu_si256((const __m256i *)(const void *)(f + i)), mask);
#else
    __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(f + i));
#endif
    __m256i words = _mm256_madd_epi16(v, pack);
    __m256i bytes = _mm256_shuffle_epi8(words, shuf);
    uint8_t *p = out + (size_t)(i / 16) * 24;
    store_i8x12(p, _mm256_castsi256_si128(bytes));
    store_i8x12(p + 12, _mm256_extracti128_si256(bytes, 1));
  }
}
#endif

#if defined(MLKEM_HAVE_NEON)
static void byte_encode_d12_neon(const poly256 f, uint8_t *out) {
  for (int i = 0; i < N; i += 16) {
    int16x8x2_t v = vld2q_s16(f + i);
    uint16x8_t a = vreinterpretq_u16_s16(v.val[0]);
    uint16x8_t b = vreinterpretq_u16_s16(v.val[1]);
    uint8x8x3_t bytes;
    bytes.val[0] = vmovn_u16(a);
    bytes.val[1] = vsli_n_u8(vshrn_n_u16(a, 8), vmovn_u16(b), 4);
    bytes.val[2] = vshrn_n_u16(b, 4);
    vst3_u8(out + 3 * (i / 2), bytes);
  }
}

static void byte_decode_d12_neon(const uint8_t *in, poly256 out) {
  for (int i = 0; i < N; i += 16) {
    uint8x8x3_t bytes = vld3_u8(in + 3 * (i / 2));
    uint16x8_t a = vmovl_u8(bytes.val[0]), b = vmovl_u8(bytes.val[1]);
    uint16x8_t c = vmovl_u8(bytes.val[2]);
    int16x8x2_t v;
    v.val[0] = vreinterpretq_s16_u16(
        vandq_u16(vsliq_n_u16(a, b, 8), vdupq_n_u16(4095)));
    v.val[1] = vreinterpretq_s16_u16(vsliq_n_u16(vshrq_n_u16(b, 4), c, 4));
    vst2q_s16(out + i, v);
  }
}
#endif

static void byte_encode(int d, const poly256 f, uint8_t *out) {
  if (d == 12) {
#if defined(__AVX2__)
    byte_encode_d12_avx2(f, out);
#elif defined(MLKEM_HAVE_NEON)
    byte_encode_d12_neon(f, out);
#else
    for (int i = 0; i < N / 2; i++) {
      uint16_t v0 = (uint16_t)f[2 * i] & 0x0FFFu;
      uint16_t v1 = (uint16_t)f[2 * i + 1] & 0x0FFFu;
      out[3 * i + 0] = (uint8_t)(v0 & 0xFFu);
      out[3 * i + 1] = (uint8_t)((v0 >> 8) | ((v1 & 0x0Fu) << 4));
      out[3 * i + 2] = (uint8_t)(v1 >> 4);
    }
#endif
    return;
  }

  if (d == 10) {
    for (int i = 0; i < N / 4; i++) {
      uint16_t v0 = (uint16_t)f[4 * i + 0] & 0x03FFu;
      uint16_t v1 = (uint16_t)f[4 * i + 1] & 0x03FFu;
      uint16_t v2 = (uint16_t)f[4 * i + 2] & 0x03FFu;
      uint16_t v3 = (uint16_t)f[4 * i + 3] & 0x03FFu;
      out[5 * i + 0] = (uint8_t)(v0 & 0xFFu);
      out[5 * i + 1] = (uint8_t)((v0 >> 8) | ((v1 & 0x003Fu) << 2));
      out[5 * i + 2] = (uint8_t)((v1 >> 6) | ((v2 & 0x000Fu) << 4));
      out[5 * i + 3] = (uint8_t)((v2 >> 4) | ((v3 & 0x0003u) << 6));
      out[5 * i + 4] = (uint8_t)(v3 >> 2);
    }
    return;
  }

  if (d == 4) {
    for (int i = 0; i < N / 2; i++) {
      uint8_t v0 = (uint8_t)f[2 * i] & 0x0Fu;
      uint8_t v1 = (uint8_t)f[2 * i + 1] & 0x0Fu;
      out[i] = (uint8_t)(v0 | (v1 << 4));
    }
    return;
  }

  // store 256*d bits => 256*d/8 bytes
  size_t bytelen = (size_t)(N * d) / 8;
  memset(out, 0, bytelen);
  uint32_t bitpos = 0;
  for (int i = 0; i < N; i++) {
    uint16_t val = (uint16_t)(f[i] & ((1 << d) - 1));
    for (int j = 0; j < d; j++) {
      int bit = (val >> j) & 1;
      out[bitpos >> 3] |= bit << (bitpos & 7);
      bitpos++;
    }
  }
}

/* Overload for compress result (which is also up to 12 bits). */
static void byte_encode_u16(int d, const uint16_t *vals, uint8_t *out) {
  if (d == 12) {
    for (int i = 0; i < N / 2; i++) {
      uint16_t v0 = vals[2 * i] & 0x0FFFu;
      uint16_t v1 = vals[2 * i + 1] & 0x0FFFu;
      out[3 * i + 0] = (uint8_t)(v0 & 0xFFu);
      out[3 * i + 1] = (uint8_t)((v0 >> 8) | ((v1 & 0x0Fu) << 4));
      out[3 * i + 2] = (uint8_t)(v1 >> 4);
    }
    return;
  }

  if (d == 10) {
    for (int i = 0; i < N / 4; i++) {
      uint16_t v0 = vals[4 * i + 0] & 0x03FFu;
      uint16_t v1 = vals[4 * i + 1] & 0x03FFu;
      uint16_t v2 = vals[4 * i + 2] & 0x03FFu;
      uint16_t v3 = vals[4 * i + 3] & 0x03FFu;
      out[5 * i + 0] = (uint8_t)(v0 & 0xFFu);
      out[5 * i + 1] = (uint8_t)((v0 >> 8) | ((v1 & 0x003Fu) << 2));
      out[5 * i + 2] = (uint8_t)((v1 >> 6) | ((v2 & 0x000Fu) << 4));
      out[5 * i + 3] = (uint8_t)((v2 >> 4) | ((v3 & 0x0003u) << 6));
      out[5 * i + 4] = (uint8_t)(v3 >> 2);
    }
    return;
  }

  if (d == 4) {
    for (int i = 0; i < N / 2; i++) {
      uint8_t v0 = (uint8_t)vals[2 * i] & 0x0Fu;
      uint8_t v1 = (uint8_t)vals[2 * i + 1] & 0x0Fu;
      out[i] = (uint8_t)(v0 | (v1 << 4));
    }
    return;
  }

  /* same logic, but reading from 16-bit array. */
  size_t bytelen = (size_t)(N * d) / 8;
  memset(out, 0, bytelen);
  uint32_t bitpos = 0;
  for (int i = 0; i < N; i++) {
    uint16_t val = (uint16_t)(vals[i] & ((1 << d) - 1));
    for (int b = 0; b < d; b++) {
      int bit = (val >> b) & 1;
      out[bitpos >> 3] |= bit << (bitpos & 7);
      bitpos++;
    }
  }
}

#if defined(__AVX2__)
static void byte_decode_d12_avx2(const uint8_t *in, poly256 out) {
  const __m256i idx8 = _mm256_set_epi8(
      15, 14, 14, 13, 12, 11, 11, 10,
       9,  8,  8,  7,  6,  5,  5,  4,
      11, 10, 10,  9,  8,  7,  7,  6,
       5,  4,  4,  3,  2,  1,  1,  0);
  const __m256i mask = _mm256_set1_epi16(0x0fff);

  for (int block = 0; block < 15; block++) {
    __m256i f = _mm256_loadu_si256(
        (const __m256i *)(in + (size_t)block * 24));
    f = _mm256_permute4x64_epi64(f, 0x94);
    f = _mm256_shuffle_epi8(f, idx8);
    __m256i hi = _mm256_srli_epi16(f, 4);
    f = _mm256_and_si256(_mm256_blend_epi16(f, hi, 0xaa), mask);
    _mm256_storeu_si256((__m256i *)(out + (size_t)block * 16), f);
  }

#if defined(__AVX512F__)
  __m256i f = _mm256_castsi128_si256(
      _mm_loadu_si128((const __m128i *)(const void *)(in + 360)));
  f = _mm256_inserti128_si256(
      f, _mm_loadl_epi64((const __m128i *)(const void *)(in + 376)), 1);
#else
  const __m256i tail_mask = _mm256_setr_epi32(-1, -1, -1, -1, -1, -1, 0, 0);
  __m256i f = _mm256_maskload_epi32((const int *)(const void *)(in + 360),
                                    tail_mask);
#endif
  f = _mm256_permute4x64_epi64(f, 0x94);
  f = _mm256_shuffle_epi8(f, idx8);
  __m256i hi = _mm256_srli_epi16(f, 4);
  f = _mm256_and_si256(_mm256_blend_epi16(f, hi, 0xaa), mask);
  _mm256_storeu_si256((__m256i *)(out + 240), f);
}

#if defined(__clang__) && !defined(__AVX512F__)
/* Decode a contiguous K-polynomial d12 object with one loop instead of
 * letting Clang retain a separate loop and tail for each polynomial. */
static MLKEM_ALWAYS_INLINE void byte_decode_d12_x3_avx2(
    const uint8_t *in, poly256 (*out)[K]) {
  const __m256i idx8 = _mm256_set_epi8(
      15, 14, 14, 13, 12, 11, 11, 10,
       9,  8,  8,  7,  6,  5,  5,  4,
      11, 10, 10,  9,  8,  7,  7,  6,
       5,  4,  4,  3,  2,  1,  1,  0);
  const __m256i mask = _mm256_set1_epi16(0x0fff);
  uint8_t *out_bytes = (uint8_t *)(void *)out;

  for (int block = 0; block < (K * N) / 16 - 1; block++) {
    __m256i f = _mm256_loadu_si256(
        (const __m256i *)(const void *)(in + (size_t)block * 24));
    f = _mm256_permute4x64_epi64(f, 0x94);
    f = _mm256_shuffle_epi8(f, idx8);
    __m256i hi = _mm256_srli_epi16(f, 4);
    f = _mm256_and_si256(_mm256_blend_epi16(f, hi, 0xaa), mask);
    _mm256_storeu_si256(
        (__m256i *)(void *)(out_bytes + (size_t)block * 32), f);
  }

  {
    const int block = (K * N) / 16 - 1;
    const __m256i tail_mask =
        _mm256_setr_epi32(-1, -1, -1, -1, -1, -1, 0, 0);
    __m256i f = _mm256_maskload_epi32(
        (const int *)(const void *)(in + (size_t)block * 24), tail_mask);
    f = _mm256_permute4x64_epi64(f, 0x94);
    f = _mm256_shuffle_epi8(f, idx8);
    __m256i hi = _mm256_srli_epi16(f, 4);
    f = _mm256_and_si256(_mm256_blend_epi16(f, hi, 0xaa), mask);
    _mm256_storeu_si256(
        (__m256i *)(void *)(out_bytes + (size_t)block * 32), f);
  }
}
#endif
#endif

static void byte_decode(int d, const uint8_t *in, poly256 out) {
  if (d == 12) {
#if defined(__AVX2__)
    byte_decode_d12_avx2(in, out);
    return;
#elif defined(MLKEM_HAVE_NEON)
    byte_decode_d12_neon(in, out);
    return;
#endif
    for (int i = 0; i < N / 2; i++) {
      uint16_t b0 = in[3 * i + 0];
      uint16_t b1 = in[3 * i + 1];
      uint16_t b2 = in[3 * i + 2];
      out[2 * i + 0] = (int16_t)(b0 | ((b1 & 0x0Fu) << 8));
      out[2 * i + 1] = (int16_t)((b1 >> 4) | (b2 << 4));
    }
    return;
  }

  if (d == 10) {
    for (int i = 0; i < N / 4; i++) {
      uint16_t b0 = in[5 * i + 0];
      uint16_t b1 = in[5 * i + 1];
      uint16_t b2 = in[5 * i + 2];
      uint16_t b3 = in[5 * i + 3];
      uint16_t b4 = in[5 * i + 4];
      out[4 * i + 0] = (int16_t)(b0 | ((b1 & 0x03u) << 8));
      out[4 * i + 1] = (int16_t)((b1 >> 2) | ((b2 & 0x0Fu) << 6));
      out[4 * i + 2] = (int16_t)((b2 >> 4) | ((b3 & 0x3Fu) << 4));
      out[4 * i + 3] = (int16_t)((b3 >> 6) | (b4 << 2));
    }
    return;
  }

  if (d == 4) {
    for (int i = 0; i < N / 2; i++) {
      uint8_t byte = in[i];
      out[2 * i + 0] = (int16_t)(byte & 0x0Fu);
      out[2 * i + 1] = (int16_t)(byte >> 4);
    }
    return;
  }

  memset(out, 0, sizeof(poly256));
  uint32_t bitpos = 0;
  for (int i = 0; i < N; i++) {
    uint16_t val = 0;
    for (int j = 0; j < d; j++) {
      int bit = (in[bitpos >> 3] >> (bitpos & 7)) & 1;
      val |= (bit << j);
      bitpos++;
    }
    out[i] = (int16_t)val;
  }
}

static inline uint16_t compress_coeff_d10(int16_t x) {
  uint32_t n = (uint32_t)(uint16_t)x * 1024u + (Q / 2);
  return (uint16_t)((((uint64_t)n * 161271u) >> 29) & 0x03FFu);
}

static inline uint16_t compress_coeff_d4(int16_t x) {
  uint32_t n = (uint32_t)(uint16_t)x * 16u + (Q / 2);
  return (uint16_t)((((uint32_t)n * 315u) >> 20) & 0x000Fu);
}

#if defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
/* Round x * 2^10 / Q with round(2^41 / Q). For 0 <= x < Q the
 * multiplier error is below Q / 2^32, less than the minimum distance
 * 1 / (2Q) to a half integer. Pack two four-coefficient groups per TBL. */
static void compress_encode_poly_d10_neon(const poly256 x, uint8_t *out) {
  const int16x8_t shifts = {0, 2, 4, 6, 0, 2, 4, 6};
  const uint8x16_t low = {0, 2, 4, 6, 255, 8, 10, 12, 14, 255};
  const uint8x16_t high = {255, 1, 3, 5, 7, 255, 9, 11, 13, 15};
  for (int i = 0; i < N; i += 8) {
    int16x8_t v = vld1q_s16(x + i);
    int32x4_t a = vqrdmulhq_n_s32(vmovl_s16(vget_low_s16(v)), 660565712);
    int32x4_t b = vqrdmulhq_n_s32(vmovl_high_s16(v), 660565712);
    v = vandq_s16(vcombine_s16(vmovn_s32(a), vmovn_s32(b)), vdupq_n_s16(1023));
    uint8x16_t t = vreinterpretq_u8_s16(vshlq_s16(v, shifts));
    uint8x16_t packed = vorrq_u8(vqtbl1q_u8(t, low), vqtbl1q_u8(t, high));
    memcpy(out + 10 * (i / 8), &packed, 10);
  }
}

static void decompress_decode_poly_d10_neon(const uint8_t *in, poly256 out) {
  const uint8x16_t unpack = {0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9};
  const int16x8_t shifts = {0, -2, -4, -6, 0, -2, -4, -6};
  for (int i = 0; i < N; i += 8) {
    uint8x16_t bytes = vdupq_n_u8(0);
    memcpy(&bytes, in + 10 * (i / 8), 10);
    uint16x8_t words = vreinterpretq_u16_u8(vqtbl1q_u8(bytes, unpack));
    int16x8_t v = vreinterpretq_s16_u16(
        vandq_u16(vshlq_u16(words, shifts), vdupq_n_u16(1023)));
    /* Q / 1024 = 3 + 8224 / 32768. */
    vst1q_s16(out + i, vmlaq_n_s16(vqrdmulhq_n_s16(v, 8224), v, 3));
  }
}

/* For Compress_4, round 20159*x / 2^22. The multiplier error
 * (20159 - 2^26/Q) * x / 2^22 is below 1 / (2Q) for x < Q. */
static void compress_encode_poly_d4_neon(const poly256 x, uint8_t *out) {
  for (int i = 0; i < N; i += 16) {
    int16x8x2_t v = vld2q_s16(x + i);
    int16x8_t a = vrshrq_n_s16(vqdmulhq_n_s16(v.val[0], 20159), 7);
    int16x8_t b = vrshrq_n_s16(vqdmulhq_n_s16(v.val[1], 20159), 7);
    int16x8_t packed = vsliq_n_s16(a, b, 4);
    vst1_u8(out + i / 2, vmovn_u16(vreinterpretq_u16_s16(packed)));
  }
}

static void decompress_decode_poly_d4_neon(const uint8_t *in, poly256 out) {
  for (int i = 0; i < N; i += 16) {
    uint16x8_t bytes = vmovl_u8(vld1_u8(in + i / 2));
    uint16x8_t lo = vandq_u16(bytes, vdupq_n_u16(15));
    uint16x8_t hi = vshrq_n_u16(bytes, 4);
    int16x8x2_t v;
    v.val[0] = vreinterpretq_s16_u16(vrshrq_n_u16(vmulq_n_u16(lo, Q), 4));
    v.val[1] = vreinterpretq_s16_u16(vrshrq_n_u16(vmulq_n_u16(hi, Q), 4));
    vst2q_s16(out + i, v);
  }
}
#endif

/* AVX2 fused compression/encoding avoids scalar bit packing in ciphertext output. */
#if defined(__AVX2__)
static inline void compress_poly_d10_avx2(const poly256 x, uint16_t *out) {
  const __m256i v = MLKEM_AVX2_SET1_BARRETT_I16();
  const __m256i v8 = _mm256_slli_epi16(v, 3);
  const __m256i off = _mm256_set1_epi16(15);
  const __m256i shift = _mm256_set1_epi16(1 << 12);
  const __m256i mask = _mm256_set1_epi16(1023);
  const __m256i sign = _mm256_set1_epi16((int16_t)-32768);
  for (int i = 0; i < N; i += 16) {
    __m256i f0 = _mm256_loadu_si256((const __m256i *)(x + i));
    __m256i f1 = _mm256_mullo_epi16(f0, v8);
    __m256i f2 = _mm256_add_epi16(f0, off);
    f0 = _mm256_slli_epi16(f0, 3);
    f0 = _mm256_mulhi_epi16(f0, v);
    f1 = _mm256_cmpgt_epi16(_mm256_xor_si256(f2, sign),
                            _mm256_xor_si256(f1, sign));
    f1 = _mm256_srli_epi16(f1, 15);
    f0 = _mm256_sub_epi16(f0, f1);
    f0 = _mm256_mulhrs_epi16(f0, shift);
    f0 = _mm256_and_si256(f0, mask);
    _mm256_storeu_si256((__m256i *)(out + i), f0);
  }
}

static inline void compress_poly_d4_avx2(const poly256 x, uint16_t *out) {
  const __m256i v = MLKEM_AVX2_SET1_BARRETT_I16();
  const __m256i shift = _mm256_set1_epi16(1 << 9);
  const __m256i mask = _mm256_set1_epi16(15);
  for (int i = 0; i < N; i += 16) {
    __m256i f = _mm256_loadu_si256((const __m256i *)(x + i));
    f = _mm256_mulhi_epi16(f, v);
    f = _mm256_mulhrs_epi16(f, shift);
    f = _mm256_and_si256(f, mask);
    _mm256_storeu_si256((__m256i *)(out + i), f);
  }
}

static inline __m256i compress_poly_d10_vec_avx2(__m256i f0) {
  const __m256i v = MLKEM_AVX2_SET1_BARRETT_I16();
  const __m256i v8 = _mm256_slli_epi16(v, 3);
  const __m256i off = _mm256_set1_epi16(15);
  const __m256i shift = _mm256_set1_epi16(1 << 12);
  const __m256i mask = _mm256_set1_epi16(1023);
  const __m256i sign = _mm256_set1_epi16((int16_t)-32768);
  __m256i f1 = _mm256_mullo_epi16(f0, v8);
  __m256i f2 = _mm256_add_epi16(f0, off);
  f0 = _mm256_slli_epi16(f0, 3);
  f0 = _mm256_mulhi_epi16(f0, v);
  f1 = _mm256_cmpgt_epi16(_mm256_xor_si256(f2, sign),
                          _mm256_xor_si256(f1, sign));
  f1 = _mm256_srli_epi16(f1, 15);
  f0 = _mm256_sub_epi16(f0, f1);
  f0 = _mm256_mulhrs_epi16(f0, shift);
  return _mm256_and_si256(f0, mask);
}

static inline __m256i compress_poly_d4_vec_avx2(__m256i f) {
  const __m256i v = MLKEM_AVX2_SET1_BARRETT_I16();
  const __m256i shift = _mm256_set1_epi16(1 << 9);
  const __m256i mask = _mm256_set1_epi16(15);
  f = _mm256_mulhi_epi16(f, v);
  f = _mm256_mulhrs_epi16(f, shift);
  return _mm256_and_si256(f, mask);
}

#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
static inline void compress_encode_poly_d4x2_clang_avx2(
    __m256i f0, __m256i f1, uint8_t out[16]) {
  const __m256i shift2 = _mm256_set1_epi16((16 << 8) + 1);
  f0 = compress_poly_d4_vec_avx2(f0);
  f1 = compress_poly_d4_vec_avx2(f1);
  f0 = _mm256_packus_epi16(f0, f1);
  f0 = _mm256_maddubs_epi16(f0, shift2);
  f0 = _mm256_permute4x64_epi64(f0, 0xd8);
  __m128i lo = _mm256_castsi256_si128(f0);
  __m128i hi = _mm256_extracti128_si256(f0, 1);
  lo = _mm_packus_epi16(lo, hi);
  _mm_storeu_si128((__m128i *)(void *)out, lo);
}
#endif

static void compress_encode_poly_d10_avx2(const poly256 x, uint8_t *out) {
  const __m256i shift2 = _mm256_set1_epi64x(
      (1024LL << 48) + (1LL << 32) + (1024LL << 16) + 1);
  const __m256i sllvdidx = _mm256_set1_epi64x(12);
  const __m256i shufbidx = _mm256_set_epi8(
       8,  4,  3,  2,  1,  0, -1, -1,
      -1, -1, -1, -1, 12, 11, 10,  9,
      -1, -1, -1, -1, -1, -1, 12, 11,
      10,  9,  8,  4,  3,  2,  1,  0);

  for (int i = 0; i < N; i += 16) {
    __m256i f = _mm256_loadu_si256((const __m256i *)(x + i));
    f = compress_poly_d10_vec_avx2(f);
    f = _mm256_madd_epi16(f, shift2);
    f = _mm256_sllv_epi32(f, sllvdidx);
    f = _mm256_srli_epi64(f, 12);
    f = _mm256_shuffle_epi8(f, shufbidx);
    __m128i t0 = _mm256_castsi256_si128(f);
    __m128i t1 = _mm256_extracti128_si256(f, 1);
    t0 = _mm_blend_epi16(t0, t1, 0xE0);
    uint8_t *p = out + (size_t)(i / 16) * 20;
    _mm_storeu_si128((__m128i *)(void *)p, t0);
    _mm_storeu_si32((void *)(p + 16), t1);
  }
}

#if defined(__clang__) && defined(__AVX512F__) && defined(__AVX512BW__)
/* Keep Clang from expanding the same fixed d10 encoder three times. */
static MLKEM_NOINLINE __attribute__((minsize)) void
compress_encode_poly_d10x3_shared_clang_avx512(const poly256 x[K],
                                                uint8_t *out) {
#pragma clang loop unroll(disable)
  for (int i = 0; i < K; i++) {
    compress_encode_poly_d10_avx2(x[i], out + i * ((N * DU) / 8));
  }
}
#endif

#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
/* Keep the shared AVX2 encryption finish compact for the same fixed batch. */
static MLKEM_NOINLINE __attribute__((minsize)) void
compress_encode_poly_d10x3_shared_clang_avx2(const poly256 x[K],
                                              uint8_t *out) {
#pragma clang loop unroll(disable)
  for (int i = 0; i < K; i++) {
    compress_encode_poly_d10_avx2(x[i], out + i * ((N * DU) / 8));
  }
}
#endif

static void compress_encode_poly_d4_avx2(const poly256 x, uint8_t *out) {
  const __m256i shift2 = _mm256_set1_epi16((16 << 8) + 1);
  const __m256i permdidx = _mm256_set_epi32(7, 3, 6, 2, 5, 1, 4, 0);

  for (int i = 0; i < N; i += 64) {
    __m256i f0 = compress_poly_d4_vec_avx2(
        _mm256_loadu_si256((const __m256i *)(x + i + 0)));
    __m256i f1 = compress_poly_d4_vec_avx2(
        _mm256_loadu_si256((const __m256i *)(x + i + 16)));
    __m256i f2 = compress_poly_d4_vec_avx2(
        _mm256_loadu_si256((const __m256i *)(x + i + 32)));
    __m256i f3 = compress_poly_d4_vec_avx2(
        _mm256_loadu_si256((const __m256i *)(x + i + 48)));
    f0 = _mm256_packus_epi16(f0, f1);
    f2 = _mm256_packus_epi16(f2, f3);
    f0 = _mm256_maddubs_epi16(f0, shift2);
    f2 = _mm256_maddubs_epi16(f2, shift2);
    f0 = _mm256_packus_epi16(f0, f2);
    f0 = _mm256_permutevar8x32_epi32(f0, permdidx);
    _mm256_storeu_si256((__m256i *)(void *)(out + (size_t)(i / 64) * 32), f0);
  }
}
#endif

static void compress_poly(int d, const poly256 x, uint16_t *out) {
  if (d == 10) {
#if defined(__AVX2__) && defined(__AVX512F__)
    compress_poly_d10_avx2(x, out);
#else
    for (int i = 0; i < N; i++) {
      out[i] = compress_coeff_d10(x[i]);
    }
#endif
    return;
  }

  if (d == 4) {
#if defined(__AVX2__) && defined(__AVX512F__)
    compress_poly_d4_avx2(x, out);
#else
    for (int i = 0; i < N; i++) {
      out[i] = compress_coeff_d4(x[i]);
    }
#endif
    return;
  }

  for (int i = 0; i < N; i++) {
    int32_t tmp = x[i];
    int64_t big = ((int64_t)tmp * (1 << d) + Q / 2) / Q;
    out[i] = (uint16_t)(big & ((1 << d) - 1));
  }
}

#if defined(__AVX2__)
static inline __m256i decompress_d10_vec_avx2(__m256i v) {
  /* Exact: (3329*v + 512) >> 10 = 3*v + ((257*v + 512) >> 10). */
  const __m256i mul = _mm256_set1_epi16(8224);
  __m256i q3 = _mm256_add_epi16(v, _mm256_slli_epi16(v, 1));
  return _mm256_add_epi16(q3, _mm256_mulhrs_epi16(v, mul));
}

#if defined(__clang__) && defined(__AVX512F__) && defined(__AVX512BW__)
static MLKEM_NOINLINE void
#else
static void
#endif
decompress_decode_poly_d10_avx2(const uint8_t *in, poly256 out) {
  const __m256i shuf = _mm256_setr_epi8(
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9,
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9);
  const __m256i mask = _mm256_set1_epi16(0x03ff);

  for (int i = 0; i < N - 16; i += 16) {
    const uint8_t *p = in + (size_t)(i / 4) * 5;
    __m256i bytes = _mm256_castsi128_si256(
        _mm_loadu_si128((const __m128i *)(const void *)p));
    bytes = _mm256_inserti128_si256(
        bytes, _mm_loadu_si128((const __m128i *)(const void *)(p + 10)), 1);

    __m256i v = _mm256_shuffle_epi8(bytes, shuf);
    __m256i v2 = _mm256_srli_epi16(v, 2);
    __m256i v4 = _mm256_srli_epi16(v, 4);
    __m256i v6 = _mm256_srli_epi16(v, 6);
    v = _mm256_blend_epi16(v, v2, 0x22);
    v = _mm256_blend_epi16(v, v4, 0x44);
    v = _mm256_blend_epi16(v, v6, 0x88);
    v = _mm256_and_si256(v, mask);

    _mm256_storeu_si256((__m256i *)(out + i), decompress_d10_vec_avx2(v));
  }

  /* Build the final two 10-byte groups without reading past the buffer. */
  {
    const uint8_t *p = in + (size_t)((N - 16) / 4) * 5;
    __m128i hi = _mm_loadl_epi64((const __m128i *)(const void *)(p + 10));
    hi = _mm_insert_epi16(
        hi, (int)((uint16_t)p[18] | ((uint16_t)p[19] << 8)), 4);
    __m256i bytes = _mm256_castsi128_si256(
        _mm_loadu_si128((const __m128i *)(const void *)p));
    bytes = _mm256_inserti128_si256(bytes, hi, 1);

    __m256i v = _mm256_shuffle_epi8(bytes, shuf);
    __m256i v2 = _mm256_srli_epi16(v, 2);
    __m256i v4 = _mm256_srli_epi16(v, 4);
    __m256i v6 = _mm256_srli_epi16(v, 6);
    v = _mm256_blend_epi16(v, v2, 0x22);
    v = _mm256_blend_epi16(v, v4, 0x44);
    v = _mm256_blend_epi16(v, v6, 0x88);
    v = _mm256_and_si256(v, mask);

    _mm256_storeu_si256((__m256i *)(out + N - 16), decompress_d10_vec_avx2(v));
  }
}

/* Internal ciphertext decoder: kpke_decrypt() has already checked the full
 * ciphertext length, so the final d10 block may read into the following c2
 * bytes. Keep decompress_decode_poly_d10_avx2() as the exact-buffer-safe form. */
static void decompress_decode_poly_d10_ct_avx2(const uint8_t *in,
                                                poly256 out) {
  const __m256i shuf = _mm256_setr_epi8(
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9,
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9);
  const __m256i mask = _mm256_set1_epi16(0x03ff);

  for (int i = 0; i < N; i += 16) {
    const uint8_t *p = in + (size_t)(i / 4) * 5;
    __m256i bytes = _mm256_castsi128_si256(
        _mm_loadu_si128((const __m128i *)(const void *)p));
    bytes = _mm256_inserti128_si256(
        bytes, _mm_loadu_si128((const __m128i *)(const void *)(p + 10)), 1);

    __m256i v = _mm256_shuffle_epi8(bytes, shuf);
    __m256i v2 = _mm256_srli_epi16(v, 2);
    __m256i v4 = _mm256_srli_epi16(v, 4);
    __m256i v6 = _mm256_srli_epi16(v, 6);
    v = _mm256_blend_epi16(v, v2, 0x22);
    v = _mm256_blend_epi16(v, v4, 0x44);
    v = _mm256_blend_epi16(v, v6, 0x88);
    v = _mm256_and_si256(v, mask);

    _mm256_storeu_si256((__m256i *)(out + i), decompress_d10_vec_avx2(v));
  }
}

#if defined(__clang__) && !defined(__AVX512F__)
/* Name the enclosing K-polynomial object so one byte-wise loop can replace
 * Clang's three expanded decoder copies without crossing a subarray pointer. */
static MLKEM_CLANG_AVX2_NOINLINE_MINSIZE void
decompress_decode_poly_d10_ct_x3_avx2(const uint8_t *in,
                                      poly256 (*out)[K]) {
  const __m256i shuf = _mm256_setr_epi8(
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9,
      0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9);
  const __m256i mask = _mm256_set1_epi16(0x03ff);
  uint8_t *out_bytes = (uint8_t *)(void *)out;

  for (int i = 0; i < K * N; i += 16) {
    const uint8_t *p = in + (size_t)(i / 4) * 5;
    __m256i bytes = _mm256_castsi128_si256(
        _mm_loadu_si128((const __m128i *)(const void *)p));
    bytes = _mm256_inserti128_si256(
        bytes, _mm_loadu_si128((const __m128i *)(const void *)(p + 10)), 1);

    __m256i v = _mm256_shuffle_epi8(bytes, shuf);
    __m256i v2 = _mm256_srli_epi16(v, 2);
    __m256i v4 = _mm256_srli_epi16(v, 4);
    __m256i v6 = _mm256_srli_epi16(v, 6);
    v = _mm256_blend_epi16(v, v2, 0x22);
    v = _mm256_blend_epi16(v, v4, 0x44);
    v = _mm256_blend_epi16(v, v6, 0x88);
    v = _mm256_and_si256(v, mask);

    _mm256_storeu_si256((__m256i *)(void *)(out_bytes + 2 * i),
                        decompress_d10_vec_avx2(v));
  }
}
#endif

static inline __m256i decompress_d4_vec_avx2(__m256i v) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i half = _mm256_set1_epi16(8);
  v = _mm256_mullo_epi16(v, q);
  v = _mm256_add_epi16(v, half);
  return _mm256_srli_epi16(v, 4);
}

static void decompress_decode_poly_d4_avx2(const uint8_t *in, poly256 out) {
  const __m256i mask = _mm256_set1_epi16(0x0f);
  for (int i = 0; i < N; i += 32) {
    __m256i bytes = _mm256_cvtepu8_epi16(
        _mm_loadu_si128((const __m128i *)(const void *)(in + i / 2)));
    __m256i lo = _mm256_and_si256(bytes, mask);
    __m256i hi = _mm256_srli_epi16(bytes, 4);
    __m256i unpack0 = _mm256_unpacklo_epi16(lo, hi);
    __m256i unpack1 = _mm256_unpackhi_epi16(lo, hi);
    __m256i out0 = _mm256_permute2x128_si256(unpack0, unpack1, 0x20);
    __m256i out1 = _mm256_permute2x128_si256(unpack0, unpack1, 0x31);
    out0 = decompress_d4_vec_avx2(out0);
    out1 = decompress_d4_vec_avx2(out1);
    _mm256_storeu_si256((__m256i *)(out + i), out0);
    _mm256_storeu_si256((__m256i *)(out + i + 16), out1);
  }
}
#endif

static void decompress_poly(int d, const uint16_t *in, poly256 out) {
  if (d == 10) {
    for (int i = 0; i < N; i++) {
      out[i] = (int16_t)(((uint32_t)in[i] * Q + 512u) >> 10);
    }
    return;
  }

  if (d == 4) {
    for (int i = 0; i < N; i++) {
      out[i] = (int16_t)(((uint32_t)in[i] * Q + 8u) >> 4);
    }
    return;
  }

  for (int i = 0; i < N; i++) {
    int64_t val = in[i];
    int64_t big = (val * Q + (1 << (d - 1))) >> d;
    out[i] = (int16_t)(big % Q);
  }
}

static void decompress_decode_poly(int d, const uint8_t *in, poly256 out) {
  if (d == 10) {
#if defined(__AVX2__)
    decompress_decode_poly_d10_avx2(in, out);
#elif defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
    decompress_decode_poly_d10_neon(in, out);
#else
    for (int i = 0; i < N / 4; i++) {
      uint16_t b0 = in[5 * i + 0];
      uint16_t b1 = in[5 * i + 1];
      uint16_t b2 = in[5 * i + 2];
      uint16_t b3 = in[5 * i + 3];
      uint16_t b4 = in[5 * i + 4];
      uint16_t v0 = (uint16_t)(b0 | ((b1 & 0x03u) << 8));
      uint16_t v1 = (uint16_t)((b1 >> 2) | ((b2 & 0x0Fu) << 6));
      uint16_t v2 = (uint16_t)((b2 >> 4) | ((b3 & 0x3Fu) << 4));
      uint16_t v3 = (uint16_t)((b3 >> 6) | (b4 << 2));
      out[4 * i + 0] = (int16_t)(((uint32_t)v0 * Q + 512u) >> 10);
      out[4 * i + 1] = (int16_t)(((uint32_t)v1 * Q + 512u) >> 10);
      out[4 * i + 2] = (int16_t)(((uint32_t)v2 * Q + 512u) >> 10);
      out[4 * i + 3] = (int16_t)(((uint32_t)v3 * Q + 512u) >> 10);
    }
#endif
    return;
  }

  if (d == 4) {
#if defined(__AVX2__)
    decompress_decode_poly_d4_avx2(in, out);
#elif defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
    decompress_decode_poly_d4_neon(in, out);
#else
    for (int i = 0; i < N / 2; i++) {
      uint8_t byte = in[i];
      uint16_t v0 = (uint16_t)(byte & 0x0Fu);
      uint16_t v1 = (uint16_t)(byte >> 4);
      out[2 * i + 0] = (int16_t)(((uint32_t)v0 * Q + 8u) >> 4);
      out[2 * i + 1] = (int16_t)(((uint32_t)v1 * Q + 8u) >> 4);
    }
#endif
    return;
  }

  uint16_t decoded[N];
  byte_decode(d, in, (int16_t *)decoded);
  decompress_poly(d, decoded, out);
}

/**
 * =============================================================================
 * 6) K-PKE (Keygen, Encrypt, Decrypt)
 * =============================================================================
 */
/* With the internal caches compiled out (the product build) these buffers are
   only scratch: the matrix sampler writes the ahat matrix into
   kpke_public_cache_ahat on every call.  They are then thread-local, so
   concurrent calls do not share them.  With the caches enabled they are a
   cache and stay shared, which is why that configuration is single-threaded. */
#if defined(BABY_MLKEM_DISABLE_INTERNAL_CACHES)
#define MLKEM_CACHE_BUF MLKEM_SCRATCH
#else
#define MLKEM_CACHE_BUF
#endif

static MLKEM_CACHE_BUF poly256 kpke_public_cache_that[K];
static MLKEM_CACHE_BUF poly256 kpke_public_cache_ahat[K][K];
static MLKEM_CACHE_BUF uint8_t kpke_public_cache_ek[K * 384 + 32];
static int kpke_public_cache_valid = 0;
static uint64_t kpke_public_cache_generation = 0;

static MLKEM_CACHE_BUF uint8_t mlkem_ek_hash_cache_input[K * 384 + 32];
static MLKEM_CACHE_BUF uint8_t mlkem_ek_hash_cache_output[32];
static int mlkem_ek_hash_cache_valid = 0;
static uint64_t mlkem_ek_hash_cache_generation = 0;
static uint64_t mlkem_cache_generation_counter = 1;
#if defined(BABY_MLKEM_DISABLE_INTERNAL_CACHES)
#define MLKEM_INTERNAL_CACHES_ENABLED 0
#else
static int mlkem_internal_caches_enabled = 1;
#define MLKEM_INTERNAL_CACHES_ENABLED mlkem_internal_caches_enabled
#endif

static void mlkem_clear_internal_caches(void) {
#if !defined(BABY_MLKEM_DISABLE_INTERNAL_CACHES)
  kpke_public_cache_valid = 0;
  kpke_public_cache_generation = 0;
  mlkem_ek_hash_cache_valid = 0;
  mlkem_ek_hash_cache_generation = 0;
#endif
}

static void mlkem_set_internal_caches_enabled(int enabled) {
#if defined(BABY_MLKEM_DISABLE_INTERNAL_CACHES)
  (void)enabled;
#else
  mlkem_internal_caches_enabled = enabled != 0;
  if (!MLKEM_INTERNAL_CACHES_ENABLED) {
    mlkem_clear_internal_caches();
  }
#endif
}

static uint64_t mlkem_next_cache_generation(void) {
  uint64_t generation = mlkem_cache_generation_counter++;
  if (generation == 0) {
    generation = mlkem_cache_generation_counter++;
  }
  return generation;
}

static void kpke_public_cache_store(const uint8_t *ek_pke,
                                    const poly256 that[K],
                                    const poly256 ahat[K][K],
                                    uint64_t ek_generation) {
  if (!MLKEM_INTERNAL_CACHES_ENABLED) return;
  memcpy(kpke_public_cache_that, that, sizeof(kpke_public_cache_that));
  memcpy(kpke_public_cache_ahat, ahat, sizeof(kpke_public_cache_ahat));
  memcpy(kpke_public_cache_ek, ek_pke, sizeof(kpke_public_cache_ek));
  kpke_public_cache_valid = 1;
  kpke_public_cache_generation = ek_generation;
}

static void kpke_public_cache_finish_generated(const uint8_t *ek_pke,
                                               uint64_t ek_generation) {
  if (!MLKEM_INTERNAL_CACHES_ENABLED) return;
  memcpy(kpke_public_cache_ek, ek_pke, sizeof(kpke_public_cache_ek));
  kpke_public_cache_valid = 1;
  kpke_public_cache_generation = ek_generation;
}

static void mlkem_ek_hash_cache_store(const uint8_t *ek,
                                      const uint8_t h[32]) {
  if (!MLKEM_INTERNAL_CACHES_ENABLED) return;
  memcpy(mlkem_ek_hash_cache_input, ek, sizeof(mlkem_ek_hash_cache_input));
  memcpy(mlkem_ek_hash_cache_output, h, sizeof(mlkem_ek_hash_cache_output));
  mlkem_ek_hash_cache_valid = 1;
  mlkem_ek_hash_cache_generation = mlkem_next_cache_generation();
}

#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
/* Share uncached public-key decode and matrix setup across encaps/decaps. */
static MLKEM_NOINLINE __attribute__((minsize)) void
kpke_prepare_public_hash_no_cache_shared_clang_avx512(
    const uint8_t *ek_pke, const uint8_t *in0, const uint8_t *in1,
    uint8_t *hash, int public_key_hash) {
  const uint8_t *rho = ek_pke + K * 384;
  for (int i = 0; i < K; i++) {
    byte_decode_d12_avx2(ek_pke + i * 384, kpke_public_cache_that[i]);
  }
  sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                     kpke_public_cache_ahat[0][1],
                     kpke_public_cache_ahat[0][2],
                     kpke_public_cache_ahat[1][0],
                     kpke_public_cache_ahat[1][1],
                     kpke_public_cache_ahat[1][2],
                     kpke_public_cache_ahat[2][0],
                     kpke_public_cache_ahat[2][1]);
  sha3_sample_ntt_tail_shared_clang_avx512(
      in0, in1, rho, kpke_public_cache_ahat[2][2], hash, public_key_hash);
}
#endif

/* Keep cold public-key preparation out of cache-hit encapsulation. */
#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
static MLKEM_ALWAYS_INLINE void kpke_prepare_public_no_cache(
    const uint8_t *ek_pke, uint8_t h[32]) {
  kpke_prepare_public_hash_no_cache_shared_clang_avx512(
      ek_pke, ek_pke, NULL, h, 1);
}
#else
static MLKEM_NOINLINE void kpke_prepare_public_no_cache(
    const uint8_t *ek_pke, uint8_t h[32]) {
  const uint8_t *rho = ek_pke + K * 384;
#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
  byte_decode_d12_x3_avx2(ek_pke, &kpke_public_cache_that);
#else
  for (int i = 0; i < K; i++) {
    byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
  }
#endif

#if defined(__AVX2__)
#if defined(__AVX512F__)
  sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                     kpke_public_cache_ahat[0][1],
                     kpke_public_cache_ahat[0][2],
                     kpke_public_cache_ahat[1][0],
                     kpke_public_cache_ahat[1][1],
                     kpke_public_cache_ahat[1][2],
                     kpke_public_cache_ahat[2][0],
                     kpke_public_cache_ahat[2][1]);
  sha3_256_sample_ntt_tail_avx2(
      ek_pke, rho, kpke_public_cache_ahat[2][2], h);
#else
  sha3_256_sample_matrix_x3_avx2(
      ek_pke, rho, kpke_public_cache_ahat, h);
#endif
#elif defined(MLKEM_HAVE_ARM_SHA3)
  sample_matrix_hash_neon(rho, ek_pke, NULL, kpke_public_cache_ahat, h);
#else
  sha3_256(ek_pke, K * 384 + 32, h);
  sample_matrix(rho, kpke_public_cache_ahat);
#endif
}
#endif

#if defined(__AVX2__)
static void mlkem_keygen_matrix_noise_avx2(
    const uint8_t sigma[32], const uint8_t rho[32],
    poly256 ahat[K][K], poly256 shat[K], poly256 ehat[K]);
#endif

#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
static MLKEM_ALWAYS_INLINE void kpke_prepare_public_ghash_no_cache(
    const uint8_t *ek_pke, const uint8_t *in0, const uint8_t *in1,
    uint8_t ghash[64]) {
  kpke_prepare_public_hash_no_cache_shared_clang_avx512(
      ek_pke, in0, in1, ghash, 0);
}
#else
static void kpke_prepare_public_ghash_no_cache(
    const uint8_t *ek_pke, const uint8_t *in0, const uint8_t *in1,
    uint8_t ghash[64]) {
  const uint8_t *rho = ek_pke + K * 384;
  for (int i = 0; i < K; i++) {
    byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
  }

#if defined(__AVX2__)
#if defined(__AVX512F__)
  sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                     kpke_public_cache_ahat[0][1],
                     kpke_public_cache_ahat[0][2],
                     kpke_public_cache_ahat[1][0],
                     kpke_public_cache_ahat[1][1],
                     kpke_public_cache_ahat[1][2],
                     kpke_public_cache_ahat[2][0],
                     kpke_public_cache_ahat[2][1]);
#else
  const uint8_t r0[4] = {0, 0, 0, 1};
  const uint8_t c0[4] = {0, 1, 2, 0};
  const uint8_t r1[4] = {1, 1, 2, 2};
  const uint8_t c1[4] = {1, 2, 0, 1};
  sample_ntt4(rho, r0, c0, kpke_public_cache_ahat[0][0],
              kpke_public_cache_ahat[0][1], kpke_public_cache_ahat[0][2],
              kpke_public_cache_ahat[1][0]);
  sample_ntt4(rho, r1, c1, kpke_public_cache_ahat[1][1],
              kpke_public_cache_ahat[1][2], kpke_public_cache_ahat[2][0],
              kpke_public_cache_ahat[2][1]);
#endif
  sha3_512_sample_ntt_tail_avx2(in0, in1, rho, kpke_public_cache_ahat[2][2],
                                ghash);
#else
  uint8_t inbuf[64];
  memcpy(inbuf, in0, 32);
  memcpy(inbuf + 32, in1, 32);
  pq_sha3_512_mlkem(ghash, inbuf, 64);
  MLKEM_WIPE(inbuf);
  sample_matrix(rho, kpke_public_cache_ahat);
#endif
}
#endif

#if defined(BABY_MLKEM_DISABLE_INTERNAL_CACHES) && defined(__clang__) && \
    defined(__AVX512F__)
/* Preserve the fast L1 set coloring after cache-only BSS is removed. */
static uint8_t mlkem_no_cache_bss_pad[80] __attribute__((used, retain));
#endif

static void kpke_keygen(const uint8_t *seed, uint8_t *ek_pke, uint8_t *dk_pke) {
  ensure_ntt_roots();
  /* FIPS 203 K-PKE.KeyGen: (rho || sigma) = G(d || k). */
  uint8_t domain_seed[33];
  uint8_t ghash[64];
  memcpy(domain_seed, seed, 32);
  domain_seed[32] = (uint8_t)K;
  pq_sha3_512_mlkem(ghash, domain_seed, sizeof(domain_seed));
  MLKEM_WIPE(domain_seed);
  const uint8_t *rho = ghash;
  const uint8_t *sigma = ghash + 32;

  /* s-hat, e-hat => each K polynomials => ntt(...) */
  static MLKEM_SCRATCH poly256 shat[K], ehat[K];

#if defined(__AVX2__) && defined(__AVX512F__)
  sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                     kpke_public_cache_ahat[0][1],
                     kpke_public_cache_ahat[0][2],
                     kpke_public_cache_ahat[1][0],
                     kpke_public_cache_ahat[1][1],
                     kpke_public_cache_ahat[1][2],
                     kpke_public_cache_ahat[2][0],
                     kpke_public_cache_ahat[2][1]);
  mlkem_keygen_prf_cbd_eta2_32_sample_tail_avx512(
      sigma, rho, kpke_public_cache_ahat[2][2],
      shat[0], shat[1], shat[2], ehat[0], ehat[1], ehat[2]);
#if defined(__GNUC__) && defined(__AVX512BW__) && defined(__clang__)
  keygen_ntt6_mixed_shared_clang_avx512(shat, ehat);
#else
  for (int i = 0; i < K; i++) {
#if defined(__GNUC__) && defined(__AVX512BW__)
    ntt_full_mont_lazy_raw_avx512(shat[i]);
#else
    ntt(shat[i], shat[i]);
    byte_encode(12, shat[i], dk_pke + i * 384);
#endif
    ntt(ehat[i], ehat[i]);
  }
#endif
#elif defined(__AVX2__)
  mlkem_keygen_matrix_noise_avx2(sigma, rho, kpke_public_cache_ahat,
                                 shat, ehat);
  for (int i = 0; i < K; i++) {
    ntt(shat[i], shat[i]);
    byte_encode(12, shat[i], dk_pke + i * 384);
    ntt(ehat[i], ehat[i]);
  }
#else
  /* ahat => KxK polynomials */
  sample_matrix(rho, kpke_public_cache_ahat);
  for (int i = 0; i < K; i++) {
#if defined(MLKEM_HAVE_ARM_SHA3)
    sample_noise_pair_neon(sigma, i, shat[i], ehat[i]);
#else
    uint8_t prfout[64 * ETA1];
    mlkem_prf(ETA1, sigma, 32, (uint8_t)i, prfout);
    sample_poly_cbd(ETA1, prfout, shat[i]);
    mlkem_prf(ETA1, sigma, 32, (uint8_t)(i + K), prfout);
    sample_poly_cbd(ETA1, prfout, ehat[i]);
    MLKEM_WIPE(prfout);
#endif
    ntt(shat[i], shat[i]);
    byte_encode(12, shat[i], dk_pke + i * 384);
    ntt(ehat[i], ehat[i]);
  }
#endif

  /* that[i] = sum_j(ahat[j][i] * shat[j]) + ehat[i], in NTT domain. */
#if defined(__GNUC__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
#if defined(__clang__)
  ntt_mul_acc3_cols3_fused_final_encode_add_madd512_avx512(
      kpke_public_cache_ahat, shat, ehat, kpke_public_cache_that, dk_pke,
      ek_pke);
#else
  ntt_mul_acc3_cols3_fused_final_encode_madd512_avx512(
      kpke_public_cache_ahat, shat, kpke_public_cache_that, dk_pke);
  for (int i = 0; i < K; i++) {
    ntt_add(kpke_public_cache_that[i], ehat[i],
            kpke_public_cache_that[i]);
    byte_encode(12, kpke_public_cache_that[i], ek_pke + i * 384);
  }
#endif
#else
  for (int i = 0; i < K; i++) {
    ntt_mul_acc3_factored_gamma(kpke_public_cache_ahat[0][i], shat[0],
                                kpke_public_cache_ahat[1][i], shat[1],
                                kpke_public_cache_ahat[2][i], shat[2],
                                kpke_public_cache_that[i]);
    ntt_add(kpke_public_cache_that[i], ehat[i], kpke_public_cache_that[i]);
    byte_encode(12, kpke_public_cache_that[i], ek_pke + i * 384);
  }
#endif

  /* ek_pke = encode(that[0..K-1], 12 bits each) + rho(32 bytes). */
  memcpy(ek_pke + K * 384, rho, 32);

  MLKEM_WIPE(ghash);
  MLKEM_WIPE(shat);
  MLKEM_WIPE(ehat);
  kpke_public_cache_finish_generated(ek_pke, 0);
}

#if defined(__AVX2__)
static inline void mlkem_add_message_to_poly_vec_avx2(__m256i m,
                                                       int16_t *out) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  __m256i x = _mm256_loadu_si256((const __m256i *)(const void *)out);
  x = _mm256_add_epi16(x, m);
  __m256i ge_q = _mm256_cmpgt_epi16(x, q_minus_1);
  x = _mm256_sub_epi16(x, _mm256_and_si256(ge_q, q));
  _mm256_storeu_si256((__m256i *)(void *)out, x);
}
#endif

static inline void mlkem_add_message_to_poly(const uint8_t msg[32],
                                             poly256 out) {
#if defined(__AVX512F__) && defined(__AVX512BW__)
  const __m512i q = _mm512_set1_epi16(Q);
  const __m512i q_minus_1 = _mm512_set1_epi16(Q - 1);
  const __m512i hqs = _mm512_set1_epi16((Q + 1) / 2);
  for (int block = 0; block < 8; block++) {
    __mmask32 bits = (__mmask32)load32_le(msg + 4 * block);
    __m512i m = _mm512_maskz_mov_epi16(bits, hqs);
    __m512i x = _mm512_loadu_si512((const void *)(out + 32 * block));
    x = _mm512_add_epi16(x, m);
    __mmask32 ge_q = _mm512_cmpgt_epi16_mask(x, q_minus_1);
    x = _mm512_mask_sub_epi16(x, ge_q, x, q);
    _mm512_storeu_si512((void *)(out + 32 * block), x);
  }
#elif defined(__AVX2__)
  __m256i f, g0, g1, g2, g3, h0, h1, h2, h3;
  const __m256i shift = _mm256_broadcastsi128_si256(_mm_set_epi32(0, 1, 2, 3));
  const __m256i idx = _mm256_broadcastsi128_si256(
      _mm_set_epi8(15, 14, 11, 10, 7, 6, 3, 2,
                   13, 12, 9, 8, 5, 4, 1, 0));
  const __m256i hqs = _mm256_set1_epi16((Q + 1) / 2);

#define ADDMSG64(i)                                                            \
  do {                                                                         \
    g3 = _mm256_shuffle_epi32(f, 0x55 * (i));                                  \
    g3 = _mm256_sllv_epi32(g3, shift);                                         \
    g3 = _mm256_shuffle_epi8(g3, idx);                                         \
    g0 = _mm256_slli_epi16(g3, 12);                                            \
    g1 = _mm256_slli_epi16(g3, 8);                                             \
    g2 = _mm256_slli_epi16(g3, 4);                                             \
    g0 = _mm256_srai_epi16(g0, 15);                                            \
    g1 = _mm256_srai_epi16(g1, 15);                                            \
    g2 = _mm256_srai_epi16(g2, 15);                                            \
    g3 = _mm256_srai_epi16(g3, 15);                                            \
    g0 = _mm256_and_si256(g0, hqs);                                            \
    g1 = _mm256_and_si256(g1, hqs);                                            \
    g2 = _mm256_and_si256(g2, hqs);                                            \
    g3 = _mm256_and_si256(g3, hqs);                                            \
    h0 = _mm256_unpacklo_epi64(g0, g1);                                        \
    h2 = _mm256_unpackhi_epi64(g0, g1);                                        \
    h1 = _mm256_unpacklo_epi64(g2, g3);                                        \
    h3 = _mm256_unpackhi_epi64(g2, g3);                                        \
    g0 = _mm256_permute2x128_si256(h0, h1, 0x20);                              \
    g2 = _mm256_permute2x128_si256(h0, h1, 0x31);                              \
    g1 = _mm256_permute2x128_si256(h2, h3, 0x20);                              \
    g3 = _mm256_permute2x128_si256(h2, h3, 0x31);                              \
    mlkem_add_message_to_poly_vec_avx2(                                        \
        g0, out + 16 * (0 + 2 * (i) + 0));                                     \
    mlkem_add_message_to_poly_vec_avx2(                                        \
        g1, out + 16 * (0 + 2 * (i) + 1));                                     \
    mlkem_add_message_to_poly_vec_avx2(                                        \
        g2, out + 16 * (8 + 2 * (i) + 0));                                     \
    mlkem_add_message_to_poly_vec_avx2(                                        \
        g3, out + 16 * (8 + 2 * (i) + 1));                                     \
  } while (0)

  f = _mm256_loadu_si256((const __m256i *)(const void *)msg);
  ADDMSG64(0);
  ADDMSG64(1);
  ADDMSG64(2);
  ADDMSG64(3);
#undef ADDMSG64
#else
  for (int i = 0; i < 256; i++) {
    uint32_t bit = (msg[i >> 3] >> (i & 7)) & 1u;
    uint32_t mask = mlkem_value_barrier(0u - bit);
    out[i] = mod_q_add_i16(out[i], (int16_t)(mask & ((Q + 1) / 2)));
  }
#endif
}

#if defined(__AVX2__) && !defined(__AVX512F__) && defined(__clang__)
/* The final d4 output only needs a canonical value modulo Q. This bounded
 * input is nonnegative and below 3Q, so two conditional subtractions replace
 * the general signed Barrett reduction. */
static MLKEM_ALWAYS_INLINE __m256i
ntt_canonicalize_0_8321_i16x16_clang_avx2(__m256i v) {
  const __m256i q = MLKEM_AVX2_SET1_Q_I16();
  const __m256i q_minus_1 = MLKEM_AVX2_SET1_Q_MINUS_1_I16();
  __m256i ge_q = _mm256_cmpgt_epi16(v, q_minus_1);
  v = _mm256_sub_epi16(v, _mm256_and_si256(ge_q, q));
  ge_q = _mm256_cmpgt_epi16(v, q_minus_1);
  return _mm256_sub_epi16(v, _mm256_and_si256(ge_q, q));
}

static MLKEM_ALWAYS_INLINE void
ntt_inv_add_message_mont_final_block_clang_avx2(
    const poly256 add, const uint8_t msg[32], const poly256 out, int k,
    __m256i bit, __m256i hqs, __m256i zero,
    __m256i *result0, __m256i *result1) {
  uint16_t bits0, bits1;
  memcpy(&bits0, msg + k / 8, sizeof(bits0));
  memcpy(&bits1, msg + 16 + k / 8, sizeof(bits1));
  __m256i mu0 = _mm256_and_si256(_mm256_set1_epi16((int16_t)bits0), bit);
  __m256i mu1 = _mm256_and_si256(_mm256_set1_epi16((int16_t)bits1), bit);
  mu0 = _mm256_andnot_si256(_mm256_cmpeq_epi16(mu0, zero), hqs);
  mu1 = _mm256_andnot_si256(_mm256_cmpeq_epi16(mu1, zero), hqs);

  __m256i a = _mm256_loadu_si256(
      (const __m256i *)(const void *)(out + k));
  __m256i b = _mm256_loadu_si256(
      (const __m256i *)(const void *)(out + N / 2 + k));
  __m256i scaled0, scaled1;
  ntt_inv_mont_scale_pair_i16x16(a, b, &scaled0, &scaled1);
  __m256i add0 = _mm256_loadu_si256(
      (const __m256i *)(const void *)(add + k));
  __m256i add1 = _mm256_loadu_si256(
      (const __m256i *)(const void *)(add + N / 2 + k));
  *result0 = ntt_canonicalize_0_8321_i16x16_clang_avx2(
      _mm256_add_epi16(_mm256_add_epi16(scaled0, add0), mu0));
  *result1 = ntt_canonicalize_0_8321_i16x16_clang_avx2(
      _mm256_add_epi16(_mm256_add_epi16(scaled1, add1), mu1));
}

/* e2 and the final v coefficients are dead after ciphertext output. Fuse the
 * message, inverse-final add, and d4 encode so v is not stored and reloaded.
 * The largest pre-reduction sum is 2*(Q-1)+(Q+1)/2 = 8321. */
static inline void ntt_inv_add_message_mont_final_encode_d4_clang_avx2(
    const poly256 add, const uint8_t msg[32], poly256 out,
    uint8_t encoded[N / 2]) {
  const __m256i bit = _mm256_setr_epi16(
      1, 2, 4, 8, 16, 32, 64, 128,
      256, 512, 1024, 2048, 4096, 8192, 16384, INT16_MIN);
  const __m256i hqs = _mm256_set1_epi16((Q + 1) / 2);
  const __m256i zero = _mm256_setzero_si256();

  ntt_inv_mont_before_final_avx2(out);
#pragma clang loop unroll(disable)
  for (int j = 0; j < N / 2; j += 32) {
    __m256i lo0, hi0, lo1, hi1;
    ntt_inv_add_message_mont_final_block_clang_avx2(
        add, msg, out, j, bit, hqs, zero, &lo0, &hi0);
    ntt_inv_add_message_mont_final_block_clang_avx2(
        add, msg, out, j + 16, bit, hqs, zero, &lo1, &hi1);
    compress_encode_poly_d4x2_clang_avx2(lo0, lo1, encoded + j / 2);
    compress_encode_poly_d4x2_clang_avx2(
        hi0, hi1, encoded + (N / 2 + j) / 2);
  }
}
#endif

#if defined(__AVX2__) && !defined(__AVX512F__)
static MLKEM_ALWAYS_INLINE void
mlkem_encrypt_noise3_matrix1_set_noise_avx2(
    __m256i st[25], __m256i parity[5], const uint8_t seed[32],
    uint8_t nonce) {
  const __m256i matrix_lane = _mm256_set_epi64x(0, 0, 0, -1LL);

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_and_si256(st[word], matrix_lane);
  }
  for (int column = 0; column < 5; column++) {
    parity[column] = _mm256_and_si256(parity[column], matrix_lane);
  }
  for (int word = 0; word < 4; word++) {
    uint64_t seed_word = load64_le(seed + 8 * word);
    st[word] = _mm256_or_si256(
        st[word], _mm256_set_epi64x((long long)seed_word,
                                    (long long)seed_word,
                                    (long long)seed_word, 0));
  }
  st[4] = _mm256_or_si256(
      st[4], _mm256_set_epi64x(
                 (long long)((uint64_t)(nonce + 2) | (0x1FULL << 8)),
                 (long long)((uint64_t)(nonce + 1) | (0x1FULL << 8)),
                 (long long)((uint64_t)nonce | (0x1FULL << 8)), 0));
  st[16] = _mm256_or_si256(
      st[16], _mm256_set_epi64x((long long)(0x80ULL << 56),
                                (long long)(0x80ULL << 56),
                                (long long)(0x80ULL << 56), 0));

  uint64_t seed0 = load64_le(seed + 0);
  uint64_t seed1 = load64_le(seed + 8) ^ (0x80ULL << 56);
  uint64_t seed2 = load64_le(seed + 16);
  uint64_t seed3 = load64_le(seed + 24);
  parity[0] = _mm256_or_si256(
      parity[0], _mm256_set_epi64x((long long)seed0, (long long)seed0,
                                   (long long)seed0, 0));
  parity[1] = _mm256_or_si256(
      parity[1], _mm256_set_epi64x((long long)seed1, (long long)seed1,
                                   (long long)seed1, 0));
  parity[2] = _mm256_or_si256(
      parity[2], _mm256_set_epi64x((long long)seed2, (long long)seed2,
                                   (long long)seed2, 0));
  parity[3] = _mm256_or_si256(
      parity[3], _mm256_set_epi64x((long long)seed3, (long long)seed3,
                                   (long long)seed3, 0));
  parity[4] = _mm256_or_si256(
      parity[4], _mm256_set_epi64x(
                     (long long)((uint64_t)(nonce + 2) | (0x1FULL << 8)),
                     (long long)((uint64_t)(nonce + 1) | (0x1FULL << 8)),
                     (long long)((uint64_t)nonce | (0x1FULL << 8)), 0));
}

static MLKEM_ALWAYS_INLINE void mlkem_encrypt_noise3_store_avx2(
    const __m256i st[25], poly256 out0, poly256 out1, poly256 out2) {
  for (int word = 0; word < 16; word++) {
    __m128i lo = _mm256_castsi256_si128(st[word]);
    __m128i hi = _mm256_extracti128_si256(st[word], 1);
    sample_poly_cbd_eta2_store1_avx2(_mm_srli_si128(lo, 8),
                                     out0 + 16 * word);
    sample_poly_cbd_eta2_store2_avx2(hi, out1 + 16 * word,
                                     out2 + 16 * word);
  }
}

static MLKEM_ALWAYS_INLINE void mlkem_encrypt_noise1_store_lane1_avx2(
    const __m256i st[25], poly256 out) {
  for (int word = 0; word < 16; word++) {
    sample_poly_cbd_eta2_store1_avx2(
        _mm_srli_si128(_mm256_castsi256_si128(st[word]), 8),
        out + 16 * word);
  }
}

static MLKEM_ALWAYS_INLINE void mlkem_encrypt_tail_lane0_store_block_avx2(
    uint64_t stream[63], int block, const __m256i st[25]) {
  for (int word = 0; word < 21; word++) {
    stream[(size_t)block * 21 + (size_t)word] =
        keccak_lane0_u64(st[word]);
  }
}

/* Complete the uncached matrix/noise schedule at its nine-x4 lower bound. */
static MLKEM_NOINLINE void mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx2(
    const uint8_t seed[32], const uint8_t rho[32], poly256 tail,
    poly256 r0, poly256 r1, poly256 r2, poly256 e10,
    poly256 e11, poly256 e12, poly256 e2);
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
/* Shared with the uncached mixed matrix/noise producer below. */
static MLKEM_SCRATCH poly256 rhat[K];
static MLKEM_SCRATCH int8_t e1_i8[K][N];
static MLKEM_SCRATCH int8_t e2_i8[N];
#elif defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__clang__)
/* Clang keeps canonical fallbacks and compact ML-KEM noise side by side. */
static MLKEM_SCRATCH poly256 rhat[K];
static MLKEM_SCRATCH poly256 e1[K];
static MLKEM_SCRATCH poly256 e2;
static MLKEM_SCRATCH int8_t e1_i8[K][N];
static MLKEM_SCRATCH int8_t e2_i8[N];
static MLKEM_SCRATCH int eta2_i8_prepared;
#endif

#if defined(__AVX2__) && !defined(__AVX512F__) && defined(__clang__)
/* Clang otherwise duplicates this finish path in encapsulation and decapsulation. */
static MLKEM_NOINLINE void kpke_encrypt_finish_avx2(
    const uint8_t *restrict m, size_t mlen, uint8_t *restrict out_c,
    int16_t (*restrict rhat_arg)[N], int16_t (*restrict e1_arg)[N],
    int16_t *restrict e2_arg) {
  static MLKEM_SCRATCH poly256 u[K];
  static MLKEM_SCRATCH poly256 v;

  for (int i = 0; i < K; i++) {
    ntt_lazy_mul_input_avx2(rhat_arg[i], rhat_arg[i]);
  }
  ntt_mul_acc4_madd_avx2(kpke_public_cache_ahat, kpke_public_cache_that,
                          rhat_arg, u, v);
#pragma clang loop unroll(disable)
  for (int i = 0; i < K; i++) {
    ntt_inv_add_inplace(e1_arg[i], u[i]);
  }

  if (mlen == 32) {
    ntt_inv_add_message_mont_final_encode_d4_clang_avx2(
        e2_arg, m, v, out_c + K * ((N * DU) / 8));
  } else {
    ntt_inv_add_v_inplace(e2_arg, v);
  }

  uint8_t *p = out_c;
  compress_encode_poly_d10x3_shared_clang_avx2(u, p);
  p += K * ((N * DU) / 8);
  if (mlen != 32) {
    compress_encode_poly_d4_avx2(v, p);
  }
  MLKEM_WIPE(u);
  MLKEM_WIPE(v);
}
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
static inline void kpke_encrypt_prepared_public_impl(
    const uint8_t *m, size_t mlen, const uint8_t *r, size_t rlen,
    uint8_t *out_c, int eta2_i8_prepared) {
#else
#if defined(__clang__) && defined(__AVX2__) && defined(__AVX512F__) && \
    defined(__AVX512BW__)
#define MLKEM_PREPARED_ENCRYPT_MINSIZE __attribute__((minsize))
#else
#define MLKEM_PREPARED_ENCRYPT_MINSIZE
#endif
static inline MLKEM_PREPARED_ENCRYPT_MINSIZE void
kpke_encrypt_prepared_public(const uint8_t *m, size_t mlen,
                                         const uint8_t *r, size_t rlen,
                                         uint8_t *out_c) {
#endif
  ensure_ntt_roots();
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  (void)eta2_i8_prepared;
#elif !(defined(__AVX2__) && defined(__AVX512F__) && \
        defined(__AVX512BW__) && defined(__clang__))
  /* rhat => K polynomials => ntt(...) */
  static MLKEM_SCRATCH poly256 rhat[K];
#endif
#if !(defined(__AVX2__) && defined(__AVX512F__) && \
      defined(__AVX512BW__) && defined(__clang__))
  /* e1 => K polynomials => sample_poly_cbd(ETA2, prf(r,i+K)) */
  static MLKEM_SCRATCH poly256 e1[K];
  /* e2 => 1 polynomial => sample_poly_cbd(ETA2, prf(r,2K)) */
  static MLKEM_SCRATCH poly256 e2;
#endif
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__)
  int eta2_i8_noise = 0;
#endif
#if defined(__AVX2__)
#if defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  if (eta2_i8_prepared) {
    eta2_i8_noise = 1;
  } else
#elif defined(__AVX512F__) && defined(__AVX512BW__) && defined(__clang__)
  if (eta2_i8_prepared) {
    eta2_i8_prepared = 0;
    eta2_i8_noise = 1;
  } else
#endif
  if (rlen == 32) {
#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__GNUC__)
    if (mlen == 32) {
      const uint8_t nonce[8] = {0, 1, 2, 3, 4, 5, 6, 0};
      mlkem_prf_cbd_eta2x3x4_i8_32(
          r, nonce, rhat[0], rhat[1], rhat[2],
          e1_i8[0], e1_i8[1], e1_i8[2], e2_i8);
      eta2_i8_noise = 1;
    } else
#endif
    {
      mlkem_encrypt_prf_cbd_eta2_32(r, rhat[0], rhat[1], rhat[2], e1[0],
                                    e1[1], e1[2], e2);
    }
  } else
#elif defined(MLKEM_HAVE_ARM_SHA3)
  if (rlen == 32) {
    for (int i = 0; i < K; i++) sample_noise_pair_neon(r, i, rhat[i], e1[i]);
    uint8_t prfout[64 * ETA2];
    mlkem_prf(ETA2, r, rlen, 2 * K, prfout);
    sample_poly_cbd(ETA2, prfout, e2);
    MLKEM_WIPE(prfout);
  } else
#endif
  {
    for (int i = 0; i < K; i++) {
      uint8_t prfout[64 * ETA1];
      mlkem_prf(ETA1, r, rlen, (uint8_t)i, prfout);
      sample_poly_cbd(ETA1, prfout, rhat[i]);
      MLKEM_WIPE(prfout);
    }
    for (int i = 0; i < K; i++) {
      uint8_t prfout[64 * ETA2];
      mlkem_prf(ETA2, r, rlen, (uint8_t)(i + K), prfout);
      sample_poly_cbd(ETA2, prfout, e1[i]);
      MLKEM_WIPE(prfout);
    }
    {
      uint8_t prfout[64 * ETA2];
      mlkem_prf(ETA2, r, rlen, (uint8_t)(2 * K), prfout);
      sample_poly_cbd(ETA2, prfout, e2);
      MLKEM_WIPE(prfout);
    }
  }
#if defined(__AVX2__) && !defined(__AVX512F__) && defined(__clang__)
  kpke_encrypt_finish_avx2(m, mlen, out_c, rhat, e1, e2);
#else
  /* u[i] = invntt( sum_j(ahat[i][j]*rhat[j]) ) + e1[i] */
  static MLKEM_SCRATCH poly256 u[K];
  /* v = invntt( sum_i(that[i]*rhat[i]) ) + e2 + mu */
  static MLKEM_SCRATCH poly256 v;
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
#if defined(__GNUC__) && !defined(__clang__)
#if defined(__AVX512VNNI__)
  ntt3_mul_acc4_fused_final_lazy512_avx512(
      kpke_public_cache_ahat, kpke_public_cache_that, rhat, u, v);
#else
  ntt3_mul_acc4_fused_final_madd512_avx512(
      kpke_public_cache_ahat, kpke_public_cache_that, rhat, u, v);
#endif
#elif defined(__clang__)
  ntt3_mul_acc4_fused_final_lazy512_clang_avx512(
      kpke_public_cache_ahat, kpke_public_cache_that, rhat, u, v);
#else
  ntt3_mul_acc4_fused_final_avx512(
      kpke_public_cache_ahat[0][0], kpke_public_cache_ahat[0][1],
      kpke_public_cache_ahat[0][2], kpke_public_cache_ahat[1][0],
      kpke_public_cache_ahat[1][1], kpke_public_cache_ahat[1][2],
      kpke_public_cache_ahat[2][0], kpke_public_cache_ahat[2][1],
      kpke_public_cache_ahat[2][2], kpke_public_cache_that[0],
      kpke_public_cache_that[1], kpke_public_cache_that[2], rhat[0], rhat[1],
      rhat[2], u[0], u[1], u[2], v);
#endif
#elif defined(__AVX2__)
  for (int i = 0; i < K; i++) {
    ntt_lazy_mul_input_avx2(rhat[i], rhat[i]);
  }
  ntt_mul_acc4_madd_avx2(kpke_public_cache_ahat, kpke_public_cache_that,
                          rhat, u, v);
  for (int i = 0; i < K; i++) {
    ntt_inv_add_inplace(e1[i], u[i]);
  }
#else
  for (int i = 0; i < K; i++) {
    ntt(rhat[i], rhat[i]);
  }
  for (int i = 0; i < K; i++) {
    ntt_mul_acc3(kpke_public_cache_ahat[i][0], rhat[0],
                 kpke_public_cache_ahat[i][1], rhat[1],
                 kpke_public_cache_ahat[i][2], rhat[2], u[i]);
    ntt_inv_add_inplace(e1[i], u[i]);
  }
  ntt_mul_acc3(kpke_public_cache_that[0], rhat[0],
               kpke_public_cache_that[1], rhat[1],
               kpke_public_cache_that[2], rhat[2], v);
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
#if defined(__GNUC__)
  if (eta2_i8_noise) {
    ntt_inv_add4_eta2_i8_mont_final_shared_avx512(
        e1_i8[0], e1_i8[1], e1_i8[2], e2_i8, m,
        u[0], u[1], u[2], v);
  } else
#endif
  {
    /* Fold mu directly into e2; e2 is not needed after v is formed. */
    if (mlen == 32) {
      mlkem_add_message_to_poly(m, e2);
    }
    ntt_inv_add4_mont_final_shared_avx512(
        e1[0], e1[1], e1[2], e2, u[0], u[1], u[2], v);
  }
#else
  /* Fold mu directly into e2; e2 is not needed after v is formed. */
  if (mlen == 32) {
    mlkem_add_message_to_poly(m, e2);
  }
  ntt_inv_add_v_inplace(e2, v);
#endif

  /* c1 => compress(u[i], DU), c2 => compress(v, DV) => encode bits. */
  uint8_t *p = out_c;
#if defined(__AVX2__)
#if defined(__clang__) && defined(__AVX512F__) && defined(__AVX512BW__)
  compress_encode_poly_d10x3_shared_clang_avx512(u, p);
  p += K * ((N * DU) / 8);
#else
  for (int i = 0; i < K; i++) {
    compress_encode_poly_d10_avx2(u[i], p);
    p += (N * DU) / 8;
  }
#endif
  compress_encode_poly_d4_avx2(v, p);
#elif defined(MLKEM_HAVE_NEON) && defined(__AARCH64EL__)
  for (int i = 0; i < K; i++) {
    compress_encode_poly_d10_neon(u[i], p);
    p += (N * DU) / 8;
  }
  compress_encode_poly_d4_neon(v, p);
#else
  for (int i = 0; i < K; i++) {
    uint16_t cbuf[N];
    compress_poly(DU, u[i], cbuf);
    byte_encode_u16(DU, cbuf, p);
    p += (N * DU) / 8;
  }
  {
    uint16_t cbuf[N];
    compress_poly(DV, v, cbuf);
    byte_encode_u16(DV, cbuf, p);
  }
#endif
  MLKEM_WIPE(u);
  MLKEM_WIPE(v);
#endif
  MLKEM_WIPE(rhat);
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__)
  /* The noise representation depends only on the public call shape. */
  if (eta2_i8_noise) {
    MLKEM_WIPE(e1_i8);
    MLKEM_WIPE(e2_i8);
    return;
  }
#endif
  MLKEM_WIPE(e1);
  MLKEM_WIPE(e2);
}

#undef MLKEM_PREPARED_ENCRYPT_MINSIZE

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
static inline void kpke_encrypt_prepared_public(
    const uint8_t *m, size_t mlen, const uint8_t *r, size_t rlen,
    uint8_t *out_c) {
  kpke_encrypt_prepared_public_impl(m, mlen, r, rlen, out_c, 0);
}
#endif

#if defined(__AVX2__) && !defined(__AVX512F__)
static inline void kpke_encrypt_prepared_public_with_noise_avx2(
    const uint8_t *m, size_t mlen, uint8_t *out_c, poly256 rhat_in[K],
    poly256 e1_in[K], poly256 e2_in) {
  ensure_ntt_roots();
#if defined(__clang__)
  kpke_encrypt_finish_avx2(m, mlen, out_c, rhat_in, e1_in, e2_in);
#else
  static MLKEM_SCRATCH poly256 u[K];
  static MLKEM_SCRATCH poly256 v;

  for (int i = 0; i < K; i++) {
    ntt_lazy_mul_input_avx2(rhat_in[i], rhat_in[i]);
  }
  ntt_mul_acc4_madd_avx2(kpke_public_cache_ahat, kpke_public_cache_that,
                          rhat_in, u, v);
  for (int i = 0; i < K; i++) {
    ntt_inv_add_inplace(e1_in[i], u[i]);
  }

  if (mlen == 32) {
    mlkem_add_message_to_poly(m, e2_in);
  }
  ntt_inv_add_v_inplace(e2_in, v);

  uint8_t *p = out_c;
  for (int i = 0; i < K; i++) {
    compress_encode_poly_d10_avx2(u[i], p);
    p += (N * DU) / 8;
  }
  compress_encode_poly_d4_avx2(v, p);
  MLKEM_WIPE(u);
  MLKEM_WIPE(v);
#endif
}
#endif


static void kpke_encrypt(const uint8_t *ek_pke, const uint8_t *m, size_t mlen,
                         const uint8_t *r, size_t rlen, uint8_t *out_c,
                         int ek_cache_verified) {
  /* parse ek_pke => that[K], rho (cached for repeated use with same key) */
  int public_cache_hit = MLKEM_INTERNAL_CACHES_ENABLED &&
                         kpke_public_cache_valid && ek_cache_verified &&
                         kpke_public_cache_generation != 0 &&
                         kpke_public_cache_generation ==
                             mlkem_ek_hash_cache_generation;
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  int eta2_i8_prepared = 0;
#endif
#if defined(__AVX2__) && !defined(__AVX512F__)
  static MLKEM_SCRATCH poly256 prepared_rhat[K];
  static MLKEM_SCRATCH poly256 prepared_e1[K];
  static MLKEM_SCRATCH poly256 prepared_e2;
  int noise_prepared = 0;
#endif

  if (!public_cache_hit) {
    if (!kpke_public_cache_valid ||
        memcmp(kpke_public_cache_ek, ek_pke, sizeof(kpke_public_cache_ek)) != 0) {
      const uint8_t *rho = ek_pke + K * 384;
      for (int i = 0; i < K; i++) {
        byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
      }
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
      if (rlen == 32 && mlen == 32) {
        sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                           kpke_public_cache_ahat[0][1],
                           kpke_public_cache_ahat[0][2],
                           kpke_public_cache_ahat[1][0],
                           kpke_public_cache_ahat[1][1],
                           kpke_public_cache_ahat[1][2],
                           kpke_public_cache_ahat[2][0],
                           kpke_public_cache_ahat[2][1]);
        mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx512(
            r, rho, kpke_public_cache_ahat[2][2],
            rhat[0], rhat[1], rhat[2], e1_i8[0], e1_i8[1], e1_i8[2],
            e2_i8);
        eta2_i8_prepared = 1;
      } else
#elif defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__clang__)
      if (rlen == 32 && mlen == 32) {
        sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                           kpke_public_cache_ahat[0][1],
                           kpke_public_cache_ahat[0][2],
                           kpke_public_cache_ahat[1][0],
                           kpke_public_cache_ahat[1][1],
                           kpke_public_cache_ahat[1][2],
                           kpke_public_cache_ahat[2][0],
                           kpke_public_cache_ahat[2][1]);
        mlkem_encrypt_prf_cbd_eta2_32_sample_tail_clang_avx512(
            r, rho, kpke_public_cache_ahat[2][2],
            rhat[0], rhat[1], rhat[2], e1_i8[0], e1_i8[1], e1_i8[2],
            e2_i8);
        eta2_i8_prepared = 1;
      } else
#elif defined(__AVX2__) && !defined(__AVX512F__)
      if (rlen == 32) {
        const uint8_t r0[4] = {0, 0, 0, 1};
        const uint8_t c0[4] = {0, 1, 2, 0};
        const uint8_t r1[4] = {1, 1, 2, 2};
        const uint8_t c1[4] = {1, 2, 0, 1};
        sample_ntt4(rho, r0, c0, kpke_public_cache_ahat[0][0],
                    kpke_public_cache_ahat[0][1],
                    kpke_public_cache_ahat[0][2],
                    kpke_public_cache_ahat[1][0]);
        sample_ntt4(rho, r1, c1, kpke_public_cache_ahat[1][1],
                    kpke_public_cache_ahat[1][2],
                    kpke_public_cache_ahat[2][0],
                    kpke_public_cache_ahat[2][1]);
        mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx2(
            r, rho, kpke_public_cache_ahat[2][2], prepared_rhat[0],
            prepared_rhat[1], prepared_rhat[2], prepared_e1[0],
            prepared_e1[1], prepared_e1[2], prepared_e2);
        noise_prepared = 1;
      } else
#endif
      {
        sample_matrix(rho, kpke_public_cache_ahat);
      }
      kpke_public_cache_store(ek_pke, kpke_public_cache_that,
                              kpke_public_cache_ahat,
                              ek_cache_verified
                                  ? mlkem_ek_hash_cache_generation
                                  : 0);
    } else if (ek_cache_verified) {
      kpke_public_cache_generation = mlkem_ek_hash_cache_generation;
    }
  }

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  if (eta2_i8_prepared) {
    kpke_encrypt_prepared_public_impl(m, mlen, r, rlen, out_c, 1);
    return;
  }
#endif
#if defined(__AVX2__) && !defined(__AVX512F__)
  if (noise_prepared) {
    kpke_encrypt_prepared_public_with_noise_avx2(
        m, mlen, out_c, prepared_rhat, prepared_e1, prepared_e2);
    MLKEM_WIPE(prepared_rhat);
    MLKEM_WIPE(prepared_e1);
    MLKEM_WIPE(prepared_e2);
    return;
  }
#endif
  kpke_encrypt_prepared_public(m, mlen, r, rlen, out_c);
}

static void mlkem_recover_message(const poly256 w, uint8_t out[32]) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  const __m512i one_lo = _mm512_set1_epi16((Q - 1) / 4);     /* 832 */
  const __m512i one_hi = _mm512_set1_epi16((3 * Q + 3) / 4); /* 2497 */
  for (int block = 0; block < 8; block++) {
    __m512i v = _mm512_loadu_si512((const void *)(w + 32 * block));
    uint32_t bits = (uint32_t)(_mm512_cmpgt_epi16_mask(v, one_lo) &
                               _mm512_cmpgt_epi16_mask(one_hi, v));
    memcpy(out + 4 * block, &bits, sizeof(bits));
  }
#elif defined(__AVX2__)
  const __m256i one_lo = _mm256_set1_epi16((Q - 1) / 4);     /* 832 */
  const __m256i one_hi = _mm256_set1_epi16((3 * Q + 3) / 4); /* 2497 */
  const __m256i zero = _mm256_setzero_si256();
  for (int block = 0; block < 16; block++) {
    __m256i v = _mm256_loadu_si256((const __m256i *)(w + 16 * block));
    __m256i is_one = _mm256_and_si256(_mm256_cmpgt_epi16(v, one_lo),
                                      _mm256_cmpgt_epi16(one_hi, v));
    __m256i packed = _mm256_packs_epi16(is_one, zero);
    uint32_t mask = (uint32_t)_mm256_movemask_epi8(packed);
    uint32_t bits = (mask & 0x000000ffu) | ((mask >> 8) & 0x0000ff00u);
    out[2 * block + 0] = (uint8_t)bits;
    out[2 * block + 1] = (uint8_t)(bits >> 8);
  }
#else
  const int32_t one_lo = (Q - 1) / 4;     /* 832 */
  const int32_t one_hi = (3 * Q + 3) / 4; /* 2497 */
  for (int byte = 0; byte < 32; byte++) {
    uint8_t packed = 0;
    for (int bit_idx = 0; bit_idx < 8; bit_idx++) {
      int i = 8 * byte + bit_idx;
      /* Compress_1(x) is 1 exactly for 833 <= x <= 2496 (FIPS 203, 4.2.1). */
      int32_t x = (int32_t)w[i];
      uint32_t bit = (uint32_t)(x > one_lo) & (uint32_t)(x < one_hi);
      packed |= (uint8_t)(bit << bit_idx);
    }
    out[byte] = packed;
  }
#endif
}

static void kpke_decrypt(const uint8_t *dk_pke, const uint8_t *c, size_t clen,
                         uint8_t *out_m, size_t *out_mlen) {
  ensure_ntt_roots();
  /* parse c => c1 => K polynomials, c2 => 1 polynomial */
  size_t c1_len = K * ((N * DU) / 8);
  size_t c2_len = (N * DV) / 8;
  if (clen < c1_len + c2_len) {
    *out_mlen = 0;
    return;
  }

  static MLKEM_SCRATCH poly256 u[K], v;
  const uint8_t *p = c;
#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
  decompress_decode_poly_d10_ct_x3_avx2(p, &u);
  p += K * ((N * DU) / 8);
#else
  for (int i = 0; i < K; i++) {
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
    decompress_decode_poly_d10_ct_avx2(p, u[i]);
#else
    decompress_decode_poly(DU, p, u[i]);
#endif
    p += (N * DU) / 8;
  }
#endif
  {
    decompress_decode_poly(DV, p, v);
    p += (N * DV) / 8;
  }

  /* Decode on every call, even when the public-key cache is enabled. */
  static MLKEM_SCRATCH poly256 shat[K];
#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
  byte_decode_d12_x3_avx2(dk_pke, &shat);
#else
  for (int i = 0; i < K; i++) {
    byte_decode(12, dk_pke + i * 384, shat[i]);
  }
#endif

  /* w = v - invntt( sum_i(s-hat[i]*ntt(u[i])) ) */
  static MLKEM_SCRATCH poly256 w;
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt3_mul_acc3_fused_final_avx512(
      shat[0], u[0], shat[1], u[1], shat[2], u[2], w);
#else
  for (int i = 0; i < K; i++) {
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
    ntt_lazy_mul_input_avx2(u[i], u[i]);
#else
    ntt(u[i], u[i]);
#endif
  }
#if defined(__AVX2__) && !(defined(__AVX512F__) && defined(__AVX512BW__))
  ntt_mul_acc3_gamma_avx2(shat[0], u[0], shat[1], u[1], shat[2], u[2], w);
#else
  ntt_mul_acc3(shat[0], u[0], shat[1], u[1], shat[2], u[2], w);
#endif
#endif

  MLKEM_WIPE(shat);
  MLKEM_WIPE(u);
  /* Recover message bits by nearest value to 0 or (Q+1)/2. */
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__)
  ntt_inv_sub_recover_from_inplace_avx512(v, w, out_m);
#elif defined(__AVX2__)
  ntt_inv_sub_recover_from_inplace_avx2(v, w, out_m);
#else
  ntt_inv_sub_from_inplace(v, w);
  mlkem_recover_message(w, out_m);
#endif
  MLKEM_WIPE(v);
  MLKEM_WIPE(w);
  *out_mlen = 32;
}

/**
 * =============================================================================
 * 7) ML-KEM top-level
 * =============================================================================
 */
static void mlkem_keygen_seeded(const uint8_t d[32], const uint8_t z[32],
                                uint8_t *ek, uint8_t *dk) {
  uint8_t *ek_pke = ek;
  uint8_t *dk_pke = dk;
  kpke_keygen(d, ek_pke, dk_pke);

  /* ek = ek_pke,
     dk = dk_pke || ek_pke || H(ek_pke) || z
     => lengths:
       - dk_pke => K*384
       - ek_pke => K*384+32
       - H(ek_pke) => 32
       - z => 32
     => total = K*384 + (K*384+32) + 32 + 32 = 768*K + 96
  */
  uint8_t *h = dk + (K * 384) + (K * 384 + 32);
  sha3_256_copy_1184(dk + (K * 384), ek_pke, h);
  memcpy(h + 32, z, 32);
  if (MLKEM_INTERNAL_CACHES_ENABLED) {
    mlkem_ek_hash_cache_store(ek, h);
    kpke_public_cache_generation = mlkem_ek_hash_cache_generation;
  }
}

static void mlkem_keygen(const uint8_t *d_seed, const uint8_t *z_seed,
                         uint8_t *ek, uint8_t *dk) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  uint8_t coins[64];
  if (!d_seed) {
    randombytes(coins, 32);
  } else {
    memcpy(coins, d_seed, 32);
  }
  if (!z_seed) {
    randombytes(coins + 32, 32);
  } else {
    memcpy(coins + 32, z_seed, 32);
  }
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_keypair_derand(ek, dk, coins);
  MLKEM_WIPE(coins);
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  uint8_t coins[64];
  if (!d_seed) {
    randombytes(coins, 32);
  } else {
    memcpy(coins, d_seed, 32);
  }
  if (!z_seed) {
    randombytes(coins + 32, 32);
  } else {
    memcpy(coins + 32, z_seed, 32);
  }
  (void)pqcrystals_kyber768_avx2_keypair_derand(ek, dk, coins);
  MLKEM_WIPE(coins);
  return;
#endif

  uint8_t d_buf[32];
  const uint8_t *d = d_seed;
  if (!d) {
    randombytes(d_buf, 32);
    d = d_buf;
  }
  uint8_t z_buf[32];
  const uint8_t *z = z_seed;
  if (!z) {
    randombytes(z_buf, 32);
    z = z_buf;
  }

  mlkem_keygen_seeded(d, z, ek, dk);
  MLKEM_WIPE(d_buf);
  MLKEM_WIPE(z_buf);
}

static void mlkem_keygen_derand(const uint8_t coins[64],
                                uint8_t *ek,
                                uint8_t *dk) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_keypair_derand(ek, dk, coins);
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  (void)pqcrystals_kyber768_avx2_keypair_derand(ek, dk, coins);
  return;
#endif
  mlkem_keygen_seeded(coins, coins + 32, ek, dk);
}

static void mlkem_encaps_seeded(const uint8_t *ek, const uint8_t m[32],
                                uint8_t *k, uint8_t *c, size_t *clen) {
  /* H(ek) => 32 (cached for repeated encaps with same key) */
  uint8_t h_local[32];
  const uint8_t *h = mlkem_ek_hash_cache_output;
  int public_prepared = 0;
  if (!MLKEM_INTERNAL_CACHES_ENABLED) {
    kpke_prepare_public_no_cache(ek, h_local);
    h = h_local;
    public_prepared = 1;
  } else if (!mlkem_ek_hash_cache_valid ||
             memcmp(mlkem_ek_hash_cache_input, ek,
                    sizeof(mlkem_ek_hash_cache_input)) != 0) {
    pq_sha3_256(mlkem_ek_hash_cache_output, ek, K * 384 + 32);
    mlkem_ek_hash_cache_store(ek, mlkem_ek_hash_cache_output);
  }

  /* ghash = sha3_512( m||h ) => 64 => k||r */
  uint8_t inbuf[64];
  memcpy(inbuf, m, 32);
  memcpy(inbuf + 32, h, 32);
  uint8_t ghash[64];
  pq_sha3_512_mlkem(ghash, inbuf, 64);
  MLKEM_WIPE(inbuf);
  uint8_t *k_out = ghash;
  uint8_t *r_out = ghash + 32;
  memcpy(k, k_out, 32);
  MLKEM_WIPE_RANGE("key_copy", k_out, 32);

  /* c = kpke_encrypt(ek, m, r) */
  if (public_prepared) {
    kpke_encrypt_prepared_public(m, 32, r_out, 32, c);
  } else {
    kpke_encrypt(ek, m, 32, r_out, 32, c, 1);
  }
  MLKEM_WIPE(ghash);
  if (clen) {
    *clen = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  }
}

static void mlkem_encaps(const uint8_t *ek, const uint8_t *seed, uint8_t *k,
                         uint8_t *c, size_t *clen) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  uint8_t coins[32];
  const uint8_t *coins_ptr = seed;
  if (!coins_ptr) {
    randombytes(coins, sizeof(coins));
    coins_ptr = coins;
  }
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_enc_derand(c, k, ek, coins_ptr);
  MLKEM_WIPE(coins);
  *clen = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  uint8_t coins[32];
  const uint8_t *coins_ptr = seed;
  if (!coins_ptr) {
    randombytes(coins, sizeof(coins));
    coins_ptr = coins;
  }
  (void)pqcrystals_kyber768_avx2_enc_derand(c, k, ek, coins_ptr);
  MLKEM_WIPE(coins);
  *clen = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  return;
#endif

  uint8_t m_random[32];
  const uint8_t *m = seed;
  if (!m) {
    randombytes(m_random, sizeof(m_random));
    m = m_random;
  }
  mlkem_encaps_seeded(ek, m, k, c, clen);
  MLKEM_WIPE(m_random);
}

static void mlkem_encaps_derand(const uint8_t *ek,
                                const uint8_t coins[32],
                                uint8_t *k,
                                uint8_t *c,
                                size_t *clen) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_enc_derand(c, k, ek, coins);
  if (clen) {
    *clen = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  }
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  (void)pqcrystals_kyber768_avx2_enc_derand(c, k, ek, coins);
  if (clen) {
    *clen = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  }
  return;
#endif
  mlkem_encaps_seeded(ek, coins, k, c, clen);
}

/* Absorb z and c directly on all fixed-size paths. */
#if defined(__clang__)
static MLKEM_NOINLINE __attribute__((minsize)) void
#else
static MLKEM_NOINLINE void
#endif
shake256_mlkem768_rejection(const uint8_t z[32], const uint8_t c[1088],
                            uint8_t out[32]) {
  uint64_t st[25] = {0};
  for (int lane = 0; lane < 4; lane++) {
    st[lane] = load64_le(z + 8 * lane);
  }
  for (int lane = 4; lane < 17; lane++) {
    st[lane] = load64_le(c + 8 * (lane - 4));
  }
  keccakf(st);

  const uint8_t *block = c + 104;
  for (int round = 1; round < 8; round++, block += 136) {
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable) unroll(disable)
#endif
    for (int lane = 0; lane < 17; lane++) {
      st[lane] ^= load64_le(block + 8 * lane);
    }
    keccakf(st);
  }

  for (int lane = 0; lane < 4; lane++) {
    st[lane] ^= load64_le(block + 8 * lane);
  }
  st[4] ^= 0x1Fu;
  st[16] ^= 0x8000000000000000ULL;
  keccakf(st);
  memcpy(out, st, 32);
  MLKEM_WIPE(st);
}

/* Constant-time helpers for the FIPS 203 check, kept out of line so the
   decapsulation stays small. */
#if defined(__clang__)
#define MLKEM_CT_HELPER MLKEM_NOINLINE __attribute__((minsize))
#else
#define MLKEM_CT_HELPER MLKEM_NOINLINE
#endif
static MLKEM_CT_HELPER uint32_t mlkem_ct_diff(const uint8_t *a,
                                             const uint8_t *b, size_t len) {
  uint32_t diff = 0;
  for (size_t i = 0; i < len; i++) {
    diff |= (uint32_t)(a[i] ^ b[i]);
  }
  return diff;
}

static MLKEM_ALWAYS_INLINE uint8_t mlkem_ct_mask(uint32_t diff) {
  return (uint8_t)(0u - ((diff | (0u - diff)) >> 31));
}

static MLKEM_CT_HELPER void mlkem_ct_select(uint8_t out[32], const uint8_t k[32],
                                           const uint8_t j[32], uint8_t mask) {
  const uint8_t keep = (uint8_t)mlkem_value_barrier((uint8_t)~mask);
  const uint8_t reject = (uint8_t)mlkem_value_barrier(mask);
  for (size_t i = 0; i < 32; i++) {
    out[i] = (uint8_t)((k[i] & keep) | (j[i] & reject));
  }
}
#undef MLKEM_CT_HELPER

#if defined(MLKEM_ENABLE_X86_DECISION_ASM)
/* The fixed-size SIMD product uses a single leaf so that the comparison
 * result never crosses a function boundary. See proof/x86/Decision.lean. */
__attribute__((visibility("hidden")))
void mlkem_decide_x86(const uint8_t c[1088], const uint8_t cdash[1088],
                      const uint8_t keep[32], const uint8_t reject[32],
                      uint8_t out[32]);
#endif

/* The variable-length internal API also avoids a copy of z and never
 * allocates a concatenation buffer. The length is public. */
static MLKEM_NOINLINE void mlkem_rejection_key(const uint8_t *z,
                                               const uint8_t *c, size_t clen,
                                               uint8_t out[32]) {
  enum { CT_BYTES = K * ((N * DU) / 8) + (N * DV) / 8 };
  if (clen == (size_t)CT_BYTES) {
    shake256_mlkem768_rejection(z, c, out);
    return;
  }
  keccak_ctx ctx;
  keccak_init(&ctx, 136);
  keccak_absorb(&ctx, z, 32);
  keccak_absorb(&ctx, c, clen);
  keccak_finalize(&ctx, 0x1f);
  keccak_squeeze(&ctx, out, 32);
  MLKEM_WIPE(ctx);
}

static void mlkem_decaps(const uint8_t *c, size_t clen, const uint8_t *dk,
                         uint8_t *k_out) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  const size_t ct_bytes = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  if (clen != ct_bytes) {
    memset(k_out, 0, 32);
    return;
  }
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_dec(k_out, c, dk);
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  const size_t ct_bytes = (size_t)(K * ((N * DU) / 8) + (N * DV) / 8);
  if (clen != ct_bytes) {
    memset(k_out, 0, 32);
    return;
  }
  (void)pqcrystals_kyber768_avx2_dec(k_out, c, dk);
  return;
#endif

  /* parse dk =>
     dk_pke=0..K*384
     ek_pke=K*384..(K*384 + (K*384+32))
     h => next 32
     z => next 32
  */
  const uint8_t *dk_pke = dk;
  const uint8_t *ek_pke = dk + K * 384;
  const uint8_t *h = dk + K * 384 + (K * 384 + 32);
  const uint8_t *z = dk + K * 384 + (K * 384 + 32) + 32;

  enum { CT_BYTES = K * ((N * DU) / 8) + (N * DV) / 8 };
  uint8_t kbar[32];
#if defined(MLKEM_HAVE_ARM_SHA3)
  int rejection_prepared = 0;
#endif

  /* mdash = kpke_decrypt(dk_pke, c) => 32 bytes */
  uint8_t mdash[32];
  size_t mdash_len = 0;
  kpke_decrypt(dk_pke, c, clen, mdash, &mdash_len);
  if (mdash_len != 32) {
    /* fallback => k_out= all zero or something. */
    memset(k_out, 0, 32);
    return;
  }

  /* ghash = sha3_512(mdash||h) => 64 => kdash||rdash */
  uint8_t ghash[64];
  int public_prepared = 0;
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
  int eta2_i8_prepared = 0;
#endif
#if defined(__AVX2__) && !defined(__AVX512F__)
  static MLKEM_SCRATCH poly256 prepared_rhat[K];
  static MLKEM_SCRATCH poly256 prepared_e1[K];
  static MLKEM_SCRATCH poly256 prepared_e2;
  int noise_prepared = 0;
#endif
  if (!MLKEM_INTERNAL_CACHES_ENABLED) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
    const uint8_t *rho = ek_pke + K * 384;
    for (int i = 0; i < K; i++) {
      byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
    }
    sample_ntt8_matrix(rho, kpke_public_cache_ahat[0][0],
                       kpke_public_cache_ahat[0][1],
                       kpke_public_cache_ahat[0][2],
                       kpke_public_cache_ahat[1][0],
                       kpke_public_cache_ahat[1][1],
                       kpke_public_cache_ahat[1][2],
                       kpke_public_cache_ahat[2][0],
                       kpke_public_cache_ahat[2][1]);
    sha3_512_sample_ntt_tail_noise6_gcc_avx512(
        mdash, h, rho, kpke_public_cache_ahat[2][2], ghash,
        rhat[0], rhat[1], rhat[2], e1_i8[0], e1_i8[1], e1_i8[2], e2_i8);
    public_prepared = 1;
    eta2_i8_prepared = 1;
#elif defined(__AVX2__) && !defined(__AVX512F__)
    uint8_t inbuf[64];
    memcpy(inbuf, mdash, 32);
    memcpy(inbuf + 32, h, 32);
    pq_sha3_512_mlkem(ghash, inbuf, 64);
    MLKEM_WIPE(inbuf);

    const uint8_t *rho = ek_pke + K * 384;
    for (int i = 0; i < K; i++) {
      byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
    }
    const uint8_t r0[4] = {0, 0, 0, 1};
    const uint8_t c0[4] = {0, 1, 2, 0};
    const uint8_t r1[4] = {1, 1, 2, 2};
    const uint8_t c1[4] = {1, 2, 0, 1};
    sample_ntt4(rho, r0, c0, kpke_public_cache_ahat[0][0],
                kpke_public_cache_ahat[0][1],
                kpke_public_cache_ahat[0][2],
                kpke_public_cache_ahat[1][0]);
    sample_ntt4(rho, r1, c1, kpke_public_cache_ahat[1][1],
                kpke_public_cache_ahat[1][2],
                kpke_public_cache_ahat[2][0],
                kpke_public_cache_ahat[2][1]);
    mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx2(
        ghash + 32, rho, kpke_public_cache_ahat[2][2], prepared_rhat[0],
        prepared_rhat[1], prepared_rhat[2], prepared_e1[0], prepared_e1[1],
        prepared_e1[2], prepared_e2);
    public_prepared = 1;
    noise_prepared = 1;
#else
#if defined(MLKEM_HAVE_ARM_SHA3)
    if (clen == CT_BYTES) {
      uint8_t inbuf[64];
      memcpy(inbuf, mdash, 32);
      memcpy(inbuf + 32, h, 32);
      pq_sha3_512_mlkem(ghash, inbuf, 64);
      MLKEM_WIPE(inbuf);
      for (int i = 0; i < K; i++)
        byte_decode(12, ek_pke + i * 384, kpke_public_cache_that[i]);
      sample_matrix_hash_neon(ek_pke + K * 384, c, z,
                              kpke_public_cache_ahat, kbar);
      rejection_prepared = 1;
    } else
#endif
    {
      kpke_prepare_public_ghash_no_cache(ek_pke, mdash, h, ghash);
    }
    public_prepared = 1;
#endif
  } else {
    uint8_t inbuf[64];
    memcpy(inbuf, mdash, 32);
    memcpy(inbuf + 32, h, 32);
    pq_sha3_512_mlkem(ghash, inbuf, 64);
    MLKEM_WIPE(inbuf);
  }
  uint8_t *kdash = ghash;
  uint8_t *rdash = ghash + 32;

  /* cdash = kpke_encrypt(ek_pke, mdash, rdash) => compare with c */
  uint8_t cdash[CT_BYTES];
  if (public_prepared) {
#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__GNUC__) && !defined(__clang__)
    if (eta2_i8_prepared) {
      kpke_encrypt_prepared_public_impl(mdash, 32, rdash, 32, cdash, 1);
    } else
#endif
#if defined(__AVX2__) && !defined(__AVX512F__)
    if (noise_prepared) {
      kpke_encrypt_prepared_public_with_noise_avx2(
          mdash, 32, cdash, prepared_rhat, prepared_e1, prepared_e2);
      MLKEM_WIPE(prepared_rhat);
      MLKEM_WIPE(prepared_e1);
      MLKEM_WIPE(prepared_e2);
    } else
#endif
    {
      kpke_encrypt_prepared_public(mdash, 32, rdash, 32, cdash);
    }
  } else {
    kpke_encrypt(ek_pke, mdash, 32, rdash, 32, cdash, 0);
  }
  MLKEM_WIPE(mdash);
  MLKEM_WIPE_RANGE("reencryption_coins", ghash + 32, 32);
  /* FIPS 203, Algorithm 18. Compare the full fixed-size ciphertext,
   * derive both candidates and keep the rejection flag internal. */
#if defined(MLKEM_ENABLE_X86_DECISION_ASM)
  _Static_assert(CT_BYTES == 1088, "x86 decision requires ML-KEM-768");
  if (clen == (size_t)CT_BYTES) {
    mlkem_rejection_key(z, c, clen, kbar);
    mlkem_decide_x86(c, cdash, kdash, kbar, k_out);
    MLKEM_WIPE(cdash);
  } else
#endif
  {
    size_t cmp_len = clen < (size_t)CT_BYTES ? clen : (size_t)CT_BYTES;
    uint32_t diff = mlkem_ct_diff(c, cdash, cmp_len);
    if (clen != (size_t)CT_BYTES) {
      diff |= 1u;
    }
    MLKEM_WIPE(cdash);
    /* Always derive kbar. The ARM path may have computed it alongside
     * the matrix, independently of the comparison and its result. */
#if defined(MLKEM_HAVE_ARM_SHA3)
    if (!rejection_prepared)
#endif
      mlkem_rejection_key(z, c, clen, kbar);
    mlkem_ct_select(k_out, kdash, kbar, mlkem_ct_mask(diff));
    MLKEM_WIPE(diff);
  }
  MLKEM_WIPE(kbar);
  MLKEM_WIPE(ghash);
}

static void mlkem_decaps_ct(const uint8_t *c,
                            const uint8_t *dk,
                            uint8_t *k_out) {
#if defined(USE_PQCLEAN_AVX2_BACKEND)
  (void)PQCLEAN_MLKEM768_AVX2_crypto_kem_dec(k_out, c, dk);
  return;
#elif defined(USE_KYBER_UPSTREAM_AVX2_BACKEND)
  (void)pqcrystals_kyber768_avx2_dec(k_out, c, dk);
  return;
#endif
  mlkem_decaps(c, (size_t)(K * ((N * DU) / 8) + (N * DV) / 8), dk, k_out);
}

#if defined(__AVX2__)
#if !defined(__AVX512F__)
static MLKEM_NOINLINE void mlkem_encrypt_keccakf4_mem_parity_avx2(
    __m256i st[25], __m256i parity[5]) {
#if defined(MLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS)
  keccakf4_mem_parity_mode(st, parity, 1);
#else
  keccakf4_mem_parity(st, parity);
#endif
}

#if defined(__FILC__)
/* Fil-C rejects module-level asm, so bind the keygen edge to the same
 * out-of-line helper through an ordinary call. */
static void mlkem_keygen_keccakf4_mem_parity_avx2(__m256i st[25],
                                                 __m256i parity[5]) {
  mlkem_encrypt_keccakf4_mem_parity_avx2(st, parity);
}
#elif defined(__clang__) && defined(__ELF__)
extern void mlkem_keygen_keccakf4_mem_parity_avx2(
    __m256i st[25], __m256i parity[5]);
/* Keep the keygen edge opaque to Clang's optimizer so the decapsulation helper
 * retains its established hot-section placement. */
__asm__(".local mlkem_keygen_keccakf4_mem_parity_avx2\n"
        ".set mlkem_keygen_keccakf4_mem_parity_avx2, "
        "mlkem_encrypt_keccakf4_mem_parity_avx2");
#endif

#if defined(__FILC__) || (defined(__clang__) && defined(__ELF__))
static MLKEM_ALWAYS_INLINE void
mlkem_keygen_keccakf4_mem_shared_avx2(__m256i st[25]) {
  __m256i parity[5];
  for (int column = 0; column < 5; column++) {
    parity[column] = _mm256_xor_si256(
        _mm256_xor_si256(
            _mm256_xor_si256(st[column], st[column + 5]),
            _mm256_xor_si256(st[column + 10], st[column + 15])),
        st[column + 20]);
  }
  mlkem_keygen_keccakf4_mem_parity_avx2(st, parity);
  MLKEM_WIPE(parity);
}
#endif

/* Complete the uncached matrix/noise schedule at its nine-x4 lower bound. */
static MLKEM_NOINLINE void mlkem_encrypt_prf_cbd_eta2_32_sample_tail_avx2(
    const uint8_t seed[32], const uint8_t rho[32], poly256 tail,
    poly256 r0, poly256 r1, poly256 r2, poly256 e10,
    poly256 e11, poly256 e12, poly256 e2) {
  __m256i st[25];
  __m256i parity[5];
  uint64_t stream[63];

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_setzero_si256();
  }
  for (int word = 0; word < 4; word++) {
    st[word] = _mm256_set_epi64x(
        0, 0, 0, (long long)load64_le(rho + 8 * word));
  }
  st[4] = _mm256_set_epi64x(0, 0, 0, 0x1f0202LL);
  st[20] = _mm256_set_epi64x(0, 0, 0, (long long)(0x80ULL << 56));
  parity[0] = _mm256_xor_si256(st[0], st[20]);
  parity[1] = st[1];
  parity[2] = st[2];
  parity[3] = st[3];
  parity[4] = st[4];

  /* Keep the matrix in lane 0; final noise nonces 7 and 8 are discarded. */
  mlkem_encrypt_noise3_matrix1_set_noise_avx2(st, parity, seed, 0);
  mlkem_encrypt_keccakf4_mem_parity_avx2(st, parity);
  mlkem_encrypt_noise3_store_avx2(st, r0, r1, r2);
  mlkem_encrypt_tail_lane0_store_block_avx2(stream, 0, st);

  mlkem_encrypt_noise3_matrix1_set_noise_avx2(st, parity, seed, 3);
  mlkem_encrypt_keccakf4_mem_parity_avx2(st, parity);
  mlkem_encrypt_noise3_store_avx2(st, e10, e11, e12);
  mlkem_encrypt_tail_lane0_store_block_avx2(stream, 1, st);

  mlkem_encrypt_noise3_matrix1_set_noise_avx2(st, parity, seed, 6);
  mlkem_encrypt_keccakf4_mem_parity_avx2(st, parity);
  mlkem_encrypt_noise1_store_lane1_avx2(st, e2);
  mlkem_encrypt_tail_lane0_store_block_avx2(stream, 2, st);

  sample_ntt_parse_init_avx2();
  int count = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)(const void *)stream, sizeof(stream), tail, 0);
  if (count < N) {
    uint64_t scalar_st[25];
    for (int word = 0; word < 25; word++) {
      scalar_st[word] = keccak_lane0_u64(st[word]);
    }
#if defined(__clang__) && !defined(__AVX512F__)
    sample_ntt_scalar_refill_shared_clang_avx2(scalar_st, tail, count);
#else
    while (count < N) {
      keccakf(scalar_st);
      count = sample_ntt_parse_stream_avx2_ready(
          (const uint8_t *)(const void *)scalar_st, 168, tail, count);
    }
#endif
  }
  MLKEM_WIPE(st);
  MLKEM_WIPE(parity);
}
#endif

static void mlkem_keygen_prf_cbd_eta2_32_sample_tail_avx2(
    const uint8_t sigma[32], const uint8_t rho[32], poly256 tail,
    poly256 s0, poly256 s1, poly256 s2,
    poly256 e0, poly256 e1, poly256 e2) {
  const uint8_t n0[4] = {0, 1, 2, 3};
  __m256i st[25];

  mlkem_prf_cbd_eta2x4_32(sigma, n0, s0, s1, s2, e0);

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set_epi64x(0, (long long)load64_le(rho + 0),
                            (long long)load64_le(sigma + 0),
                            (long long)load64_le(sigma + 0));
  st[1] = _mm256_set_epi64x(0, (long long)load64_le(rho + 8),
                            (long long)load64_le(sigma + 8),
                            (long long)load64_le(sigma + 8));
  st[2] = _mm256_set_epi64x(0, (long long)load64_le(rho + 16),
                            (long long)load64_le(sigma + 16),
                            (long long)load64_le(sigma + 16));
  st[3] = _mm256_set_epi64x(0, (long long)load64_le(rho + 24),
                            (long long)load64_le(sigma + 24),
                            (long long)load64_le(sigma + 24));
  st[4] = _mm256_set_epi64x(
      0, 0x1f0202LL,
      (long long)((uint64_t)5 | (0x1FULL << 8)),
      (long long)((uint64_t)4 | (0x1FULL << 8)));
  st[16] = _mm256_set_epi64x(0, 0,
                             (long long)(0x80ULL << 56),
                             (long long)(0x80ULL << 56));
  st[20] = _mm256_set_epi64x(0, (long long)(0x80ULL << 56), 0, 0);

  keccakf4(st);

  for (int lane = 0; lane < 16; lane++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[lane]),
                                     e1 + 16 * lane, e2 + 16 * lane);
  }
  sample_ntt_tail_lane2_accum3_parse_avx2(st, tail);
  MLKEM_WIPE(st);
}

static void mlkem_keygen_prf_cbd_eta2_32_sample_tail21_avx2(
    const uint8_t sigma[32], const uint8_t rho[32], poly256 tail,
    poly256 s0, poly256 s1, poly256 s2,
    poly256 e0, poly256 e1, poly256 e2) {
  const uint8_t n0[4] = {0, 1, 2, 3};
  __m256i st[25];

  mlkem_prf_cbd_eta2x4_32(sigma, n0, s0, s1, s2, e0);

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }
  st[0] = _mm256_set_epi64x(0, (long long)load64_le(rho + 0),
                            (long long)load64_le(sigma + 0),
                            (long long)load64_le(sigma + 0));
  st[1] = _mm256_set_epi64x(0, (long long)load64_le(rho + 8),
                            (long long)load64_le(sigma + 8),
                            (long long)load64_le(sigma + 8));
  st[2] = _mm256_set_epi64x(0, (long long)load64_le(rho + 16),
                            (long long)load64_le(sigma + 16),
                            (long long)load64_le(sigma + 16));
  st[3] = _mm256_set_epi64x(0, (long long)load64_le(rho + 24),
                            (long long)load64_le(sigma + 24),
                            (long long)load64_le(sigma + 24));
  st[4] = _mm256_set_epi64x(
      0, 0x1f0102LL,
      (long long)((uint64_t)5 | (0x1FULL << 8)),
      (long long)((uint64_t)4 | (0x1FULL << 8)));
  st[16] = _mm256_set_epi64x(0, 0,
                             (long long)(0x80ULL << 56),
                             (long long)(0x80ULL << 56));
  st[20] = _mm256_set_epi64x(0, (long long)(0x80ULL << 56), 0, 0);

  mlkem_keygen_keccakf4_mem_shared_avx2(st);

  for (int lane = 0; lane < 16; lane++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[lane]),
                                     e1 + 16 * lane, e2 + 16 * lane);
  }
  sample_ntt_tail_lane2_accum3_parse_avx2(st, tail);
  MLKEM_WIPE(st);
}

static inline void mlkem_keygen_noise2_matrix2_set_noise_avx2(
    __m256i st[25], __m256i parity[5], const uint8_t sigma[32],
    uint8_t nonce) {
  const __m256i matrix_lanes = _mm256_set_epi64x(-1LL, -1LL, 0, 0);

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_and_si256(st[word], matrix_lanes);
  }
  for (int column = 0; column < 5; column++) {
    parity[column] = _mm256_and_si256(parity[column], matrix_lanes);
  }
  for (int word = 0; word < 4; word++) {
    uint64_t seed_word = load64_le(sigma + 8 * word);
    st[word] = _mm256_or_si256(
        st[word], _mm256_set_epi64x(0, 0, (long long)seed_word,
                                    (long long)seed_word));
  }
  st[4] = _mm256_or_si256(
      st[4], _mm256_set_epi64x(
                 0, 0,
                 (long long)((uint64_t)(nonce + 1) | (0x1FULL << 8)),
                 (long long)((uint64_t)nonce | (0x1FULL << 8))));
  st[16] = _mm256_or_si256(
      st[16], _mm256_set_epi64x(0, 0, (long long)(0x80ULL << 56),
                                (long long)(0x80ULL << 56)));

  uint64_t seed0 = load64_le(sigma + 0);
  uint64_t seed1 = load64_le(sigma + 8) ^ (0x80ULL << 56);
  uint64_t seed2 = load64_le(sigma + 16);
  uint64_t seed3 = load64_le(sigma + 24);
  parity[0] = _mm256_or_si256(
      parity[0], _mm256_set_epi64x(0, 0, (long long)seed0,
                                   (long long)seed0));
  parity[1] = _mm256_or_si256(
      parity[1], _mm256_set_epi64x(0, 0, (long long)seed1,
                                   (long long)seed1));
  parity[2] = _mm256_or_si256(
      parity[2], _mm256_set_epi64x(0, 0, (long long)seed2,
                                   (long long)seed2));
  parity[3] = _mm256_or_si256(
      parity[3], _mm256_set_epi64x(0, 0, (long long)seed3,
                                   (long long)seed3));
  parity[4] = _mm256_or_si256(
      parity[4], _mm256_set_epi64x(
                     0, 0,
                     (long long)((uint64_t)(nonce + 1) | (0x1FULL << 8)),
                     (long long)((uint64_t)nonce | (0x1FULL << 8))));
}

static MLKEM_NOINLINE void mlkem_keygen_noise2_sample_matrix2_avx2(
    const uint8_t sigma[32], const uint8_t rho[32], poly256 out0,
    poly256 out1, poly256 shat[K], poly256 ehat[K]) {
  __m256i st[25];
  __m256i parity[5];
  uint64_t stream0[63];
  uint64_t stream1[63];
  int16_t *noise[6] = {
      shat[0], shat[1], shat[2], ehat[0], ehat[1], ehat[2]};

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_setzero_si256();
  }
  for (int word = 0; word < 4; word++) {
    uint64_t seed_word = load64_le(rho + 8 * word);
    st[word] = _mm256_set_epi64x(
        (long long)seed_word, (long long)seed_word, 0, 0);
  }
  st[4] = _mm256_set_epi64x(0x1f0201LL, 0x1f0101LL, 0, 0);
  st[20] = _mm256_set_epi64x((long long)(0x80ULL << 56),
                             (long long)(0x80ULL << 56), 0, 0);
  parity[0] = _mm256_xor_si256(st[0], st[20]);
  parity[1] = st[1];
  parity[2] = st[2];
  parity[3] = st[3];
  parity[4] = st[4];

  for (int block = 0; block < 3; block++) {
    int nonce = 2 * block;
    mlkem_keygen_noise2_matrix2_set_noise_avx2(
        st, parity, sigma, (uint8_t)nonce);
    mlkem_keygen_keccakf4_mem_parity_avx2(st, parity);
    for (int word = 0; word < 16; word++) {
      sample_poly_cbd_eta2_store2_avx2(
          _mm256_castsi256_si128(st[word]),
          noise[nonce] + 16 * word, noise[nonce + 1] + 16 * word);
    }
    for (int word = 0; word < 21; word++) {
      __m128i matrix = _mm256_extracti128_si256(st[word], 1);
      stream0[(size_t)block * 21 + (size_t)word] =
          (uint64_t)_mm_cvtsi128_si64(matrix);
      stream1[(size_t)block * 21 + (size_t)word] =
          (uint64_t)_mm_extract_epi64(matrix, 1);
    }
  }

  sample_ntt_parse_init_avx2();
  int count[2];
  int16_t *out[2] = {out0, out1};
  count[0] = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)(const void *)stream0, sizeof(stream0), out0, 0);
  count[1] = sample_ntt_parse_stream_avx2_ready(
      (const uint8_t *)(const void *)stream1, sizeof(stream1), out1, 0);
  for (int lane = 0; lane < 2; lane++) {
    if (count[lane] >= N) continue;
    uint64_t scalar_st[25];
    for (int word = 0; word < 25; word++) {
      __m128i matrix = _mm256_extracti128_si256(st[word], 1);
      scalar_st[word] = lane == 0
                            ? (uint64_t)_mm_cvtsi128_si64(matrix)
                            : (uint64_t)_mm_extract_epi64(matrix, 1);
    }
#if defined(__clang__) && !defined(__AVX512F__)
    sample_ntt_scalar_refill_shared_clang_avx2(
        scalar_st, out[lane], count[lane]);
#else
    while (count[lane] < N) {
      keccakf(scalar_st);
      count[lane] = sample_ntt_parse_stream_avx2_ready(
          (const uint8_t *)(const void *)scalar_st, 168, out[lane],
          count[lane]);
    }
#endif
  }
  MLKEM_WIPE(st);
  MLKEM_WIPE(parity);
}

static MLKEM_NOINLINE void mlkem_sample_ntt3_row2_mem_parity_avx2(
    const uint8_t rho[32], poly256 out0, poly256 out1, poly256 out2) {
  __m256i st[25];
  __m256i parity[5];
  uint64_t stream[3][63];

  for (int word = 0; word < 25; word++) {
    st[word] = _mm256_setzero_si256();
  }
  hash_matrix_x3_init_group(st, rho, 2);
  parity[0] = _mm256_xor_si256(st[0], st[20]);
  parity[1] = st[1];
  parity[2] = st[2];
  parity[3] = st[3];
  parity[4] = st[4];

  for (int block = 0; block < 3; block++) {
    mlkem_keygen_keccakf4_mem_parity_avx2(st, parity);
    hash_matrix_x3_store_block(stream, block, st);
  }

  sample_ntt_parse_init_avx2();
  hash_matrix_x3_parse_group(st, stream, out0, out1, out2);
}

static void mlkem_keygen_matrix_noise_avx2(
    const uint8_t sigma[32], const uint8_t rho[32],
    poly256 ahat[K][K], poly256 shat[K], poly256 ehat[K]) {
  const uint8_t row[4] = {0, 0, 0, 1};
  const uint8_t col[4] = {0, 1, 2, 0};

  sample_ntt4(rho, row, col, ahat[0][0], ahat[0][1], ahat[0][2],
              ahat[1][0]);
  mlkem_keygen_noise2_sample_matrix2_avx2(
      sigma, rho, ahat[1][1], ahat[1][2], shat, ehat);
  mlkem_sample_ntt3_row2_mem_parity_avx2(
      rho, ahat[2][0], ahat[2][1], ahat[2][2]);
}
#endif

#if defined(__AVX2__) && !defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL)
static MLKEM_ALWAYS_INLINE void
sha3_256_1184_state_zero(mlkem_keccakf1600_avx2_state *state) {
  state->x0 = _mm256_setzero_si256();
  state->x1 = _mm256_setzero_si256();
  state->x2 = _mm256_setzero_si256();
  state->x3 = _mm256_setzero_si256();
  state->x4 = _mm256_setzero_si256();
  state->x5 = _mm256_setzero_si256();
  state->x6 = _mm256_setzero_si256();
}

static MLKEM_ALWAYS_INLINE void sha3_256_1184_absorb_rate(
    mlkem_keccakf1600_avx2_state *state, const uint8_t in[136]) {
  state->x0 = _mm256_xor_si256(
      state->x0, _mm256_set1_epi64x((long long)load64_le(in + 0)));
  state->x1 = _mm256_xor_si256(
      state->x1, _mm256_loadu_si256((const __m256i *)(const void *)(in + 8)));
  state->x2 = _mm256_xor_si256(
      state->x2,
      _mm256_setr_epi64x((long long)load64_le(in + 80), 0,
                         (long long)load64_le(in + 40),
                         (long long)load64_le(in + 120)));
  state->x3 = _mm256_xor_si256(
      state->x3,
      _mm256_setr_epi64x((long long)load64_le(in + 128),
                         (long long)load64_le(in + 56), 0,
                         (long long)load64_le(in + 112)));
  state->x4 = _mm256_xor_si256(
      state->x4,
      _mm256_setr_epi64x((long long)load64_le(in + 88), 0,
                         (long long)load64_le(in + 64), 0));
  state->x5 = _mm256_xor_si256(
      state->x5,
      _mm256_setr_epi64x(0, 0, (long long)load64_le(in + 104),
                         (long long)load64_le(in + 72)));
  state->x6 = _mm256_xor_si256(
      state->x6,
      _mm256_setr_epi64x((long long)load64_le(in + 48),
                         (long long)load64_le(in + 96), 0, 0));
}

static MLKEM_ALWAYS_INLINE void sha3_256_1184_absorb_tail(
    mlkem_keccakf1600_avx2_state *state, const uint8_t in[96]) {
  state->x0 = _mm256_xor_si256(
      state->x0, _mm256_set1_epi64x((long long)load64_le(in + 0)));
  state->x1 = _mm256_xor_si256(
      state->x1, _mm256_loadu_si256((const __m256i *)(const void *)(in + 8)));
  state->x2 = _mm256_xor_si256(
      state->x2,
      _mm256_setr_epi64x((long long)load64_le(in + 80), 0,
                         (long long)load64_le(in + 40), 0));
  state->x3 = _mm256_xor_si256(
      state->x3,
      _mm256_setr_epi64x((long long)0x8000000000000000ULL,
                         (long long)load64_le(in + 56), 0, 0));
  state->x4 = _mm256_xor_si256(
      state->x4,
      _mm256_setr_epi64x((long long)load64_le(in + 88), 0,
                         (long long)load64_le(in + 64), 0));
  state->x5 = _mm256_xor_si256(
      state->x5,
      _mm256_setr_epi64x(0, 0, 0, (long long)load64_le(in + 72)));
  state->x6 = _mm256_xor_si256(
      state->x6,
      _mm256_setr_epi64x((long long)load64_le(in + 48), 0x06, 0, 0));
}

#if defined(__clang__) && defined(__AVX2__) && !defined(__AVX512F__)
static MLKEM_CLANG_AVX2_NOINLINE_MINSIZE void
#else
static MLKEM_NOINLINE void
#endif
sha3_256_1184_avx2(const uint8_t in[1184], uint8_t out[32]) {
  mlkem_keccakf1600_avx2_state state;
  sha3_256_1184_state_zero(&state);

  for (int block = 0; block < 8; block++) {
    sha3_256_1184_absorb_rate(&state, in + (size_t)block * 136);
    mlkem_keccakf1600_avx2_permute_native_rotate(&state);
  }
  sha3_256_1184_absorb_tail(&state, in + 8 * 136);
  mlkem_keccakf1600_avx2_permute_native_rotate(&state);

  uint64_t lane0 = (uint64_t)_mm256_extract_epi64(state.x0, 0);
  memcpy(out, &lane0, sizeof(lane0));
  _mm_storeu_si128((__m128i *)(void *)(out + 8),
                   _mm256_castsi256_si128(state.x1));
  _mm_storel_epi64((__m128i *)(void *)(out + 24),
                   _mm256_extracti128_si256(state.x1, 1));
}
#endif
