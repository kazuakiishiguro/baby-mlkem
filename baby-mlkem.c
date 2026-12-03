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
 *   - Incomplete side-channel protections, no constant-time, etc.
 *****************************************************************************/
#include <assert.h>
#if defined(__AVX2__)
#include <immintrin.h>
#endif
#if defined(__linux__)
#include <linux/random.h>
#endif
#include <stdint.h>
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

#if !defined(__AVX2__)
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
#else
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
    return;
  }
#endif

  keccak_ctx ctx;
  keccak_init(&ctx, 72);
  keccak_absorb(&ctx, in, inlen);
  keccak_finalize(&ctx, 0x06);
  keccak_squeeze(&ctx, out64, 64);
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
}

