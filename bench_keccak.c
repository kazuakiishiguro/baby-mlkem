/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "baby-mlkem.c"

#if defined(__AVX2__)
#include "keccakf1600_avx2.h"
#endif

#if defined(__AVX2__) && defined(MLKEM_BENCH_VENDOR_KECCAKP)
#include "include/pqclean_avx2/keccak4x/KeccakP-1600-times4-SnP.h"
#endif

#define KECCAK_BENCH_LANES 8

static volatile uint64_t bench_keccak_sink;
static uint8_t bench_seed32[KECCAK_BENCH_LANES][32];
static uint8_t bench_msg64[KECCAK_BENCH_LANES][64];
static uint8_t bench_pk[KECCAK_BENCH_LANES][K * 384 + 32];
static uint8_t bench_pk_copy[KECCAK_BENCH_LANES][K * 384 + 32];
static uint8_t bench_prfout[KECCAK_BENCH_LANES][64 * ETA1];
static uint8_t bench_prfout3[KECCAK_BENCH_LANES][3][64 * ETA2];
static uint8_t bench_prfout4[KECCAK_BENCH_LANES][4][64 * ETA2];
static uint8_t bench_stream[KECCAK_BENCH_LANES][SAMPLE_NTT_STREAM_CHUNK];
static uint64_t bench_state[KECCAK_BENCH_LANES][25];
#if defined(__AVX2__)
static __m256i bench_state4[KECCAK_BENCH_LANES][25];
#if defined(MLKEM_BENCH_VENDOR_KECCAKP)
static uint8_t bench_vendor_state4[KECCAK_BENCH_LANES][KeccakP1600times4_statesSizeInBytes]
    __attribute__((aligned(32)));
#endif
#endif
static poly256 bench_poly[KECCAK_BENCH_LANES];
static poly256 bench_poly3[KECCAK_BENCH_LANES][3];
static poly256 bench_poly4[KECCAK_BENCH_LANES][4];
static int16_t bench_cbd_aos4[KECCAK_BENCH_LANES][N][4];
static int16_t bench_cbd_tile2x4[KECCAK_BENCH_LANES][N / 2][8];

static MLKEM_NOINLINE void bench_keccakf_mem(uint64_t st[25]) {
  uint64_t e[25];
  uint64_t *src = st;
  uint64_t *dst = e;
  uint64_t c0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
  uint64_t c1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
  uint64_t c2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
  uint64_t c3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
  uint64_t c4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];

  for (int round = 0; round < 24; round++) {
    uint64_t d0 = c4 ^ ROTL64(c1, 1);
    uint64_t d1 = c0 ^ ROTL64(c2, 1);
    uint64_t d2 = c1 ^ ROTL64(c3, 1);
    uint64_t d3 = c2 ^ ROTL64(c4, 1);
    uint64_t d4 = c3 ^ ROTL64(c0, 1);
    uint64_t n0, n1, n2, n3, n4;

#define A(i, d) (src[(i)] ^ (d))
#define CHI(x, y, z) ((x) ^ (~(y) & (z)))
#define STORE_INIT(i, expr, n)                                                \
  do {                                                                        \
    (n) = (expr);                                                             \
    dst[(i)] = (n);                                                           \
  } while (0)
#define STORE_ACC(i, expr, n)                                                 \
  do {                                                                        \
    uint64_t v_ = (expr);                                                     \
    dst[(i)] = v_;                                                            \
    (n) ^= v_;                                                                \
  } while (0)

    uint64_t b0 = A(0, d0);
    uint64_t b1 = ROTL64(A(6, d1), 44);
    uint64_t b2 = ROTL64(A(12, d2), 43);
    uint64_t b3 = ROTL64(A(18, d3), 21);
    uint64_t b4 = ROTL64(A(24, d4), 14);
    STORE_INIT(0, CHI(b0, b1, b2) ^ rc[round], n0);
    STORE_INIT(1, CHI(b1, b2, b3), n1);
    STORE_INIT(2, CHI(b2, b3, b4), n2);
    STORE_INIT(3, CHI(b3, b4, b0), n3);
    STORE_INIT(4, CHI(b4, b0, b1), n4);

    b0 = ROTL64(A(3, d3), 28);
    b1 = ROTL64(A(9, d4), 20);
    b2 = ROTL64(A(10, d0), 3);
    b3 = ROTL64(A(16, d1), 45);
    b4 = ROTL64(A(22, d2), 61);
    STORE_ACC(5, CHI(b0, b1, b2), n0);
    STORE_ACC(6, CHI(b1, b2, b3), n1);
    STORE_ACC(7, CHI(b2, b3, b4), n2);
    STORE_ACC(8, CHI(b3, b4, b0), n3);
    STORE_ACC(9, CHI(b4, b0, b1), n4);

    b0 = ROTL64(A(1, d1), 1);
    b1 = ROTL64(A(7, d2), 6);
    b2 = ROTL64(A(13, d3), 25);
    b3 = ROTL64(A(19, d4), 8);
    b4 = ROTL64(A(20, d0), 18);
    STORE_ACC(10, CHI(b0, b1, b2), n0);
    STORE_ACC(11, CHI(b1, b2, b3), n1);
    STORE_ACC(12, CHI(b2, b3, b4), n2);
    STORE_ACC(13, CHI(b3, b4, b0), n3);
    STORE_ACC(14, CHI(b4, b0, b1), n4);

    b0 = ROTL64(A(4, d4), 27);
    b1 = ROTL64(A(5, d0), 36);
    b2 = ROTL64(A(11, d1), 10);
    b3 = ROTL64(A(17, d2), 15);
    b4 = ROTL64(A(23, d3), 56);
    STORE_ACC(15, CHI(b0, b1, b2), n0);
    STORE_ACC(16, CHI(b1, b2, b3), n1);
    STORE_ACC(17, CHI(b2, b3, b4), n2);
    STORE_ACC(18, CHI(b3, b4, b0), n3);
    STORE_ACC(19, CHI(b4, b0, b1), n4);

    b0 = ROTL64(A(2, d2), 62);
    b1 = ROTL64(A(8, d3), 55);
    b2 = ROTL64(A(14, d4), 39);
    b3 = ROTL64(A(15, d0), 41);
    b4 = ROTL64(A(21, d1), 2);
    STORE_ACC(20, CHI(b0, b1, b2), n0);
    STORE_ACC(21, CHI(b1, b2, b3), n1);
    STORE_ACC(22, CHI(b2, b3, b4), n2);
    STORE_ACC(23, CHI(b3, b4, b0), n3);
    STORE_ACC(24, CHI(b4, b0, b1), n4);

    c0 = n0;
    c1 = n1;
    c2 = n2;
    c3 = n3;
    c4 = n4;

#undef STORE_ACC
#undef STORE_INIT
#undef CHI
#undef A

    uint64_t *tmp = src;
    src = dst;
    dst = tmp;
  }
}

static uint64_t now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    perror("clock_gettime");
    exit(EXIT_FAILURE);
  }
  return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static size_t parse_iters(const char *arg) {
  char *end = NULL;
  unsigned long long value = 0;
  errno = 0;
  value = strtoull(arg, &end, 10);
  if (errno != 0 || end == arg || *end != '\0' || value == 0ULL) {
    fprintf(stderr, "invalid iteration count: %s\n", arg);
    exit(EXIT_FAILURE);
  }
  return (size_t)value;
}

static void print_metric(const char *name, uint64_t elapsed_ns, size_t iters) {
  double ns_per_op = (double)elapsed_ns / (double)iters;
  double ops_per_s = 1000000000.0 / ns_per_op;
  printf("%s_ns_per_op=%.2f\n", name, ns_per_op);
  printf("%s_ops_per_s=%.2f\n", name, ops_per_s);
}

static uint64_t checksum_bytes(const uint8_t *p, size_t len) {
  uint64_t acc = 0x9E3779B97F4A7C15ULL;
  for (size_t i = 0; i < len; i++) {
    acc ^= p[i];
    acc *= 0xD6E8FEB86659FD93ULL;
  }
  return acc;
}

static uint64_t checksum_poly(const poly256 p) {
  uint64_t acc = 0xD1B54A32D192ED03ULL;
  for (int i = 0; i < N; i++) {
    acc ^= (uint16_t)p[i];
    acc *= 0x9E3779B97F4A7C15ULL;
  }
  return acc;
}

static void pack_poly3_aos4(const poly256 p0, const poly256 p1,
                            const poly256 p2, int16_t out[N][4]) {
#if defined(__clang__)
#pragma clang loop vectorize_width(16) interleave_count(1)
#endif
  for (int i = 0; i < N; i++) {
    out[i][0] = p0[i];
    out[i][1] = p1[i];
    out[i][2] = p2[i];
    out[i][3] = 0;
  }
}

static void pack_poly4_tile2x4(const poly256 p0, const poly256 p1,
                               const poly256 p2, const poly256 p3,
                               int16_t out[N / 2][8]) {
#if defined(__clang__)
#pragma clang loop vectorize_width(8) interleave_count(1)
#endif
  for (int i = 0; i < N; i += 2) {
    int t = i >> 1;
    out[t][0] = p0[i];
    out[t][1] = p1[i];
    out[t][2] = p2[i];
    out[t][3] = p3[i];
    out[t][4] = p0[i + 1];
    out[t][5] = p1[i + 1];
    out[t][6] = p2[i + 1];
    out[t][7] = p3[i + 1];
  }
}

#if defined(__AVX2__)
static inline void bench_cbd_eta2_decode32_avx2(__m128i bytes,
                                                __m256i *out0,
                                                __m256i *out1) {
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
  *out0 = _mm256_permute2x128_si256(a, b, 0x20);
  *out1 = _mm256_permute2x128_si256(a, b, 0x31);
}

static inline void bench_cbd_eta2_decode32_signed_avx2(__m128i bytes,
                                                       __m256i *out0,
                                                       __m256i *out1) {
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
  *out0 = _mm256_permute2x128_si256(a, b, 0x20);
  *out1 = _mm256_permute2x128_si256(a, b, 0x31);
}

static inline void bench_store_aos4_i16x16_avx2(__m256i v0, __m256i v1,
                                                __m256i v2,
                                                int16_t out[16][4]) {
  const __m256i zero = _mm256_setzero_si256();
  __m256i ab_lo = _mm256_unpacklo_epi16(v0, v1);
  __m256i ab_hi = _mm256_unpackhi_epi16(v0, v1);
  __m256i cz_lo = _mm256_unpacklo_epi16(v2, zero);
  __m256i cz_hi = _mm256_unpackhi_epi16(v2, zero);
  __m256i q0 = _mm256_unpacklo_epi32(ab_lo, cz_lo);
  __m256i q1 = _mm256_unpackhi_epi32(ab_lo, cz_lo);
  __m256i q2 = _mm256_unpacklo_epi32(ab_hi, cz_hi);
  __m256i q3 = _mm256_unpackhi_epi32(ab_hi, cz_hi);
  int16_t *base = &out[0][0];
  _mm256_storeu_si256((__m256i *)(base + 0),
                      _mm256_permute2x128_si256(q0, q1, 0x20));
  _mm256_storeu_si256((__m256i *)(base + 16),
                      _mm256_permute2x128_si256(q2, q3, 0x20));
  _mm256_storeu_si256((__m256i *)(base + 32),
                      _mm256_permute2x128_si256(q0, q1, 0x31));
  _mm256_storeu_si256((__m256i *)(base + 48),
                      _mm256_permute2x128_si256(q2, q3, 0x31));
}

static inline void bench_store_tile2x4_i16x16_avx2(
    __m256i v0, __m256i v1, __m256i v2, __m256i v3, int16_t out[8][8]) {
  __m256i ab_lo = _mm256_unpacklo_epi16(v0, v1);
  __m256i ab_hi = _mm256_unpackhi_epi16(v0, v1);
  __m256i cd_lo = _mm256_unpacklo_epi16(v2, v3);
  __m256i cd_hi = _mm256_unpackhi_epi16(v2, v3);
  __m256i q0 = _mm256_unpacklo_epi32(ab_lo, cd_lo);
  __m256i q1 = _mm256_unpackhi_epi32(ab_lo, cd_lo);
  __m256i q2 = _mm256_unpacklo_epi32(ab_hi, cd_hi);
  __m256i q3 = _mm256_unpackhi_epi32(ab_hi, cd_hi);
  int16_t *base = &out[0][0];
  _mm256_storeu_si256((__m256i *)(base + 0),
                      _mm256_permute2x128_si256(q0, q1, 0x20));
  _mm256_storeu_si256((__m256i *)(base + 16),
                      _mm256_permute2x128_si256(q2, q3, 0x20));
  _mm256_storeu_si256((__m256i *)(base + 32),
                      _mm256_permute2x128_si256(q0, q1, 0x31));
  _mm256_storeu_si256((__m256i *)(base + 48),
                      _mm256_permute2x128_si256(q2, q3, 0x31));
}

static void sha3_256_public_key_lane0_keccakf4(const uint8_t *in,
                                                uint8_t out[32]) {
  __m256i st[25];

  for (int i = 0; i < 25; i++) {
    st[i] = _mm256_setzero_si256();
  }

  for (int block = 0; block < 8; block++) {
    const uint8_t *p = in + (size_t)block * 136;
    for (int lane = 0; lane < 16; lane++) {
      st[lane] = keccak_xor_lane0_u64(st[lane], load64_le(p + 8 * lane));
    }
    st[16] = keccak_xor_lane0_u64(st[16], load64_le(p + 128));
    keccakf4(st);
  }

  const uint8_t *tail = in + 8 * 136;
  for (int lane = 0; lane < 12; lane++) {
    st[lane] = keccak_xor_lane0_u64(st[lane], load64_le(tail + 8 * lane));
  }
  st[12] = keccak_xor_lane0_u64(st[12], 0x06u);
  st[16] = keccak_xor_lane0_u64(st[16], 0x8000000000000000ULL);
  keccakf4(st);

  for (int lane = 0; lane < 4; lane++) {
    uint64_t word = keccak_lane0_u64(st[lane]);
    memcpy(out + 8 * lane, &word, sizeof(word));
  }
}

#endif

static inline int16_t bench_cbd_eta2_scalar_value(uint32_t d, int j) {
  int a = (int)((d >> (4 * j)) & 0x3u);
  int b = (int)((d >> (4 * j + 2)) & 0x3u);
  int val = a - b;
  return (int16_t)(val < 0 ? val + Q : val);
}

#if defined(__AVX2__)
static void sample_poly_cbd_eta2_signed_avx2(const uint8_t *data,
                                             poly256 out) {
  for (int i = 0; i < N / 32; i++) {
    __m256i lo, hi;
    bench_cbd_eta2_decode32_signed_avx2(
        _mm_loadu_si128((const __m128i *)(data + 16 * i)), &lo, &hi);
    _mm256_storeu_si256((__m256i *)(out + 32 * i), lo);
    _mm256_storeu_si256((__m256i *)(out + 32 * i + 16), hi);
  }
}
#endif

static void sample_poly_cbd_eta2x3_aos4_direct(const uint8_t *data0,
                                               const uint8_t *data1,
                                               const uint8_t *data2,
                                               int16_t out[N][4]) {
#if defined(__AVX2__)
  for (int i = 0; i < N / 32; i++) {
    __m256i p0_lo, p0_hi, p1_lo, p1_hi, p2_lo, p2_hi;
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data0 + 16 * i)), &p0_lo, &p0_hi);
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data1 + 16 * i)), &p1_lo, &p1_hi);
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data2 + 16 * i)), &p2_lo, &p2_hi);
    bench_store_aos4_i16x16_avx2(p0_lo, p1_lo, p2_lo, out + 32 * i);
    bench_store_aos4_i16x16_avx2(p0_hi, p1_hi, p2_hi,
                                 out + 32 * i + 16);
  }
  return;
#endif

  for (int i = 0; i < N / 8; i++) {
    uint32_t t0 = load32_le(data0 + 4 * i);
    uint32_t t1 = load32_le(data1 + 4 * i);
    uint32_t t2 = load32_le(data2 + 4 * i);
    uint32_t d0 = (t0 & 0x55555555u) + ((t0 >> 1) & 0x55555555u);
    uint32_t d1 = (t1 & 0x55555555u) + ((t1 >> 1) & 0x55555555u);
    uint32_t d2 = (t2 & 0x55555555u) + ((t2 >> 1) & 0x55555555u);
    for (int j = 0; j < 8; j++) {
      out[8 * i + j][0] = bench_cbd_eta2_scalar_value(d0, j);
      out[8 * i + j][1] = bench_cbd_eta2_scalar_value(d1, j);
      out[8 * i + j][2] = bench_cbd_eta2_scalar_value(d2, j);
      out[8 * i + j][3] = 0;
    }
  }
}

static void sample_poly_cbd_eta2x4_tile2x4_direct(const uint8_t *data0,
                                                  const uint8_t *data1,
                                                  const uint8_t *data2,
                                                  const uint8_t *data3,
                                                  int16_t out[N / 2][8]) {
#if defined(__AVX2__)
  for (int i = 0; i < N / 32; i++) {
    __m256i p0_lo, p0_hi, p1_lo, p1_hi, p2_lo, p2_hi, p3_lo, p3_hi;
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data0 + 16 * i)), &p0_lo, &p0_hi);
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data1 + 16 * i)), &p1_lo, &p1_hi);
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data2 + 16 * i)), &p2_lo, &p2_hi);
    bench_cbd_eta2_decode32_avx2(
        _mm_loadu_si128((const __m128i *)(data3 + 16 * i)), &p3_lo, &p3_hi);
    bench_store_tile2x4_i16x16_avx2(p0_lo, p1_lo, p2_lo, p3_lo,
                                    out + 16 * i);
    bench_store_tile2x4_i16x16_avx2(p0_hi, p1_hi, p2_hi, p3_hi,
                                    out + 16 * i + 8);
  }
  return;
#endif

  for (int i = 0; i < N / 8; i++) {
    uint32_t t0 = load32_le(data0 + 4 * i);
    uint32_t t1 = load32_le(data1 + 4 * i);
    uint32_t t2 = load32_le(data2 + 4 * i);
    uint32_t t3 = load32_le(data3 + 4 * i);
    uint32_t d0 = (t0 & 0x55555555u) + ((t0 >> 1) & 0x55555555u);
    uint32_t d1 = (t1 & 0x55555555u) + ((t1 >> 1) & 0x55555555u);
    uint32_t d2 = (t2 & 0x55555555u) + ((t2 >> 1) & 0x55555555u);
    uint32_t d3 = (t3 & 0x55555555u) + ((t3 >> 1) & 0x55555555u);
    for (int j = 0; j < 8; j++) {
      int t = 4 * i + (j >> 1);
      int off = (j & 1) << 2;
      out[t][off + 0] = bench_cbd_eta2_scalar_value(d0, j);
      out[t][off + 1] = bench_cbd_eta2_scalar_value(d1, j);
      out[t][off + 2] = bench_cbd_eta2_scalar_value(d2, j);
      out[t][off + 3] = bench_cbd_eta2_scalar_value(d3, j);
    }
  }
}

#if defined(__AVX2__)
static void bench_prf_cbd_eta2x2_direct_32(const uint8_t seed[32],
                                           const uint8_t nonce[4],
                                           poly256 out0, poly256 out1) {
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
}

static MLKEM_NOINLINE void bench_prf_cbd_eta2x2_mem_32(
    const uint8_t seed[32], const uint8_t nonce[4], poly256 out0,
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

  keccakf4_mem(st);

  for (int i = 0; i < 16; i++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[i]),
                                     out0 + 16 * i, out1 + 16 * i);
  }
}

static void bench_prf_cbd_eta2x3_direct_32(const uint8_t seed[32],
                                           const uint8_t nonce[4],
                                           poly256 out0, poly256 out1,
                                           poly256 out2) {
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
    sample_poly_cbd_eta2_store1_avx2(_mm256_extracti128_si256(st[i], 1),
                                     out2 + 16 * i);
  }
}

static void bench_prf_cbd_eta2x3_mem_32(const uint8_t seed[32],
                                        const uint8_t nonce[4],
                                        poly256 out0, poly256 out1,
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

  keccakf4_mem(st);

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
#else
  for (int i = 0; i < 16; i++) {
    sample_poly_cbd_eta2_store2_avx2(_mm256_castsi256_si128(st[i]),
                                     out0 + 16 * i, out1 + 16 * i);
    sample_poly_cbd_eta2_store1_avx2(_mm256_extracti128_si256(st[i], 1),
                                     out2 + 16 * i);
  }
#endif
}

static void bench_prf_cbd_eta2x4_mem_32(
    const uint8_t seed[32], const uint8_t nonce[4], poly256 out0,
    poly256 out1, poly256 out2, poly256 out3) {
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
}

static void bench_prf_cbd_eta2x4_tile2x4_direct_32(
    const uint8_t seed[32], const uint8_t nonce[4], int16_t out[N / 2][8]) {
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
    __m256i p0, p1, p2, p3;
    bench_cbd_eta2_decode32_avx2(_mm256_castsi256_si128(st[i]), &p0, &p1);
    bench_cbd_eta2_decode32_avx2(_mm256_extracti128_si256(st[i], 1), &p2,
                                 &p3);
    bench_store_tile2x4_i16x16_avx2(p0, p1, p2, p3, out + 8 * i);
  }
}
#endif

static uint64_t checksum_state(const uint64_t st[25]) {
  uint64_t acc = 0x94D049BB133111EBULL;
  for (int i = 0; i < 25; i++) {
    acc ^= st[i];
    acc *= 0xD6E8FEB86659FD93ULL;
  }
  return acc;
}

static void fill_bytes(uint8_t *out, size_t len, uint64_t seed) {
  uint64_t x = seed * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL;
  for (size_t i = 0; i < len; i++) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    out[i] = (uint8_t)x;
    x += 0x9E3779B97F4A7C15ULL;
  }
}

static void init_inputs(void) {
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    fill_bytes(bench_seed32[lane], sizeof(bench_seed32[lane]),
               0x1000u + (uint64_t)lane);
    fill_bytes(bench_msg64[lane], sizeof(bench_msg64[lane]),
               0x2000u + (uint64_t)lane);
    fill_bytes(bench_pk[lane], sizeof(bench_pk[lane]),
               0x2800u + (uint64_t)lane);
    memset(bench_prfout[lane], 0, sizeof(bench_prfout[lane]));
    memset(bench_stream[lane], 0, sizeof(bench_stream[lane]));
    memset(bench_poly[lane], 0, sizeof(poly256));
    for (int i = 0; i < 25; i++) {
      bench_state[lane][i] = ((uint64_t)lane << 56) ^
                             ((uint64_t)i * 0x9E3779B97F4A7C15ULL);
    }
  }
#if defined(__AVX2__)
  for (int group = 0; group < KECCAK_BENCH_LANES; group++) {
    for (int word = 0; word < 25; word++) {
      uint64_t base = (uint64_t)word * 0x9E3779B97F4A7C15ULL;
      bench_state4[group][word] = _mm256_set_epi64x(
          ((uint64_t)(4 * group + 3) << 56) ^ base,
          ((uint64_t)(4 * group + 2) << 56) ^ base,
          ((uint64_t)(4 * group + 1) << 56) ^ base,
          ((uint64_t)(4 * group + 0) << 56) ^ base);
    }
#if defined(MLKEM_BENCH_VENDOR_KECCAKP)
    memcpy(bench_vendor_state4[group], bench_state4[group],
           sizeof(bench_state4[group]));
#endif
  }
#endif
}

static void validate_keccakf_mem_matches_current(void) {
  uint64_t current[25];
  uint64_t mem[25];

  for (int word = 0; word < 25; word++) {
    current[word] = ((uint64_t)(word + 17) << 48) ^
                    ((uint64_t)word * 0xD6E8FEB86659FD93ULL);
  }
  memcpy(mem, current, sizeof(mem));
  keccakf(current);
  bench_keccakf_mem(mem);
  if (memcmp(current, mem, sizeof(mem)) != 0) {
    fprintf(stderr, "scalar keccakf memory diagnostic mismatch\n");
    exit(EXIT_FAILURE);
  }
}

#if defined(__AVX2__)
static void validate_keccakf1_avx2_matches_current(void) {
  uint64_t current[25];
  uint64_t avx2[25];

  for (int input = 0; input < 4; input++) {
    for (int word = 0; word < 25; word++) {
      current[word] = ((uint64_t)(input + 19) << 56) ^
                      ((uint64_t)(word + input) * 0xD6E8FEB86659FD93ULL);
    }
    memcpy(avx2, current, sizeof(avx2));
    keccakf(current);
    mlkem_keccakf1600_avx2(avx2);
    if (memcmp(current, avx2, sizeof(avx2)) != 0) {
      fprintf(stderr, "single-state AVX2 keccakf mismatch input=%d\n", input);
      exit(EXIT_FAILURE);
    }
  }
}
#endif

#if defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL)
static void validate_sha3_256_1184_avx512vl_patterns(void) {
  uint8_t input[1184];
  uint8_t reference[32];
  uint8_t actual[32];

  for (int fixture = 0; fixture < 256; fixture++) {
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
      fill_bytes(input, sizeof(input), 0x11840000u + (uint64_t)fixture);
    }

    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, input, sizeof(input));
    keccak_finalize(&ctx, 0x06);
    keccak_squeeze(&ctx, reference, sizeof(reference));
    mlkem_sha3_256_1184_avx512vl(input, actual);
    if (memcmp(reference, actual, sizeof(reference)) != 0) {
      fprintf(stderr, "fixed AVX512VL public-key hash mismatch fixture=%d\n",
              fixture);
      exit(EXIT_FAILURE);
    }
  }
}
#endif

#if defined(__AVX2__)
static void validate_keccakf4_matches_scalar(void) {
  uint64_t scalar[4][25];
  __m256i packed[25];

  for (int lane = 0; lane < 4; lane++) {
    for (int word = 0; word < 25; word++) {
      scalar[lane][word] = ((uint64_t)(lane + 11) << 56) ^
                           ((uint64_t)word * 0xD6E8FEB86659FD93ULL);
    }
  }
  for (int word = 0; word < 25; word++) {
    packed[word] = _mm256_set_epi64x(scalar[3][word], scalar[2][word],
                                     scalar[1][word], scalar[0][word]);
  }

  for (int lane = 0; lane < 4; lane++) {
    keccakf(scalar[lane]);
  }
  __m256i packed_mem[25];
  memcpy(packed_mem, packed, sizeof(packed));

  keccakf4(packed);
  keccakf4_mem(packed_mem);

  for (int word = 0; word < 25; word++) {
    uint64_t lanes[4];
    uint64_t mem_lanes[4];
    _mm256_storeu_si256((__m256i *)lanes, packed[word]);
    _mm256_storeu_si256((__m256i *)mem_lanes, packed_mem[word]);
    for (int lane = 0; lane < 4; lane++) {
      if (lanes[lane] != scalar[lane][word]) {
        fprintf(stderr, "keccakf4 mismatch lane=%d word=%d\n", lane, word);
        exit(EXIT_FAILURE);
      }
      if (mem_lanes[lane] != scalar[lane][word]) {
        fprintf(stderr, "keccakf4_mem mismatch lane=%d word=%d\n", lane, word);
        exit(EXIT_FAILURE);
      }
    }
  }
}
#endif

#if defined(__AVX2__) && defined(MLKEM_BENCH_VENDOR_KECCAKP)
static void validate_vendor_keccakp4_matches_local(void) {
  __m256i local[25];
  uint8_t vendor[KeccakP1600times4_statesSizeInBytes]
      __attribute__((aligned(32)));

  for (int word = 0; word < 25; word++) {
    local[word] = _mm256_set_epi64x(
        ((uint64_t)(word + 41) << 32) ^ 3u,
        ((uint64_t)(word + 41) << 32) ^ 2u,
        ((uint64_t)(word + 41) << 32) ^ 1u,
        ((uint64_t)(word + 41) << 32) ^ 0u);
  }
  memcpy(vendor, local, sizeof(local));

  keccakf4(local);
  KeccakP1600times4_PermuteAll_24rounds(vendor);

  if (memcmp(local, vendor, sizeof(local)) != 0) {
    fprintf(stderr, "vendor KeccakP times4 mismatch\n");
    exit(EXIT_FAILURE);
  }
}
#endif

#if defined(__AVX2__)
static void validate_prf_cbd_direct_matches_current(void) {
  const uint8_t nonce2[4] = {4, 5, 0, 0};
  const uint8_t nonce3[4] = {4, 5, 6, 0};
  const uint8_t nonce4[4] = {4, 5, 6, 7};
  poly256 cur0, cur1, cur2, cur3, direct0, direct1, direct2;
  poly256 mem0, mem1, mem2, mem3;
  int16_t packed_tile[N / 2][8];
  int16_t direct_tile[N / 2][8];

  mlkem_prf_cbd_eta2x2_32(bench_seed32[0], nonce2, cur0, cur1);
  bench_prf_cbd_eta2x2_direct_32(bench_seed32[0], nonce2, direct0, direct1);
  if (memcmp(cur0, direct0, sizeof(poly256)) != 0 ||
      memcmp(cur1, direct1, sizeof(poly256)) != 0) {
    fprintf(stderr, "direct PRF/CBD x2 mismatch\n");
    exit(EXIT_FAILURE);
  }

  bench_prf_cbd_eta2x2_mem_32(bench_seed32[0], nonce2, mem0, mem1);
  if (memcmp(cur0, mem0, sizeof(poly256)) != 0 ||
      memcmp(cur1, mem1, sizeof(poly256)) != 0) {
    fprintf(stderr, "memory-resident PRF/CBD x2 mismatch\n");
    exit(EXIT_FAILURE);
  }

  mlkem_prf_cbd_eta2x3_32(bench_seed32[1], nonce3, cur0, cur1, cur2);
  bench_prf_cbd_eta2x3_direct_32(bench_seed32[1], nonce3, direct0, direct1,
                                 direct2);
  if (memcmp(cur0, direct0, sizeof(poly256)) != 0 ||
      memcmp(cur1, direct1, sizeof(poly256)) != 0 ||
      memcmp(cur2, direct2, sizeof(poly256)) != 0) {
    fprintf(stderr, "direct PRF/CBD x3 mismatch\n");
    exit(EXIT_FAILURE);
  }

  bench_prf_cbd_eta2x3_mem_32(bench_seed32[1], nonce3, mem0, mem1, mem2);
  if (memcmp(cur0, mem0, sizeof(poly256)) != 0 ||
      memcmp(cur1, mem1, sizeof(poly256)) != 0 ||
      memcmp(cur2, mem2, sizeof(poly256)) != 0) {
    fprintf(stderr, "memory-resident PRF/CBD x3 mismatch\n");
    exit(EXIT_FAILURE);
  }

  mlkem_prf_cbd_eta2x4_32(bench_seed32[2], nonce4, cur0, cur1, cur2, cur3);
  bench_prf_cbd_eta2x4_mem_32(bench_seed32[2], nonce4, mem0, mem1, mem2,
                              mem3);
  if (memcmp(cur0, mem0, sizeof(poly256)) != 0 ||
      memcmp(cur1, mem1, sizeof(poly256)) != 0 ||
      memcmp(cur2, mem2, sizeof(poly256)) != 0 ||
      memcmp(cur3, mem3, sizeof(poly256)) != 0) {
    fprintf(stderr, "memory-resident PRF/CBD x4 mismatch\n");
    exit(EXIT_FAILURE);
  }
  pack_poly4_tile2x4(cur0, cur1, cur2, cur3, packed_tile);
  bench_prf_cbd_eta2x4_tile2x4_direct_32(bench_seed32[2], nonce4,
                                         direct_tile);
  if (memcmp(packed_tile, direct_tile, sizeof(packed_tile)) != 0) {
    fprintf(stderr, "direct PRF/CBD x4 tile2x4 mismatch\n");
    exit(EXIT_FAILURE);
  }
}
#endif

#if defined(__AVX2__)
static void validate_cbd_eta2_signed_matches_current(void) {
  uint8_t prf[64 * ETA2];
  poly256 current, signed_out;

  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    fill_bytes(prf, sizeof(prf), 0xB000u + (uint64_t)lane);
    sample_poly_cbd(ETA2, prf, current);
    sample_poly_cbd_eta2_signed_avx2(prf, signed_out);
    for (int i = 0; i < N; i++) {
      int16_t sv = signed_out[i];
      int16_t cv = (int16_t)(sv < 0 ? sv + Q : sv);
      if (sv < -ETA2 || sv > ETA2 || cv != current[i]) {
        fprintf(stderr, "signed CBD mismatch lane=%d coeff=%d\n", lane, i);
        exit(EXIT_FAILURE);
      }
    }
  }
}
#endif

static void validate_cbd3_aos4_matches_pack(void) {
  uint8_t prf[3][64 * ETA2];
  poly256 p0, p1, p2;
  int16_t packed[N][4];
  int16_t direct[N][4];

  for (int poly = 0; poly < 3; poly++) {
    fill_bytes(prf[poly], sizeof(prf[poly]), 0xA000u + (uint64_t)poly);
  }
  sample_poly_cbd(ETA2, prf[0], p0);
  sample_poly_cbd(ETA2, prf[1], p1);
  sample_poly_cbd(ETA2, prf[2], p2);
  pack_poly3_aos4(p0, p1, p2, packed);
  sample_poly_cbd_eta2x3_aos4_direct(prf[0], prf[1], prf[2], direct);
  if (memcmp(packed, direct, sizeof(packed)) != 0) {
    fprintf(stderr, "direct CBD AoS4 mismatch\n");
    exit(EXIT_FAILURE);
  }
}

static void validate_cbd4_tile2x4_matches_pack(void) {
  uint8_t prf[4][64 * ETA2];
  poly256 p0, p1, p2, p3;
  int16_t packed[N / 2][8];
  int16_t direct[N / 2][8];

  for (int poly = 0; poly < 4; poly++) {
    fill_bytes(prf[poly], sizeof(prf[poly]), 0xA400u + (uint64_t)poly);
  }
  sample_poly_cbd(ETA2, prf[0], p0);
  sample_poly_cbd(ETA2, prf[1], p1);
  sample_poly_cbd(ETA2, prf[2], p2);
  sample_poly_cbd(ETA2, prf[3], p3);
  pack_poly4_tile2x4(p0, p1, p2, p3, packed);
  sample_poly_cbd_eta2x4_tile2x4_direct(prf[0], prf[1], prf[2], prf[3],
                                        direct);
  if (memcmp(packed, direct, sizeof(packed)) != 0) {
    fprintf(stderr, "direct CBD tile2x4 mismatch\n");
    exit(EXIT_FAILURE);
  }
}

static void validate_keccak_helpers(void) {
  uint8_t out0[64], out1[64];
  uint8_t prf0[64 * ETA1], prf1[64 * ETA1];
  poly256 p0, p1;

  init_inputs();
  validate_keccakf_mem_matches_current();
#if defined(__AVX2__)
  validate_keccakf1_avx2_matches_current();
  validate_keccakf4_matches_scalar();
  validate_prf_cbd_direct_matches_current();
  validate_cbd_eta2_signed_matches_current();
  sha3_256(bench_pk[0], sizeof(bench_pk[0]), out0);
  sha3_256_public_key_lane0_keccakf4(bench_pk[0], out1);
  if (memcmp(out0, out1, 32) != 0) {
    fprintf(stderr, "sha3_256 lane0 keccakf4 public-key mismatch\n");
    exit(EXIT_FAILURE);
  }
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, bench_pk[lane], sizeof(bench_pk[lane]));
    keccak_finalize(&ctx, 0x06);
    keccak_squeeze(&ctx, out0, 32);
    sha3_256_1184_avx2(bench_pk[lane], out1);
    if (memcmp(out0, out1, 32) != 0) {
      fprintf(stderr, "sha3_256 persistent AVX2 public-key mismatch lane=%d\n",
              lane);
      exit(EXIT_FAILURE);
    }
  }
#endif
#if defined(MLKEM_HAVE_SHA3_256_1184_AVX512VL)
  validate_sha3_256_1184_avx512vl_patterns();
#endif
  validate_cbd3_aos4_matches_pack();
  validate_cbd4_tile2x4_matches_pack();
  sha3_256_copy_1184(bench_pk_copy[0], bench_pk[0], out0);
  sha3_256(bench_pk[0], sizeof(bench_pk[0]), out1);
  if (memcmp(bench_pk_copy[0], bench_pk[0], sizeof(bench_pk[0])) != 0 ||
      memcmp(out0, out1, 32) != 0) {
    fprintf(stderr, "sha3_256 public-key copy+hash mismatch\n");
    exit(EXIT_FAILURE);
  }
  sha3_256(bench_seed32[0], sizeof(bench_seed32[0]), out0);
  pq_sha3_256(out1, bench_seed32[0], sizeof(bench_seed32[0]));
  if (memcmp(out0, out1, 32) != 0) {
    fprintf(stderr, "sha3_256 wrapper mismatch\n");
    exit(EXIT_FAILURE);
  }

  sha3_512(bench_msg64[0], sizeof(bench_msg64[0]), out0);
  pq_sha3_512(out1, bench_msg64[0], sizeof(bench_msg64[0]));
  if (memcmp(out0, out1, 64) != 0) {
    fprintf(stderr, "sha3_512 wrapper mismatch\n");
    exit(EXIT_FAILURE);
  }

  mlkem_prf(ETA1, bench_seed32[0], sizeof(bench_seed32[0]), 7, prf0);
  sample_poly_cbd(ETA1, prf0, p0);
  mlkem_prf(ETA1, bench_seed32[0], sizeof(bench_seed32[0]), 7, prf1);
  sample_poly_cbd(ETA1, prf1, p1);
  if (memcmp(p0, p1, sizeof(poly256)) != 0) {
    fprintf(stderr, "prf+cbd determinism mismatch\n");
    exit(EXIT_FAILURE);
  }

  sample_ntt(bench_seed32[0], 1, 2, p0);
  sample_ntt(bench_seed32[0], 1, 2, p1);
  if (memcmp(p0, p1, sizeof(poly256)) != 0) {
    fprintf(stderr, "sample_ntt determinism mismatch\n");
    exit(EXIT_FAILURE);
  }

  bench_keccak_sink ^= checksum_bytes(out0, sizeof(out0));
  bench_keccak_sink ^= checksum_poly(p0);
}

#if defined(__AVX2__)
static uint64_t bench_keccakf1_avx2_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_state[lane][0] ^= i;
    mlkem_keccakf1600_avx2(bench_state[lane]);
    acc ^= bench_state[lane][(i * 7u) % 25];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_keccakf4_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_state4[lane][0] = _mm256_xor_si256(
        bench_state4[lane][0], _mm256_set1_epi64x((long long)i));
    keccakf4(bench_state4[lane]);
    uint64_t words[4];
    _mm256_storeu_si256((__m256i *)words,
                        bench_state4[lane][(i * 7u) % 25]);
    acc ^= words[i & 3u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_keccakf4_mem_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_state4[lane][0] = _mm256_xor_si256(
        bench_state4[lane][0], _mm256_set1_epi64x((long long)i));
    keccakf4_mem(bench_state4[lane]);
    uint64_t words[4];
    _mm256_storeu_si256((__m256i *)words,
                        bench_state4[lane][(i * 7u) % 25]);
    acc ^= words[i & 3u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

#if defined(MLKEM_BENCH_VENDOR_KECCAKP)
static uint64_t bench_vendor_keccakp4_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    __m256i *st = (__m256i *)(void *)bench_vendor_state4[lane];
    st[0] = _mm256_xor_si256(st[0], _mm256_set1_epi64x((long long)i));
    KeccakP1600times4_PermuteAll_24rounds(bench_vendor_state4[lane]);
    uint64_t words[4];
    _mm256_storeu_si256((__m256i *)words, st[(i * 7u) % 25]);
    acc ^= words[i & 3u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}
#endif
#endif

static uint64_t bench_keccakf_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_state[lane][0] ^= i;
    keccakf(bench_state[lane]);
    acc ^= bench_state[lane][(i * 7u) % 25];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_keccakf_mem_perm(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_state[lane][0] ^= i;
    bench_keccakf_mem(bench_state[lane]);
    acc ^= bench_state[lane][(i * 7u) % 25];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sha3_256_32(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_256(bench_seed32[lane], sizeof(bench_seed32[lane]),
             bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 11u) & 31u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sha3_256_public_key(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_256(bench_pk[lane], sizeof(bench_pk[lane]), bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 37u) & 31u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sha3_256_copy_public_key(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_256_copy_1184(bench_pk_copy[lane], bench_pk[lane],
                       bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 47u) & 31u];
    acc ^= bench_pk_copy[lane][(i * 53u) % sizeof(bench_pk_copy[lane])];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

#if defined(__AVX2__)
static uint64_t bench_sha3_256_public_key_persistent_avx2(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_256_1184_avx2(bench_pk[lane], bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 43u) & 31u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sha3_256_public_key_lane0_keccakf4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_256_public_key_lane0_keccakf4(bench_pk[lane], bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 41u) & 31u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}
#endif

static uint64_t bench_sha3_512_32(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_512(bench_seed32[lane], sizeof(bench_seed32[lane]),
             bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 13u) & 63u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sha3_512_64(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sha3_512(bench_msg64[lane], sizeof(bench_msg64[lane]), bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 17u) & 63u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_mlkem_prf_eta2(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    mlkem_prf(ETA2, bench_seed32[lane], sizeof(bench_seed32[lane]),
              (uint8_t)i, bench_prfout[lane]);
    acc ^= bench_prfout[lane][(i * 19u) & 127u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

#if defined(__AVX2__)
static uint64_t bench_prf_cbd_eta2x2_current(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 0, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    mlkem_prf_cbd_eta2x2_32(bench_seed32[lane], nonce, bench_poly3[lane][0],
                            bench_poly3[lane][1]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 23u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 29u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x2_direct(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 0, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x2_direct_32(bench_seed32[lane], nonce,
                                   bench_poly3[lane][0],
                                   bench_poly3[lane][1]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 31u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 37u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x2_mem(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 0, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x2_mem_32(bench_seed32[lane], nonce,
                                bench_poly3[lane][0],
                                bench_poly3[lane][1]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 23u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 29u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x3_current(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    mlkem_prf_cbd_eta2x3_32(bench_seed32[lane], nonce, bench_poly3[lane][0],
                            bench_poly3[lane][1], bench_poly3[lane][2]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 41u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 43u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][2][(i * 47u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x3_direct(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x3_direct_32(bench_seed32[lane], nonce,
                                   bench_poly3[lane][0],
                                   bench_poly3[lane][1],
                                   bench_poly3[lane][2]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 53u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 59u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][2][(i * 61u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x3_mem(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 0};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x3_mem_32(bench_seed32[lane], nonce,
                                bench_poly3[lane][0],
                                bench_poly3[lane][1],
                                bench_poly3[lane][2]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 41u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 43u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][2][(i * 47u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x4_current(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 7};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    mlkem_prf_cbd_eta2x4_32(bench_seed32[lane], nonce, bench_poly4[lane][0],
                            bench_poly4[lane][1], bench_poly4[lane][2],
                            bench_poly4[lane][3]);
    acc ^= (uint16_t)bench_poly4[lane][0][(i * 67u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][1][(i * 71u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][2][(i * 73u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][3][(i * 79u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x4_mem(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 7};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x4_mem_32(
        bench_seed32[lane], nonce, bench_poly4[lane][0], bench_poly4[lane][1],
        bench_poly4[lane][2], bench_poly4[lane][3]);
    acc ^= (uint16_t)bench_poly4[lane][0][(i * 67u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][1][(i * 71u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][2][(i * 73u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][3][(i * 79u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_prf_cbd_eta2x4_direct_tile2x4(size_t iters) {
  const uint8_t nonce[4] = {4, 5, 6, 7};
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    bench_prf_cbd_eta2x4_tile2x4_direct_32(bench_seed32[lane], nonce,
                                           bench_cbd_tile2x4[lane]);
    acc ^= (uint16_t)bench_cbd_tile2x4[lane]
        [(i * 83u) & ((N / 2) - 1)][i & 7u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}
#endif

static uint64_t bench_sample_poly_cbd_eta2(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    fill_bytes(bench_prfout[lane], sizeof(bench_prfout[lane]),
               0x3000u + (uint64_t)lane);
  }
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd(ETA2, bench_prfout[lane], bench_poly[lane]);
    acc ^= (uint16_t)bench_poly[lane][(i * 23u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

#if defined(__AVX2__)
static uint64_t bench_sample_poly_cbd_eta2_signed(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    fill_bytes(bench_prfout[lane], sizeof(bench_prfout[lane]),
               0x3000u + (uint64_t)lane);
  }
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd_eta2_signed_avx2(bench_prfout[lane], bench_poly[lane]);
    acc ^= (uint16_t)bench_poly[lane][(i * 23u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}
#endif

static void prepare_cbd3_inputs(void) {
  init_inputs();
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    for (int poly = 0; poly < 3; poly++) {
      fill_bytes(bench_prfout3[lane][poly], sizeof(bench_prfout3[lane][poly]),
                 0x9000u + (uint64_t)lane * 3u + (uint64_t)poly);
    }
  }
}

static void prepare_cbd4_inputs(void) {
  init_inputs();
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    for (int poly = 0; poly < 4; poly++) {
      fill_bytes(bench_prfout4[lane][poly], sizeof(bench_prfout4[lane][poly]),
                 0x9400u + (uint64_t)lane * 4u + (uint64_t)poly);
    }
  }
}

static uint64_t bench_sample_poly_cbd_eta2x3(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd3_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd(ETA2, bench_prfout3[lane][0], bench_poly3[lane][0]);
    sample_poly_cbd(ETA2, bench_prfout3[lane][1], bench_poly3[lane][1]);
    sample_poly_cbd(ETA2, bench_prfout3[lane][2], bench_poly3[lane][2]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 29u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 31u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][2][(i * 37u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

#if defined(__AVX2__)
static uint64_t bench_sample_poly_cbd_eta2x3_signed(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd3_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd_eta2_signed_avx2(bench_prfout3[lane][0],
                                     bench_poly3[lane][0]);
    sample_poly_cbd_eta2_signed_avx2(bench_prfout3[lane][1],
                                     bench_poly3[lane][1]);
    sample_poly_cbd_eta2_signed_avx2(bench_prfout3[lane][2],
                                     bench_poly3[lane][2]);
    acc ^= (uint16_t)bench_poly3[lane][0][(i * 29u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][1][(i * 31u) & (N - 1)];
    acc ^= (uint16_t)bench_poly3[lane][2][(i * 37u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}
#endif

static uint64_t bench_sample_poly_cbd_eta2x3_pack_aos4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd3_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd(ETA2, bench_prfout3[lane][0], bench_poly3[lane][0]);
    sample_poly_cbd(ETA2, bench_prfout3[lane][1], bench_poly3[lane][1]);
    sample_poly_cbd(ETA2, bench_prfout3[lane][2], bench_poly3[lane][2]);
    pack_poly3_aos4(bench_poly3[lane][0], bench_poly3[lane][1],
                    bench_poly3[lane][2], bench_cbd_aos4[lane]);
    acc ^= (uint16_t)bench_cbd_aos4[lane][(i * 41u) & (N - 1)][i & 3u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_poly_cbd_eta2x3_direct_aos4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd3_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd_eta2x3_aos4_direct(bench_prfout3[lane][0],
                                       bench_prfout3[lane][1],
                                       bench_prfout3[lane][2],
                                       bench_cbd_aos4[lane]);
    acc ^= (uint16_t)bench_cbd_aos4[lane][(i * 43u) & (N - 1)][i & 3u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_poly_cbd_eta2x4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd4_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd(ETA2, bench_prfout4[lane][0], bench_poly4[lane][0]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][1], bench_poly4[lane][1]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][2], bench_poly4[lane][2]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][3], bench_poly4[lane][3]);
    acc ^= (uint16_t)bench_poly4[lane][0][(i * 47u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][1][(i * 53u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][2][(i * 59u) & (N - 1)];
    acc ^= (uint16_t)bench_poly4[lane][3][(i * 61u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_poly_cbd_eta2x4_pack_tile2x4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd4_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd(ETA2, bench_prfout4[lane][0], bench_poly4[lane][0]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][1], bench_poly4[lane][1]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][2], bench_poly4[lane][2]);
    sample_poly_cbd(ETA2, bench_prfout4[lane][3], bench_poly4[lane][3]);
    pack_poly4_tile2x4(bench_poly4[lane][0], bench_poly4[lane][1],
                       bench_poly4[lane][2], bench_poly4[lane][3],
                       bench_cbd_tile2x4[lane]);
    acc ^= (uint16_t)bench_cbd_tile2x4[lane]
        [(i * 67u) & ((N / 2) - 1)][i & 7u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_poly_cbd_eta2x4_direct_tile2x4(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  prepare_cbd4_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_poly_cbd_eta2x4_tile2x4_direct(
        bench_prfout4[lane][0], bench_prfout4[lane][1],
        bench_prfout4[lane][2], bench_prfout4[lane][3],
        bench_cbd_tile2x4[lane]);
    acc ^= (uint16_t)bench_cbd_tile2x4[lane]
        [(i * 71u) & ((N / 2) - 1)][i & 7u];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_ntt_parse(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  for (int lane = 0; lane < KECCAK_BENCH_LANES; lane++) {
    fill_bytes(bench_stream[lane], sizeof(bench_stream[lane]),
               0x4000u + (uint64_t)lane);
  }
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    int count = sample_ntt_parse_stream(bench_stream[lane],
                                        sizeof(bench_stream[lane]),
                                        bench_poly[lane], 0);
    acc ^= (uint64_t)(unsigned)count;
    acc ^= (uint16_t)bench_poly[lane][(i * 29u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

static uint64_t bench_sample_ntt_full(size_t iters) {
  uint64_t acc = 0;
  uint64_t t0, t1;
  init_inputs();
  t0 = now_ns();
  for (size_t i = 0; i < iters; i++) {
    size_t lane = i & (KECCAK_BENCH_LANES - 1);
    sample_ntt(bench_seed32[lane], (int)(i % K), (int)((i / K) % K),
               bench_poly[lane]);
    acc ^= (uint16_t)bench_poly[lane][(i * 31u) & (N - 1)];
  }
  t1 = now_ns();
  bench_keccak_sink ^= acc;
  return t1 - t0;
}

int main(int argc, char **argv) {
  size_t iters = 200000;

  if (argc > 2) {
    fprintf(stderr, "usage: %s [iterations]\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (argc == 2) {
    iters = parse_iters(argv[1]);
  }

  validate_keccak_helpers();
#if defined(__AVX2__) && defined(MLKEM_BENCH_VENDOR_KECCAKP)
  validate_vendor_keccakp4_matches_local();
#endif

  printf("mlkem_keccak_bench_iterations=%zu\n", iters);
  print_metric("mlkem_keccakf", bench_keccakf_perm(iters), iters);
  print_metric("mlkem_keccakf_mem", bench_keccakf_mem_perm(iters), iters);
#if defined(__AVX2__)
  print_metric("mlkem_keccakf1_avx2", bench_keccakf1_avx2_perm(iters), iters);
  print_metric("mlkem_keccakf4", bench_keccakf4_perm(iters), iters);
  print_metric("mlkem_keccakf4_mem", bench_keccakf4_mem_perm(iters), iters);
#if defined(MLKEM_BENCH_VENDOR_KECCAKP)
  print_metric("mlkem_vendor_keccakp4", bench_vendor_keccakp4_perm(iters),
               iters);
#endif
#endif
  print_metric("mlkem_sha3_256_32", bench_sha3_256_32(iters), iters);
  print_metric("mlkem_sha3_256_public_key",
               bench_sha3_256_public_key(iters), iters);
  print_metric("mlkem_sha3_256_copy_public_key",
               bench_sha3_256_copy_public_key(iters), iters);
#if defined(__AVX2__)
  print_metric("mlkem_sha3_256_public_key_persistent_avx2",
               bench_sha3_256_public_key_persistent_avx2(iters), iters);
  print_metric("mlkem_sha3_256_public_key_lane0_keccakf4",
               bench_sha3_256_public_key_lane0_keccakf4(iters), iters);
#endif
  print_metric("mlkem_sha3_512_32", bench_sha3_512_32(iters), iters);
  print_metric("mlkem_sha3_512_64", bench_sha3_512_64(iters), iters);
  print_metric("mlkem_prf_eta2", bench_mlkem_prf_eta2(iters), iters);
#if defined(__AVX2__)
  print_metric("mlkem_prf_cbd_eta2x2_current",
               bench_prf_cbd_eta2x2_current(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x2_direct",
               bench_prf_cbd_eta2x2_direct(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x2_mem",
               bench_prf_cbd_eta2x2_mem(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x3_current",
               bench_prf_cbd_eta2x3_current(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x3_direct",
               bench_prf_cbd_eta2x3_direct(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x3_mem",
               bench_prf_cbd_eta2x3_mem(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x4_current",
               bench_prf_cbd_eta2x4_current(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x4_mem",
               bench_prf_cbd_eta2x4_mem(iters), iters);
  print_metric("mlkem_prf_cbd_eta2x4_direct_tile2x4",
               bench_prf_cbd_eta2x4_direct_tile2x4(iters), iters);
#endif
  print_metric("mlkem_cbd_eta2", bench_sample_poly_cbd_eta2(iters), iters);
#if defined(__AVX2__)
  print_metric("mlkem_cbd_eta2_signed",
               bench_sample_poly_cbd_eta2_signed(iters), iters);
#endif
  print_metric("mlkem_cbd_eta2x3", bench_sample_poly_cbd_eta2x3(iters), iters);
#if defined(__AVX2__)
  print_metric("mlkem_cbd_eta2x3_signed",
               bench_sample_poly_cbd_eta2x3_signed(iters), iters);
#endif
  print_metric("mlkem_cbd_eta2x3_pack_aos4",
               bench_sample_poly_cbd_eta2x3_pack_aos4(iters), iters);
  print_metric("mlkem_cbd_eta2x3_direct_aos4",
               bench_sample_poly_cbd_eta2x3_direct_aos4(iters), iters);
  print_metric("mlkem_cbd_eta2x4", bench_sample_poly_cbd_eta2x4(iters), iters);
  print_metric("mlkem_cbd_eta2x4_pack_tile2x4",
               bench_sample_poly_cbd_eta2x4_pack_tile2x4(iters), iters);
  print_metric("mlkem_cbd_eta2x4_direct_tile2x4",
               bench_sample_poly_cbd_eta2x4_direct_tile2x4(iters), iters);
  print_metric("mlkem_sample_ntt_parse", bench_sample_ntt_parse(iters), iters);
  print_metric("mlkem_sample_ntt_full", bench_sample_ntt_full(iters), iters);
  printf("mlkem_keccak_bench_sink=%llu\n",
         (unsigned long long)bench_keccak_sink);
  return EXIT_SUCCESS;
}
