/* SPDX-License-Identifier: Apache-2.0 */
/* Trace the AVX2 tail's gathers, effective roots and scatters in lane order.
 * The hooks run only in this test translation unit. */
#include <immintrin.h>
#include <stdint.h>

#if defined(NDEBUG) || !defined(__AVX2__) || defined(__AVX512F__)
#error "The tail trace requires AVX2-only compilation with assertions enabled"
#endif

static void trace_lanes(__m256i *a, __m256i b, __m256i *t);
static void trace_stores(int16_t *f);
#define MLKEM_NTT_TRACE_LANES trace_lanes
#define MLKEM_NTT_TRACE_STORES trace_stores
#include "../baby-mlkem.c"

static const char *path;
static int width, layer, count;
static struct {
  int a, b, zeta;
} pairs[N / 2];

/* Input tags 257..512 identify source addresses. All are nonzero modulo Q
 * and lie outside the range of the output tags for either kernel. */
static void tag_inputs(poly256 f) {
  for (int i = 0; i < N; i++) f[i] = (int16_t)(N + 1 + i);
}

static int lane_value(__m256i v, int i) {
  if (width == 16) {
    int16_t x[16];
    memcpy(x, &v, sizeof x);
    return x[i];
  }
  int32_t x[8];
  memcpy(x, &v, sizeof x);
  return x[i];
}

static void trace_lanes(__m256i *a, __m256i b, __m256i *t) {
  int16_t tags[16];
  assert(layer > 0 && count + width <= N / 2);
  for (int i = 0; i < width; i++) {
    int x = lane_value(*a, i), y = lane_value(b, i), product = lane_value(*t, i);
    assert(N < x && x <= 2 * N && N < y && y <= 2 * N);
    assert(-Q < product && product < Q);
    /* Identify the root from the real product before tagging the stores.
     * This also handles the signed Montgomery representative. */
    int z = 1;
    while (z < N / 2 && y * ZETA[z] % Q != (product + Q) % Q) z++;
    assert(z < N / 2);
    pairs[count].a = x - N - 1;
    pairs[count].b = y - N - 1;
    pairs[count].zeta = z;
    count++;
    tags[i] = (int16_t)count;
  }
  /* The real add/sub and scatter helpers now write +tag and -tag
   * (the benchmark path writes the latter as Q - tag). */
  *a = _mm256_setzero_si256();
  if (width == 16) memcpy(t, tags, sizeof tags);
  else *t = _mm256_cvtepi16_epi32(_mm_loadu_si128((const __m128i *)tags));
}

static void trace_stores(int16_t *f) {
  int dest[N + 1] = {0};
  assert(count == N / 2);
  for (int i = 0; i < N; i++) {
    int tag = f[i];
    if (width == 8 && tag > Q / 2) tag -= Q;
    assert(tag != 0 && -count <= tag && tag <= count);
    assert(dest[N / 2 + tag] == 0);
    dest[N / 2 + tag] = i + 1;
  }
  for (int i = 0; i < count; i++) {
    int tag = i + 1;
    printf("%s %d %d %d %d %d %d %d %d\n", path, layer, i / width, i % width,
           pairs[i].a, pairs[i].b, pairs[i].zeta,
           dest[N / 2 + tag] - 1, dest[N / 2 - tag] - 1);
  }
  count = 0;
  layer--;
  tag_inputs(f);
}

int main(void) {
  poly256 f;
  ensure_ntt_roots();
  tag_inputs(f);
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
  path = "reversed";
#else
  path = "normal";
#endif
  width = 16;
  layer = 3;
  ntt_tail_mont_lazy_raw_avx2(f);
  assert(layer == 0);

  path = "benchmark";
  width = 8;
  layer = 3;
  ntt_tail_avx2(f);
  assert(layer == 0);
  return 0;
}
