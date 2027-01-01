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
struct pair { int a, b, zeta; };
static struct pair pairs[N / 2], fused[3][N / 2];

/* Benchmark input tags 257..512 are nonzero modulo Q and disjoint from
 * the signed output tags of each layer. */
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

/* Preserve each input address as an even tag through the real add/sub.
 * Every later shuffle is observed at the next butterfly or final store.
 * The benchmark uses one independent set of output tags per layer. */
static void trace_lanes(__m256i *a, __m256i b, __m256i *t) {
  int16_t left[16], tags[16];
  int level = count / 16 % 3;
  assert(layer > 0 && count + width <= (width == 16 ? 3 : 1) * N / 2);
  for (int i = 0; i < width; i++) {
    int x = lane_value(*a, i), y = lane_value(b, i), product = lane_value(*t, i);
    assert(-Q < product && product < Q);
    /* Identify the root from the real product before tagging the stores.
     * This also handles the signed Montgomery representative. */
    int z = 1;
    while (z < N / 2 && y * ZETA[z] % Q != (product + Q) % Q) z++;
    assert(z < N / 2);
    if (width == 16) {
      assert(x > 0 && x <= 2 * N && y > 0 && y <= 2 * N && !(x & 1) && !(y & 1));
      fused[level][16 * (count / 48) + i] = (struct pair){x / 2 - 1, y / 2 - 1, z};
      left[i] = (int16_t)((x + y) / 2);
      tags[i] = (int16_t)((x - y) / 2);
    } else {
      assert(N < x && x <= 2 * N && N < y && y <= 2 * N);
      pairs[count] = (struct pair){x - N - 1, y - N - 1, z};
      tags[i] = (int16_t)(count + 1);
    }
    count++;
  }
  if (width == 16) {
    memcpy(a, left, sizeof left);
    memcpy(t, tags, sizeof tags);
  } else {
    *a = _mm256_setzero_si256();
    *t = _mm256_cvtepi16_epi32(_mm_loadu_si128((const __m128i *)tags));
  }
}

static void trace_stores(int16_t *f) {
  if (width == 16) {
    assert(count == 3 * N / 2);
    int pos[N];
    for (int i = 0; i < N; i++) pos[i] = -1;
    for (int i = 0; i < N; i++) {
      int addr = f[i] / 2 - 1;
      assert(!(f[i] & 1) && addr >= 0 && addr < N && pos[addr] == -1);
      pos[addr] = i;
    }
    for (int level = 0; level < 3; level++) {
      for (int i = 0; i < N / 2; i++) {
        struct pair p = fused[level][i];
        printf("%s %d %d %d %d %d %d %d %d\n", path, 3 - level, i / 16,
               i % 16, p.a, p.b, p.zeta, pos[p.a], pos[p.b]);
      }
    }
    count = layer = 0;
    return;
  }
  int dest[N + 1] = {0};
  assert(count == N / 2);
  for (int i = 0; i < N; i++) {
    int tag = f[i];
    if (tag > Q / 2) tag -= Q;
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
  for (int i = 0; i < N; i++) f[i] = (int16_t)(2 * (i + 1));
#if defined(MLKEM_AVX2_REUSE_INV_FORWARD_TAIL)
  path = "reversed";
#else
  path = "normal";
#endif
  width = 16;
  layer = 3;
  ntt_tail_mont_lazy_raw_avx2(f, 1);
  assert(layer == 0);

  tag_inputs(f);
  path = "benchmark";
  width = 8;
  layer = 3;
  ntt_tail_avx2(f);
  assert(layer == 0);
  return 0;
}
