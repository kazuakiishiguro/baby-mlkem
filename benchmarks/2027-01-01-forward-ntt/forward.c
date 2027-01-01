/* SPDX-License-Identifier: Apache-2.0 */
/* Measure the AVX2 function in the linked product, including normalization.
 * Only the optional 12-bit encoder is compiled into this driver. */
#include "baby-mlkem.c"

extern void product_ntt(int16_t *a);
#define MLK(name) PQCP_MLKEM_NATIVE_MLKEM768_##name
extern const int16_t MLK(qdata)[];
extern void MLK(ntt_avx2_asm)(int16_t *, const int16_t *);
extern void MLK(reduce_avx2_asm)(int16_t *);
extern void MLK(ntttobytes_avx2_asm)(uint8_t *, const int16_t *);

typedef void (*operation)(int16_t *, uint8_t *);

static void local(poly256 a, uint8_t *out) {
  (void)out;
  product_ntt(a);
}

static void other(poly256 a, uint8_t *out) {
  (void)out;
  MLK(ntt_avx2_asm)(a, MLK(qdata));
  MLK(reduce_avx2_asm)(a);
}

static void local_wire(poly256 a, uint8_t *out) {
  local(a, out);
  byte_encode(12, a, out);
}

static void other_wire(poly256 a, uint8_t *out) {
  other(a, out);
  MLK(ntttobytes_avx2_asm)(out, a);
}

static void fill(poly256 a) {
  static uint32_t state = 1;
  for (int i = 0; i < N; ++i) {
    state = state * 1664525u + 1013904223u;
    a[i] = (int16_t)(state % Q);
  }
}

static uint64_t now(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC_RAW, &t)) abort();
  return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

enum { batch = 16, repeats = 1600 };
static _Alignas(64) poly256 input[batch], work[batch];
static _Alignas(64) uint8_t encoded[batch][384];

static MLKEM_NOINLINE double measure(operation run) {
  uint64_t total = 0;
  for (int j = 0; j < repeats; ++j) {
    memcpy(work, input, sizeof work);
    uint64_t begin = now();
    for (int i = 0; i < batch; ++i) run(work[i], encoded[i]);
    total += now() - begin;
  }
  return (double)total / (batch * repeats);
}

int main(void) {
  const operation ops[2][2] = {{local, other}, {local_wire, other_wire}};
  /* Compare wire bytes because the two internal layouts differ. */
  for (int i = 0; i < 4096; ++i) {
    fill(work[0]);
    if (i < 2)
      for (int j = 0; j < N; ++j) work[0][j] = i ? Q - 1 : 0;
    memcpy(work[1], work[0], sizeof(poly256));
    local_wire(work[0], encoded[0]);
    other_wire(work[1], encoded[1]);
    if (memcmp(encoded[0], encoded[1], 384)) {
      fprintf(stderr, "NTT mismatch at input %d\n", i);
      return 1;
    }
  }
  for (int i = 0; i < batch; ++i) fill(input[i]);
  for (int r = -6; r < 30; ++r) {
    for (int k = 0; k < 2; ++k) {
      double ns[2];
      int first = (r % 2 != 0);
      ns[first] = measure(ops[k][first]);
      ns[1 - first] = measure(ops[k][1 - first]);
      if (r >= 0) printf("%d,%s,%.4f,%.4f\n", r, k ? "wire" : "ntt", ns[0], ns[1]);
    }
  }
}
