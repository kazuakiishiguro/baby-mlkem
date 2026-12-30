/* SPDX-License-Identifier: Apache-2.0 */
/* Run the uninstrumented AVX2 inverse functions on the Lean fixtures. */
#include "../baby-mlkem.c"

static int read_bytes(uint8_t *dst, int count) {
  int len, byte;
  if (scanf("%d", &len) != 1 || len != count) return 0;
  for (int i = 0; i < count; i++) {
    if (scanf("%d", &byte) != 1 || byte < 0 || byte > 255) return 0;
    dst[i] = (uint8_t)byte;
  }
  return 1;
}

static int check_bytes(int n, const char *name, const uint8_t *actual,
                       const uint8_t *expected, int len) {
  for (int i = 0; i < len; i++) {
    if (actual[i] != expected[i]) {
      fprintf(stderr, "Inverse fixture %d %s byte %d: C %u, Lean %u\n",
              n, name, i, (unsigned)actual[i], (unsigned)expected[i]);
      return 0;
    }
  }
  return 1;
}

int main(void) {
  ensure_ntt_roots();
  enum { D10_BYTES = N * DU / 8 };
#if defined(__clang__)
  poly256 batch[K];
  uint8_t batch_bytes[K * D10_BYTES], batch_expected[K * D10_BYTES];
#endif
  for (int n = 0; n < 12; n++) {
    poly256 raw, scaled, add, add2, sub, a, b, v;
    int expected_raw[N], expected_scaled[N], expected_add[N],
        expected_add2[N], expected_sub[N];
    uint8_t msg[32], d10[D10_BYTES], d4[N / 2];
    uint8_t expected_d10[sizeof d10], expected_d4[sizeof d4];
    for (int i = 0; i < N; i++) {
      int fixture, index, input, ai, bi;
      if (scanf("%d%d%d%d%d%d%d%d%d%d", &fixture, &index, &input,
                &expected_raw[i], &expected_scaled[i], &ai, &bi,
                &expected_add[i], &expected_add2[i], &expected_sub[i]) != 10 ||
          fixture != n || index != i || input < 0 || input >= Q ||
          ai < 0 || ai >= Q || bi < 0 || bi >= Q) {
        fprintf(stderr, "Missing or invalid inverse fixture %d lane %d\n", n, i);
        return 1;
      }
      raw[i] = scaled[i] = add[i] = add2[i] = sub[i] = v[i] = (int16_t)input;
      a[i] = (int16_t)ai;
      b[i] = (int16_t)bi;
    }
    if (!read_bytes(msg, sizeof msg) ||
        !read_bytes(expected_d10, sizeof expected_d10) ||
        !read_bytes(expected_d4, sizeof expected_d4)) {
      fprintf(stderr, "Missing or invalid byte arrays in fixture %d\n", n);
      return 1;
    }
    ntt_inv_mont_before_final_avx2(raw);
    ntt_inv_mont_final_avx2(scaled);
    ntt_inv_add_mont_final_avx2(a, add);
    ntt_inv_add2_mont_final_avx2(a, b, add2);
    ntt_inv_sub_from_mont_final_avx2(a, sub);
    for (int i = 0; i < N; i++) {
      if (raw[i] != expected_raw[i] || scaled[i] != expected_scaled[i] ||
          add[i] != expected_add[i] || add2[i] != expected_add2[i] ||
          sub[i] != expected_sub[i]) {
        fprintf(stderr, "Inverse fixture %d lane %d, stages 6/7/add/add2/sub: "
                "C %d/%d/%d/%d/%d, Lean %d/%d/%d/%d/%d\n", n, i,
                raw[i], scaled[i], add[i], add2[i], sub[i],
                expected_raw[i], expected_scaled[i], expected_add[i],
                expected_add2[i], expected_sub[i]);
        return 1;
      }
    }
    /* Make an omitted byte store fail even if the stack slot was reused. */
    for (int i = 0; i < D10_BYTES; i++) d10[i] = ~expected_d10[i];
    for (int i = 0; i < N / 2; i++) d4[i] = ~expected_d4[i];
    compress_encode_poly_d10_avx2(add, d10);
#if defined(__clang__)
    /* Check the shared three-polynomial wrapper on distinct inputs too. */
    memcpy(batch[n % K], add, sizeof add);
    memcpy(batch_expected + (n % K) * D10_BYTES, expected_d10, D10_BYTES);
    if (n % K == K - 1) {
      for (int i = 0; i < K * D10_BYTES; i++) batch_bytes[i] = ~batch_expected[i];
      compress_encode_poly_d10x3_shared_clang_avx2(batch, batch_bytes);
      if (!check_bytes(n, "d10x3", batch_bytes, batch_expected, sizeof batch_bytes))
        return 1;
    }
    ntt_inv_add_message_mont_final_encode_d4_clang_avx2(a, msg, v, d4);
#else
    mlkem_add_message_to_poly(msg, a);
    ntt_inv_add_v_inplace(a, v);
    compress_encode_poly_d4_avx2(v, d4);
#endif
    if (!check_bytes(n, "d10", d10, expected_d10, sizeof d10) ||
        !check_bytes(n, "d4", d4, expected_d4, sizeof d4)) return 1;
  }
  char extra;
  if (scanf(" %c", &extra) != EOF || ferror(stdin)) return 1;
  puts("inverse_ntt_matches_lean=1 fixtures=12 stages=6,7");
  puts("inverse_finish_matches_lean=1 add_add2_sub_words=9216 d10_bytes=3840 d4_bytes=1536");
  return 0;
}
