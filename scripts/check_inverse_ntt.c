/* SPDX-License-Identifier: Apache-2.0 */
/* Run the uninstrumented AVX2 inverse functions on the Lean fixtures. */
#include "../baby-mlkem.c"

int main(void) {
  ensure_ntt_roots();
  for (int n = 0; n < 12; n++) {
    poly256 raw, scaled;
    int expected_raw[N], expected_scaled[N];
    for (int i = 0; i < N; i++) {
      int fixture, index, input;
      if (scanf("%d%d%d%d%d", &fixture, &index, &input,
                &expected_raw[i], &expected_scaled[i]) != 5 ||
          fixture != n || index != i || input < 0 || input >= Q) {
        fprintf(stderr, "Missing or invalid inverse fixture %d lane %d\n", n, i);
        return 1;
      }
      raw[i] = scaled[i] = (int16_t)input;
    }
    ntt_inv_mont_before_final_avx2(raw);
    ntt_inv_mont_final_avx2(scaled);
    for (int i = 0; i < N; i++) {
      if (raw[i] != expected_raw[i] || scaled[i] != expected_scaled[i]) {
        fprintf(stderr, "Inverse fixture %d lane %d, stages 6/7: "
                "C %d/%d, Lean %d/%d\n", n, i, raw[i], scaled[i],
                expected_raw[i], expected_scaled[i]);
        return 1;
      }
    }
  }
  char extra;
  if (scanf(" %c", &extra) != EOF || ferror(stdin)) return 1;
  puts("inverse_ntt_matches_lean=1 fixtures=12 stages=6,7");
  return 0;
}
