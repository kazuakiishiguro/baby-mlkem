/* SPDX-License-Identifier: Apache-2.0 */
/* Compare the ordinary C helpers with functional fixtures from Lean. */
#include "../baby-mlkem.c"

static int read_bytes(uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned x;
    if (scanf("%u", &x) != 1 || x > 255) return 0;
    out[i] = (uint8_t)x;
  }
  return 1;
}

int main(void) {
  for (int f = 0; f < 6; f++) {
    uint8_t a[1088], b[1088], k[32], j[32], expected[32], out[32];
    unsigned diff, mask;
    if (!read_bytes(a, sizeof(a)) || !read_bytes(b, sizeof(b)) ||
        !read_bytes(k, sizeof(k)) || !read_bytes(j, sizeof(j)) ||
        scanf("%u%u", &diff, &mask) != 2 ||
        !read_bytes(expected, sizeof(expected))) {
      fprintf(stderr, "invalid input for decision fixture %d\n", f);
      return 1;
    }
    uint32_t d = mlkem_ct_diff(a, b, sizeof(a));
    uint8_t m = mlkem_ct_mask(d);
    mlkem_ct_select(out, k, j, m);
    if (d != diff || m != mask || memcmp(out, expected, sizeof(out))) {
      fprintf(stderr, "decision fixture %d differs from Lean\n", f);
      return 1;
    }
  }
  char extra;
  if (scanf(" %c", &extra) != EOF || ferror(stdin)) return 1;
  puts("decision_matches_lean=1 fixtures=6");
  return 0;
}
