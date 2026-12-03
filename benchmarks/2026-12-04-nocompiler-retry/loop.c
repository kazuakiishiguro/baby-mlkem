typedef signed short i16;
#define Q 3329
static i16 mod_q_sub_i16(i16 a, i16 b) { int t = (int)a - (int)b; if (t < 0) t += Q; return (i16)t; }
void poly256_sub(const i16 *a, const i16 *b, i16 *out) {
  for (int i = 0; i < 256; i++) out[i] = mod_q_sub_i16(a[i], b[i]);
}
