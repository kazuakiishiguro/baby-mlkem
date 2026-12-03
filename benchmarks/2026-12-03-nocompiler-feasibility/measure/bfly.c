typedef signed short i16;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
#define Q 3329u
#define MAGIC 330282857ull   /* ceil(2^40/Q); exact for x < 346084868 */

static inline i16 mod_q_add_i16(i16 a, i16 b) {
  int t = (int)a + (int)b;
  if (t >= (int)Q) t -= (int)Q;
  return (i16)t;
}
static inline i16 mod_q_sub_i16(i16 a, i16 b) {
  int t = (int)a - (int)b;
  if (t < 0) t += (int)Q;
  return (i16)t;
}
/* the shipped reduction: 32-bit reciprocal plus fixup */
static inline i16 reduce_orig(u32 x) {
  int r = (int)(x - (((x * 315u) >> 20) * Q));
  if (r < 0) r += (int)Q;
  return (i16)r;
}
/* the rewrite: 40-bit reciprocal, exact on the NTT/basemul domains */
static inline i16 reduce_magic(u32 x) {
  u32 q = (u32)(((u64)x * MAGIC) >> 40);
  return (i16)(x - q * Q);
}

void bfly_orig(i16 *a, i16 *b, u16 zeta) {
  u32 prod = (u32)zeta * (u32)(u16)*b;
  i16 t = reduce_orig(prod);
  i16 av = *a;
  *b = mod_q_sub_i16(av, t);
  *a = mod_q_add_i16(av, t);
}
void bfly_magic(i16 *a, i16 *b, u16 zeta) {
  u32 prod = (u32)zeta * (u32)(u16)*b;
  i16 t = reduce_magic(prod);
  i16 av = *a;
  *b = mod_q_sub_i16(av, t);
  *a = mod_q_add_i16(av, t);
}
