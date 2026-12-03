typedef signed short i16;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
#define Q 3329u
#define MAGIC 330282857ull

static inline u32 red_orig(u32 x) { return x % Q; }
static inline u32 red_magic(u32 x) { return (u32)(((u64)x * MAGIC) >> 40); }

/* one coefficient pair of ntt_mul_acc3(): the shipped math */
void pair_orig(const i16 *a0, const i16 *a1, const i16 *a2, u32 *y,
               u16 g, int idx, i16 *out) {
  u32 x00 = (u16)a0[idx], x01 = (u16)a0[idx + 1];
  u32 x10 = (u16)a1[idx], x11 = (u16)a1[idx + 1];
  u32 x20 = (u16)a2[idx], x21 = (u16)a2[idx + 1];
  u32 c0_lo = x00 * y[0] + x10 * y[2] + x20 * y[4];
  u32 c0_hi = x01 * y[1] + x11 * y[3] + x21 * y[5];
  u32 c0 = c0_lo + (c0_hi % Q) * g;
  u32 c1 = x00 * y[1] + x01 * y[0] + x10 * y[3] + x11 * y[2]
         + x20 * y[5] + x21 * y[4];
  out[0] = (i16)(c0 % Q);
  out[1] = (i16)(c1 % Q);
}
/* the rewrite: one 40-bit reciprocal per reduction, exact on this domain */
void pair_magic(const i16 *a0, const i16 *a1, const i16 *a2, u32 *y,
                u16 g, int idx, i16 *out) {
  u32 x00 = (u16)a0[idx], x01 = (u16)a0[idx + 1];
  u32 x10 = (u16)a1[idx], x11 = (u16)a1[idx + 1];
  u32 x20 = (u16)a2[idx], x21 = (u16)a2[idx + 1];
  u32 c0_lo = x00 * y[0] + x10 * y[2] + x20 * y[4];
  u32 c0_hi = x01 * y[1] + x11 * y[3] + x21 * y[5];
  u32 c0 = c0_lo + red_magic(c0_hi) * g;
  u32 c1 = x00 * y[1] + x01 * y[0] + x10 * y[3] + x11 * y[2]
         + x20 * y[5] + x21 * y[4];
  out[0] = (i16)red_magic(c0);
  out[1] = (i16)red_magic(c1);
}
