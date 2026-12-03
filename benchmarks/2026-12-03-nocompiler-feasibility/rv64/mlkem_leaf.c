/* Leaf functions lifted verbatim from baby-mlkem.c (scalar path).
   Q = 3329 is the ML-KEM modulus. */
typedef signed short i16;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

#define Q 3329

/* baby-mlkem.c: mod_q_reduce_ntt_u32 (line ~2138) */
i16 mod_q_reduce_ntt_u32(u32 x) {
  int r = (int)(x - (((x * 315u) >> 20) * Q));
  if (r < 0) r += Q;
  return (i16)r;
}

/* baby-mlkem.c: compress_coeff_d4 (line ~8456) */
u16 compress_coeff_d4(i16 x) {
  u32 n = (u32)(u16)x * 16u + (Q / 2);
  return (u16)((((u32)n * 315u) >> 20) & 0x000Fu);
}

/* baby-mlkem.c: compress_coeff_d10 (line ~8451) */
u16 compress_coeff_d10(i16 x) {
  u32 n = (u32)(u16)x * 1024u + (Q / 2);
  return (u16)((((u64)n * 161271u) >> 29) & 0x03FFu);
}
