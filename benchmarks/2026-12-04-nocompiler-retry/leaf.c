/* Leaf functions lifted verbatim from baby-mlkem.c (current main). */
typedef signed short i16;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
#define Q 3329

/* mod_q_add_i16 / mod_q_sub_i16 (baby-mlkem.c, section 3) */
i16 mod_q_add_i16(i16 a, i16 b) { int t = (int)a + (int)b; if (t >= Q) t -= Q; return (i16)t; }
i16 mod_q_sub_i16(i16 a, i16 b) { int t = (int)a - (int)b; if (t < 0) t += Q; return (i16)t; }

/* compress_coeff_d4 / d10 (section 5) */
u16 compress_coeff_d4(i16 x) { u32 n = (u32)(u16)x * 16u + (Q / 2); return (u16)((((u32)n * 315u) >> 20) & 0x000Fu); }
u16 compress_coeff_d10(i16 x) { u32 n = (u32)(u16)x * 1024u + (Q / 2); return (u16)((((u64)n * 161271u) >> 29) & 0x03FFu); }

/* mod_q_reduce_ntt_u32 (section 3) */
i16 mod_q_reduce_ntt_u32(u32 x) { int r = (int)(x - (((x * 315u) >> 20) * Q)); if (r < 0) r += Q; return (i16)r; }
