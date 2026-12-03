typedef signed short i16;
typedef unsigned int u32;
#define Q 3329
/* shipped (x86) form: 32-bit reciprocal plus a sign fixup */
i16 reduce_orig(u32 x) { int r = (int)(x - (((x * 315u) >> 20) * Q)); if (r < 0) r += Q; return (i16)r; }
/* rewrite: 40-bit reciprocal, exact for x < 346084868, so no fixup */
i16 reduce_opt(u32 x) { const unsigned long M = 330282857ul; unsigned long q = ((unsigned long)x * M) >> 40; return (i16)(x - (u32)q * Q); }
