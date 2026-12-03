typedef signed short i16;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
#define Q 3329
/* Algebraic rewrite: distribute the constant multiply.
   ((u16)x*1024 + 1664) * 161271  ==  (u16)x*165141504 + 268354944   (mod 2^64) */
u16 compress_coeff_d10_opt(i16 x) { u32 n = (u32)(u16)x; u64 p = (u64)n * 165141504ull + 268354944ull; return (u16)((p >> 29) & 0x03FFu); }
/* ((u16)x*16 + 1664) * 315 == (u16)x*5040 + 524160 */
u16 compress_coeff_d4_opt(i16 x) { u32 n = (u32)(u16)x; u32 p = n * 5040u + 524160u; return (u16)((p >> 20) & 0x000Fu); }
