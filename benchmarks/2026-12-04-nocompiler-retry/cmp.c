#include <stdio.h>
#include <stdint.h>
typedef int16_t i16; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#define Q 3329
static u16 orig(i16 x){ u32 n = (u32)(u16)x * 1024u + (Q/2); return (u16)((((u64)n * 161271u) >> 29) & 0x03FFu); }
static u16 opt (i16 x){ u32 n = (u32)(u16)x; u64 p = (u64)n * 165141504ull + 268354944ull; return (u16)((p >> 29) & 0x03FFu); }
int main(void){ int bad=0, first=-1; for (int i=0;i<65536;i++){ i16 x=(i16)i; if (orig(x)!=opt(x)){ if(!bad) first=i; bad++; } } printf("differ=%d first=%d\n", bad, first); return 0; }
