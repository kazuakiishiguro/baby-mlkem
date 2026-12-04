/* Freestanding full-operation benchmark for RV64 and AArch64. */
#include <stddef.h>
void *memcpy(void *d, const void *s, size_t n) {
  unsigned char *dd = d; const unsigned char *ss = s;
  for (size_t i = 0; i < n; i++) dd[i] = ss[i];
  return d;
}
void *memset(void *d, int c, size_t n) {
  unsigned char *dd = d;
  for (size_t i = 0; i < n; i++) dd[i] = (unsigned char)c;
  return d;
}
int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = a, *y = b;
  for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}
#include "../../baby_mlkem_api.c"


static inline void target_exit(long code) {
#if defined(__riscv)
  register long a0 asm("a0") = code; register long a7 asm("a7") = 93;
  asm volatile("ecall" :: "r"(a0), "r"(a7) : "memory");
#elif defined(__aarch64__)
  register long x0 asm("x0") = code; register long x8 asm("x8") = 93;
  asm volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
#endif
}

uint8_t tb_ek[1184], tb_dk[2400], tb_ct[1088], tb_ss[32], tb_ss2[32];
static const uint8_t tb_coins[64] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
                                     17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,
                                     32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,
                                     16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
static const uint8_t tb_m[32] = {5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,
                                 5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5};

void _start(void) {
  volatile uint32_t acc = 0;
  for (int rep = 0; rep < REPS; rep++) {
    baby_mlkem768_keypair_derand(tb_ek, tb_dk, tb_coins);
    baby_mlkem768_encaps_derand(tb_ct, tb_ss, tb_ek, tb_m);
    baby_mlkem768_decaps(tb_ss2, tb_ct, tb_dk);
    acc += tb_ss[rep & 31] ^ tb_ss2[rep & 31];
  }
  target_exit((long)(acc & 0x7f));
}
