/* Freestanding benchmark of the scalar reduction, for RV64 and AArch64.
   Built twice: with the 40-bit reciprocal (default) and with
   -DMLKEM_NO_RECIPROCAL_REDUCE (the 32-bit form plus fixup). */
#include "../../baby-mlkem.c"

static inline void target_exit(long code) {
#if defined(__riscv)
  register long a0 asm("a0") = code;
  register long a7 asm("a7") = 93;
  asm volatile("ecall" :: "r"(a0), "r"(a7) : "memory");
#elif defined(__aarch64__)
  register long x0 asm("x0") = code;
  register long x8 asm("x8") = 93;
  asm volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
#else
#error "target"
#endif
}

poly256 tb_a, tb_b, tb_out;

void _start(void) {
  uint32_t seed = 12345u;
  for (int i = 0; i < N; i++) {
    seed = seed * 1103515245u + 12345u;
    tb_a[i] = (int16_t)(seed >> 16);
    seed = seed * 1103515245u + 12345u;
    tb_b[i] = (int16_t)(seed >> 16);
  }
  for (int i = 0; i < N; i++) {
    tb_a[i] %= Q;
    if (tb_a[i] < 0) tb_a[i] += Q;
    tb_b[i] %= Q;
    if (tb_b[i] < 0) tb_b[i] += Q;
  }
  volatile uint32_t acc = 0;
  /* 256 inputs, each reduced a fixed number of times. */
  for (int rep = 0; rep < REPS; rep++) {
    int i = rep & (N - 1);
    uint32_t prod = (uint32_t)(uint16_t)tb_a[i] * (uint32_t)(uint16_t)tb_b[i];
    acc += (uint32_t)mod_q_reduce_ntt_u32(prod);
  }
  target_exit((long)(acc & 0x7f));
}
