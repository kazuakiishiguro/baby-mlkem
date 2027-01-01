/* SPDX-License-Identifier: Apache-2.0 */
/* Link the unchanged product object with --wrap=memset. Only inspect
 * bytes after the real clear and while the object is still alive. */
#include "baby_mlkem_api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { \
  fprintf(stderr, "cleanup check failed at line %d\n", __LINE__); exit(1); \
} } while (0)

static struct event {
  uintptr_t base;
  size_t size;
} events[128];
static size_t count;
static void *clear_site;
static int calibrating;

void *__real_memset(void *, int, size_t);

__attribute__((noinline))
void *__wrap_memset(void *p, int c, size_t n) {
  void *site = __builtin_return_address(0);
  void *out = __real_memset(p, c, n);
  if (calibrating) clear_site = site;
  if (site == clear_site) {
    CHECK(p && n && !c && count < sizeof(events)/sizeof(events[0]));
    const volatile uint8_t *bytes = p;
    for (size_t i = 0; i < n; ++i) CHECK(bytes[i] == 0);
    events[count++] = (struct event){(uintptr_t)p, n};
  }
  return out;
}

/* These are lengths in call order. Keep the compiler-specific hash
 * workspaces as well as the smaller subranges of the final hash. */
#ifdef __clang__
#define KEY_HASH 200
#else
#define KEY_HASH 224
#endif
#if defined(__AVX512F__) && defined(__AVX512BW__)
#define PAIR_STATES 1600
#ifdef __clang__
#define ENCAP_STATES 800, 200, 200
#define DECAP_STATES 800, 200, 1024
#else
#define ENCAP_STATES 200
#define DECAP_STATES 200, 800
#endif
#define NOISE 1024
#define POLYS 1536, 512, 1536, 768, 256
#else
#define THREE 800, 800, 800
#define PAIR_STATES THREE, THREE, 800, 160, THREE
/* The nine public H(ek)/matrix permutations share 5 + 25 AVX2 vectors. */
#define ENCAP_STATES 960, 200
#define DECAP_STATES 200, 64, THREE, THREE, THREE, 800, 160
#define NOISE 800, 160, 800, 800, 160, 800
#define POLYS 1536, 512, 1536, 1536, 512
#endif

static const size_t keypair[] = {KEY_HASH, 33, PAIR_STATES, 64, 1536, 1536};
static const size_t encaps[] = {ENCAP_STATES, 64, 32, NOISE, POLYS, 64};
static const size_t decaps[] = {
    32, 1536, 1536, 512, 512, DECAP_STATES, POLYS, 32, 32, 200, 1088, 32, 64};
static const size_t bad_ek[] = {1088, 32};
static const size_t bad_dk[] = {32, 32};

#define LENGTH(a) (sizeof(a)/sizeof((a)[0]))
static size_t observed;

static void finish(const size_t *sizes, size_t num) {
  CHECK(num == count);
  for (size_t i = 0; i < count; ++i) CHECK(events[i].size == sizes[i]);
  if (sizes == encaps) {
    /* The first 32 bytes of ghash were already cleared after the copy. */
    size_t i = 0;
    while (i < count && sizes[i] != 32) ++i;
    CHECK(i < count && events[i].base == events[count-1].base);
  }
  if (sizes == decaps || sizes == decaps+1) {
    /* Re-encryption coins occupy the upper half of the final hash. */
    CHECK(events[count-5].base == events[count-1].base + 32);
    CHECK(events[count-6].base != events[count-5].base);
    CHECK(events[count-2].base != events[count-1].base);
  }
  observed += count;
  count = 0;
}

int main(void) {
  uint8_t guard[35], coins[64], ek[1184], dk[2400], ct[1088], ss[32], ref[32];
  __real_memset(guard, 0xa5, sizeof guard);
  calibrating = 1;
  baby_mlkem768_clear(guard+1, 33);
  calibrating = 0;
  CHECK(clear_site && count == 1 && events[0].base == (uintptr_t)(guard+1) &&
        events[0].size == 33 && guard[0] == 0xa5 && guard[34] == 0xa5);
  count = 0;
  for (size_t i = 0; i < sizeof coins; ++i) coins[i] = (uint8_t)(i+1);
  baby_mlkem768_keypair_derand(ek, dk, coins);
  finish(keypair, LENGTH(keypair));
  baby_mlkem768_encaps_derand(ct, ref, ek, coins+32);
  finish(encaps, LENGTH(encaps));
  CHECK(baby_mlkem768_encaps_derand_checked(ct, ss, ek, sizeof ek, coins+32, 32));
  CHECK(!memcmp(ref, ss, sizeof ss));
  finish(encaps, LENGTH(encaps));
  for (int i = 0; i < 2; ++i) {
    baby_mlkem768_decaps(ss, ct, dk);
    CHECK((memcmp(ref, ss, sizeof ss) != 0) == i);
    finish(decaps+1, LENGTH(decaps)-1);
    CHECK(baby_mlkem768_decaps_checked(ss, ct, sizeof ct, dk, sizeof dk));
    CHECK((memcmp(ref, ss, sizeof ss) != 0) == i);
    finish(decaps, LENGTH(decaps));
    ct[0] ^= 1;
  }
  dk[2336] ^= 1;
  CHECK(!baby_mlkem768_decaps_checked(ss, ct, sizeof ct, dk, sizeof dk));
  CHECK(count == 2 && events[1].base == (uintptr_t)ss);
  finish(bad_dk, LENGTH(bad_dk));
  ek[0] = ek[1] = 0xff;
  CHECK(!baby_mlkem768_encaps_derand_checked(ct, ss, ek, sizeof ek, coins+32, 32));
  CHECK(count == 2 && events[0].base == (uintptr_t)ct && events[1].base == (uintptr_t)ss);
  finish(bad_ek, LENGTH(bad_ek));
  printf("cleanup=PASS operations=9 events=%zu\n", observed);
  return 0;
}
