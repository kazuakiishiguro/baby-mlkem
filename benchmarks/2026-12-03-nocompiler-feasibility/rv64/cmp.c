#include <stdio.h>
#include <stdint.h>
#define Q 3329u
static inline int16_t orig(uint32_t x){
  int32_t r = (int32_t)(x - (((x*315u)>>20)*Q));
  if (r < 0) r += Q;
  return (int16_t)r;
}
static inline int16_t opt(uint32_t x){
  const uint64_t M = 330282857ull; /* ceil(2^40/Q) */
  uint64_t q = (uint64_t)((unsigned __int128)x*M >> 40);
  uint64_t r = x - q*Q;
  return (int16_t)r;
}
int main(void){
  uint64_t diff=0, first=0, maxdiff=0;
  for (uint32_t x=0; x < (1u<<24); x++){
    int16_t a=orig(x), b=opt(x);
    if (a!=b){ if(!diff) first=x; diff++; }
  }
  printf("within [0,2^24): differ=%llu first=%llu\n",(unsigned long long)diff,(unsigned long long)first);
  /* actual call-site domain: product of two canonical coefficients */
  diff=0; first=0; maxdiff=0;
  for (uint32_t x=0; x <= 3328u*3328u; x++){
    int16_t a=orig(x), b=opt(x);
    if (a!=b){ if(!diff) first=x; diff++; }
  }
  printf("within [0,3328^2]: differ=%llu first=%llu  (3328^2=%u)\n",
         (unsigned long long)diff,(unsigned long long)first, 3328u*3328u);
  /* what does orig return for large x? sample */
  uint32_t s[] = {11075584u, 12000000u, 16777215u};
  for (int i=0;i<3;i++) printf("x=%u orig=%d opt=%d\n", s[i], (int)orig(s[i]), (int)opt(s[i]));
  return 0;
}
