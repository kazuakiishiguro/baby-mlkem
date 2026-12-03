#include <stdio.h>
#include <stdint.h>
#define Q 3329u
int main(void){
  /* M = ceil(2^40/Q) must make q = (x*M)>>40 exactly floor(x/Q) for x < 2^24,
     with zero fixup needed (r directly in [0,Q)). */
  const uint64_t M = ((1ULL<<40) + Q - 1)/Q;
  const uint64_t e = M*Q - (1ULL<<40);
  printf("M=%llu  e=M*Q-2^40=%llu  exactness bound 2^40/e = %llu\n",
         (unsigned long long)M,(unsigned long long)e,
         (unsigned long long)((1ULL<<40)/ (e?e:1)));
  uint64_t bad=0, first=0;
  for (uint32_t x=0; x < (1u<<24); x++){
    uint64_t q = (uint64_t)((unsigned __int128)x*M >> 40);
    uint64_t r = x - q*Q;
    if (r >= Q) { if(!bad) first=x; bad++; }
  }
  printf("inputs in [0,2^24): wrong=%llu first=%llu\n",(unsigned long long)bad,(unsigned long long)first);
  return 0;
}
