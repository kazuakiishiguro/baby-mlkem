#include <stdio.h>
#include <stdint.h>
#define Q 3329u
int main(void){
  const uint64_t M = 330282857ull;
  uint64_t qdiff=0, first=0; uint32_t fq=0, fo=0;
  for (uint32_t x=0; x <= 3328u*3328u; x++){
    uint32_t qo = (x*315u) >> 20;
    uint64_t qn = (uint64_t)((unsigned __int128)x*M >> 40);
    if (qo != qn){ if(!qdiff){ first=x; fq=qo; fo=(uint32_t)qn; } qdiff++; }
  }
  printf("quotients differ on %llu values in [0,3328^2] (first x=%llu: orig_q=%u magic_q=%u)\n",
         (unsigned long long)qdiff,(unsigned long long)first, fq, fo);
  /* does floor(x/Q) equal the magic quotient everywhere in range? */
  uint64_t bad=0, firstbad=0;
  for (uint32_t x=0; x <= 3328u*3328u; x++){
    uint64_t qn = (uint64_t)((unsigned __int128)x*M >> 40);
    if (qn != x/Q){ if(!bad) firstbad=x; bad++; }
  }
  printf("magic quotient != floor(x/Q): %llu (first %llu)\n",(unsigned long long)bad,(unsigned long long)firstbad);
  return 0;
}
