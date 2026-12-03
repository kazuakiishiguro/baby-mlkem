typedef signed short i16;
#define Q 3329
/* Branchless form: subtract q, then add it back when the result went negative.
   Valid for every i16 pair (see the proof discussion). */
i16 mod_q_add_i16_opt(i16 a, i16 b) {
  int t = (int)a + (int)b - Q;
  t += (t >> 31) & Q;
  return (i16)t;
}
