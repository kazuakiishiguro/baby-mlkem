import NoCompiler.Rel.BvEquiv

/-- Distributing the shift over the constant sum: the two tails of the d10 bodies agree. -/
theorem d10_tail2 (v : BitVec 64) :
    (((33554432 : BitVec 64) * v + (0x1ffd8b00000000 : BitVec 64)) >>> 54)
      = ((v + (0xffec580 : BitVec 64)) >>> 29 &&& (1023 : BitVec 64)) := by
  bv_decide
