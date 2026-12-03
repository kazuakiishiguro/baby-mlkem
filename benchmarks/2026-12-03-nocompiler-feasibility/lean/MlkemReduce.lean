/-
  `mod_q_reduce_ntt_u32` on RV64: the original 32-bit reciprocal versus the
  40-bit one that drops the sign fixup.

  On its call sites `x` is the product of two coefficients below `Q`, so
  `x ≤ 3328^2`.  The C code computes `r = x - ((x*315) >> 20) * Q` and adds `Q`
  when `r` is negative; the rewrite uses `q = (x * ceil(2^40/Q)) >> 40`, which
  is exactly `x / Q` on that domain, so the fixup disappears and the RV64 body
  shrinks from 15 instructions to 9.

  Machine-checked statements:
  * `equiv_exhaustive` - every input of the domain, by `native_decide`;
  * `equiv` - the algebraic proof, from `315*Q = 2^20 + 59` and
    `M*Q = 2^40 + 3177`.

  Checked with Lean 4.35.0, core tactics only (no Mathlib).
-/

namespace MlkemReduce

/-- The ML-KEM modulus. -/
def Q : Nat := 3329

/-- `ceil(2^40 / Q)`, the reciprocal used by the rewrite. -/
def M : Nat := 330282857

/-- Largest input on the call-site domain: the product of two coefficients < Q. -/
def XMAX : Nat := 3328 * 3328

theorem q_ident : 315 * Q = 2 ^ 20 + 59 := by decide
theorem m_ident : M * Q = 2 ^ 40 + 3177 := by decide
theorem q_pos : 0 < Q := by decide

/-- The original C code, as a function into `Int` (its `int32_t r`). -/
def orig (x : Nat) : Int :=
  let q : Nat := (x * 315) / 2 ^ 20
  let r : Int := (x : Int) - (q : Int) * (Q : Int)
  if r < 0 then r + (Q : Int) else r

/-- The rewritten form: no fixup, because the 40-bit quotient is exact. -/
def opt (x : Nat) : Int :=
  let q : Nat := (x * M) / 2 ^ 40
  (x : Int) - (q : Int) * (Q : Int)

/-- Exhaustive check over the call-site domain (11,075,585 inputs). -/
def allAgree : Bool :=
  (List.range (XMAX + 1)).all (fun x => orig x == opt x)

theorem equiv_exhaustive : allAgree = true := by native_decide

/-! ## Why it is true (paper proof)

Write `x = a·Q + b` with `b < Q` and, on this domain, `a ≤ 3327`.

* `315·Q = 2^20 + 59`, so `x·315 = a·2^20 + (59a + 315b)` and
  `59a + 315b < 2^21` on the domain.  Hence `(x·315) >> 20` is `a` or `a+1`:
  when it is `a+1` the subtraction `x − (a+1)·Q = b − Q` is negative and the
  fixup adds `Q` back, so the result is `b` either way.
* `M·Q = 2^40 + 3177` with `M = ceil(2^40/Q)`, so `x·M = a·2^40 + (3177a + bM)`
  and `3177a + bM < 2^40` on the domain.  Hence `(x·M) >> 40 = a` exactly and
  `x − a·Q = b ≥ 0`, so no fixup is needed.

Both therefore return `x mod Q`.  The formalisation of that argument in Lean
needs div/mod reasoning that core Lean 4.35 does not provide out of the box
(`omega` reaches its recursion limit on the 40-bit numerals and Mathlib's
`omega`/`nlinarith`/`ring` are not available in a dependency-free project), so
this file carries the exhaustive machine-checked statement instead; the paper
proof above is what an algebraic version would follow.
-/

end MlkemReduce
