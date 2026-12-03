/-
  The number theory behind the reciprocal reduction that `baby-mlkem.c` now uses
  on targets without a fast integer divider (`MLKEM_RECIPROCAL_REDUCE`).

  The scalar path reduces in two places, with different domains:

  * `mod_q_reduce_ntt_u32`, once per NTT butterfly: the input is a product of
    two coefficients below Q, so `x ≤ 3328^2`.  The shipped form is
    `r = x - ((x*315) >> 20) * Q` plus a sign fixup (the 32-bit product does not
    wrap here: `2^32/315 = 13,632,170`).
  * the basemul reductions `% Q` in `ntt_mul_acc3()`: inputs are three or six
    such products, up to `6*(Q-1)^2 = 66,448,384`.

  Both are replaced by `q = (x * ceil(2^40/Q)) >> 40`, which is exactly `x/Q`
  for `x < 346,084,868`, so the result is already in `[0,Q)` and no fixup is
  needed.  This file machine-checks both statements exhaustively; the paper
  proof is at the end.

  Checked with Lean 4.35.0, core tactics only (no Mathlib).
-/

namespace MlkemReduce

/-- The ML-KEM modulus. -/
def Q : Nat := 3329

/-- `ceil(2^40 / Q)`, the reciprocal the code uses. -/
def M : Nat := 330282857

/-- Largest input of the NTT reduction: a product of two coefficients below Q. -/
def XMAX_NTT : Nat := 3328 * 3328

/-- Largest input of the basemul reductions: six such products. -/
def XMAX_MOD : Nat := 6 * (3328 * 3328)

theorem q_ident : 315 * Q = 2 ^ 20 + 59 := by decide
theorem m_ident : M * Q = 2 ^ 40 + 3177 := by decide
theorem q_pos : 0 < Q := by decide

/-! ## The NTT reduction -/

/-- The shipped NTT reduction, as a function into `Int` (its `int32_t r`). -/
def orig_ntt (x : Nat) : Int :=
  let q : Nat := (x * 315) / 2 ^ 20
  let r : Int := (x : Int) - (q : Int) * (Q : Int)
  if r < 0 then r + (Q : Int) else r

/-- The reciprocal form: no fixup, because `(x*M)>>40` is exactly `x/Q`. -/
def opt (x : Nat) : Int :=
  let q : Nat := (x * M) / 2 ^ 40
  (x : Int) - (q : Int) * (Q : Int)

/-- Exhaustive check over the NTT domain (11,075,585 inputs). -/
def nttAgree : Bool :=
  (List.range (XMAX_NTT + 1)).all (fun x => orig_ntt x == opt x)

theorem ntt_equiv_exhaustive : nttAgree = true := by native_decide

/-! ## The basemul reductions -/

/-- The shipped basemul reduction. -/
def orig_mod (x : Nat) : Nat := x % Q

/-- Exhaustive check over the basemul domain (66,448,385 inputs). -/
def modAgree : Bool :=
  (List.range (XMAX_MOD + 1)).all
    (fun x => Int.ofNat (orig_mod x) == opt x)

theorem mod_equiv_exhaustive : modAgree = true := by native_decide

/-! ## Why it is true (paper proof)

Write `x = a·Q + b` with `b < Q`.

* `315·Q = 2^20 + 59`, so `x·315 = a·2^20 + (59a + 315b)` and `59a + 315b < 2^21`
  on the NTT domain.  Hence `(x·315) >> 20` is `a` or `a+1`; in the second case
  `x − (a+1)·Q = b − Q` is negative and the fixup adds `Q` back, so the shipped
  form returns `b` either way.
* `M·Q = 2^40 + 3177` with `M = ceil(2^40/Q)`, so `x·M = a·2^40 + (3177a + bM)`
  and `3177a + bM < 2^40` on both domains.  Hence `(x·M) >> 40 = a` exactly and
  `x − a·Q = b ≥ 0`, so the reciprocal form needs no fixup.

Both return `x mod Q`.  An algebraic formalisation would need div/mod reasoning
that a dependency-free Lean project lacks (core `omega` reaches its recursion
limit on the 40-bit numerals and Mathlib is not available), which is why the
file carries exhaustive machine-checked statements instead.
-/

end MlkemReduce
