import NEONNTT

/-!
# NEON polynomial dot products

One lane of ntt_mul_acc3_neon accumulates three even and three odd
products and six cross terms. The upper input bound includes noncanonical
12-bit words. Show that the 32-bit reduction and both narrowing operations
are exact on the resulting interval.
-/
namespace NEON

def quotient32 (x : Int) : Int :=
  (x * 645084 + 1073741824) / 2147483648

def residual32 (x : Int) : Int := x - quotient32 x * 3329

def accRange (x : Int) : Prop := -100614150 ≤ x ∧ x ≤ 100614150

/-- Bounds on one signed widening product, including the centered odd
    residue multiplied by a nonnegative GAMMA entry. -/
theorem mul_bounds (a b : Int) (ha : -4095 ≤ a ∧ a ≤ 4095)
    (hb : 0 ≤ b ∧ b ≤ 4095) :
    -16769025 ≤ a * b ∧ a * b ≤ 16769025 := by
  have hl := Int.mul_le_mul_of_nonneg_right ha.1 hb.1
  have hu := Int.mul_le_mul_of_nonneg_right ha.2 hb.1
  omega

/-- Six products give 6 * 4095^2 = 100614150. The signed rounded high
    product cannot saturate and the 32-bit multiply-subtract cannot wrap. -/
theorem reduce32_ok (x : Int) (hx : accRange x) :
    (-30224 ≤ quotient32 x ∧ quotient32 x ≤ 30224) ∧
    (-3329 < residual32 x ∧ residual32 x < 3329) ∧
    residual32 x % 3329 = x % 3329 := by
  unfold accRange at hx
  unfold residual32 quotient32
  omega

theorem narrow32_ok (x : Int) (hx : accRange x) :
    (BitVec.ofInt 16 (residual32 x)).toInt = residual32 x := by
  have hr := (reduce32_ok x hx).2.1
  rw [BitVec.toInt_ofInt]
  apply Int.bmod_eq_of_le <;> omega

def finish32 (x : Int) : W16 := canonical (BitVec.ofInt 16 (residual32 x))

theorem finish32_ok (x : Int) (hx : accRange x) :
    (finish32 x).toInt = x % 3329 := by
  obtain ⟨_, hr, he⟩ := reduce32_ok x hx
  have hn := narrow32_ok x hx
  unfold finish32
  rw [canonical_all _ (by rw [hn]; exact hr.1) (by rw [hn]; exact hr.2), hn, he]

/-- The two canonical coefficients after the odd product reduction,
    gamma multiply-add, final reduction and narrowing. -/
theorem acc3_correct (even odd cross g : Int)
    (he : 0 ≤ even ∧ even ≤ 50307075)
    (ho : 0 ≤ odd ∧ odd ≤ 50307075)
    (hc : 0 ≤ cross ∧ cross ≤ 100614150)
    (hg : 0 ≤ g ∧ g < 3329) :
    let t := (BitVec.ofInt 16 (residual32 odd)).toInt
    accRange (even + t * g) ∧
    (finish32 (even + t * g)).toInt = (even + odd * g) % 3329 ∧
    (finish32 cross).toInt = cross % 3329 := by
  have hodd : accRange odd := by unfold accRange; omega
  obtain ⟨_, hr, hm⟩ := reduce32_ok odd hodd
  have ht := mul_bounds (residual32 odd) g (by omega) (by omega)
  have hsum : accRange (even + residual32 odd * g) := by unfold accRange; omega
  simp only [narrow32_ok odd hodd]
  refine ⟨hsum, ?_, finish32_ok cross (by unfold accRange; omega)⟩
  rw [finish32_ok _ hsum, Int.add_emod, Int.add_emod even (odd * g),
      Int.mul_emod (residual32 odd), Int.mul_emod odd, hm]

abbrev Triple := Fin 3 → Fin 4096

def term (a b : Triple) (i : Fin 3) : Int :=
  ((a i).val : Int) * ((b i).val : Int)

def dot (a b : Triple) : Int := term a b 0 + term a b 1 + term a b 2

theorem dot_bounds (a b : Triple) : 0 ≤ dot a b ∧ dot a b ≤ 50307075 := by
  have h (i : Fin 3) : 0 ≤ term a b i ∧ term a b i ≤ 16769025 := by
    unfold term
    exact ⟨Int.mul_nonneg (by omega) (by omega), (mul_bounds _ _ (by omega) (by omega)).2⟩
  have h0 := h 0
  have h1 := h 1
  have h2 := h 2
  unfold dot
  omega

/-- Each argument contains the three even or odd words at one coefficient
    pair across the three input polynomials. -/
theorem pair_correct (a0 a1 b0 b1 : Triple) (g : Fin 3329) :
    let even := dot a0 b0
    let odd := dot a1 b1
    let cross := dot a0 b1 + dot a1 b0
    let t := (BitVec.ofInt 16 (residual32 odd)).toInt
    (finish32 (even + t * (g.val : Int))).toInt =
      (even + odd * (g.val : Int)) % 3329 ∧
    (finish32 cross).toInt = cross % 3329 := by
  have h1 := dot_bounds a0 b1
  have h2 := dot_bounds a1 b0
  exact (acc3_correct (dot a0 b0) (dot a1 b1) (dot a0 b1 + dot a1 b0) g.val
    (dot_bounds _ _) (dot_bounds _ _) (by omega) (by omega)).2

#print axioms pair_correct
end NEON
