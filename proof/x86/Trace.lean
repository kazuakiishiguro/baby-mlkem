-- SPDX-License-Identifier: Apache-2.0
import Std

/-! Backwards public-register certificates for the linked x86 product.
Each bit denotes a full GP, vector or mask register, or a flag group.
Bits 64..79 denote borrowed matrix words, and bits 80 and up
denote local spill words used between a checked store and reload.
A load or summarized call can have a public result contract for a
subset of its outputs.
Instruction decoding and the contracts are outside this theorem. -/
namespace X86Trace

structure Row where
  before : Nat
  observe : Nat
  writes : Nat
  inputs : Nat
  release : Nat
  externalWrites : Nat
  result : Nat
  returns : Nat
  borrow : Nat
  fence : Bool
  transfer : Bool
  guarded : Bool
  linear : Nat
  target : Nat
  callee : Nat
  successors : List Nat
  deriving Inhabited

abbrev Graph := Array Row
abbrev Regs := Nat → Nat
def subset (s t : Nat) : Bool := s &&& t == s

theorem member {s t i : Nat} (h : subset s t) (bit : s.testBit i) : t.testBit i := by
  have eq := congrArg (fun n : Nat => n.testBit i) (eq_of_beq h)
  simpa [Nat.testBit_and, bit] using eq

def Agree (s : Nat) (a b : Regs) : Prop := ∀ i, s.testBit i → a i = b i

theorem mono {s t : Nat} {a b : Regs} (h : subset s t) (same : Agree t a b) :
    Agree s a b := fun i hi => same i (member h hi)

def edgeOK (r : Row) (after : Nat) : Bool :=
  subset after (r.before ||| r.writes) &&
  (after &&& r.writes == 0 || subset r.inputs r.before) &&
  subset (after &&& r.externalWrites) r.release

def atFence (g : Graph) (id : Nat) : Bool := g[id]?.any (·.fence)

-- The lifter validates the stack-only access policy for marked API
-- prefixes. Check that every edge stays marked until the first fence.
def edges (r : Row) :=
  if r.callee == 0 then r.successors else r.callee :: r.successors

def closed (g : Graph) (r : Row) : Bool :=
  !r.guarded || r.fence || (edges r).all (fun id => g[id]?.any (·.guarded))

-- The caller's spill words do not become inputs in a new frame.
def registers := 2^58 - 1
def matrixWords := (2^16 - 1) * 2^64
def callArgs (r : Row) := r.before &&& (registers ||| r.borrow)

-- Each execution preserves the borrowed words separately across entry.
-- Their agreement follows from the stores in the caller.
def Passed (r : Row) (a b x y : Regs) : Prop :=
  Agree (r.before &&& registers) x y ∧
  Agree r.borrow a x ∧ Agree r.borrow b y

theorem passed_words {r : Row} {a b x y : Regs}
    (low : Agree r.before a b) (p : Passed r a b x y) : Agree (callArgs r) x y := by
  intro i hi
  simp only [callArgs, Nat.testBit_and, Nat.testBit_or, Bool.and_eq_true, Bool.or_eq_true] at hi
  rcases hi with ⟨before, reg | word⟩
  · exact p.1 i (by simp [Nat.testBit_and, before, reg])
  · exact (p.2.1 i word).symm.trans ((low i before).trans (p.2.2 i word))

-- Only machine-register results can be granted by the public policy.
def licensed (r : Row) : Bool :=
  subset r.borrow matrixWords && subset r.borrow r.before &&
  (r.borrow == 0 || (r.callee != 0 && r.result == 0)) &&
  subset r.externalWrites (r.writes &&& registers) && subset r.release r.externalWrites &&
  (r.callee == 0 || r.writes == (r.externalWrites ||| r.result))

-- A derived call result must be carried to every exit of a leaf.
def leafOK (g : Graph) (r : Row) : Bool :=
  (r.result == 0 ||
    (r.callee != 0 && subset r.result (r.writes &&& registers) &&
     r.result &&& r.externalWrites == 0 &&
     g[r.callee]?.any (fun t => subset r.result t.returns))) &&
  (r.returns == 0 ||
    (r.callee == 0 && r.result == 0 &&
      (if r.successors.isEmpty then subset r.returns r.before else
        r.successors.all (fun id => g[id]?.any (fun t => subset r.returns t.returns)))))

def rowOK (g : Graph) (strong : Bool) (r : Row) : Bool :=
  subset r.observe r.before &&
  (r.callee == 0 || g[r.callee]?.any (fun callee => subset callee.before (callArgs r))) &&
  r.successors.all (fun id => g[id]?.any (fun dest => edgeOK r dest.before)) &&
  ((!strong || !r.transfer || (atFence g r.linear && (r.target == 0 || atFence g r.target))) &&
    (closed g r && (licensed r && leafOK g r)))

def accepted (g : Graph) (strong : Bool) : Bool := g.all (rowOK g strong)

theorem checked {g : Graph} {strong : Bool} (h : accepted g strong) {p : Nat}
    {r : Row} (hr : g[p]? = some r) : rowOK g strong r := by
  simp only [accepted, Array.all_eq_true] at h
  obtain ⟨hp, rfl⟩ := getElem?_eq_some_iff.mp hr
  exact h p hp

theorem barriers {g : Graph} (h : accepted g true) {p : Nat} {r : Row}
    (hr : g[p]? = some r) (transfer : r.transfer) :
    atFence g r.linear ∧ (r.target = 0 ∨ atFence g r.target) := by
  have ok := checked h hr
  simp [rowOK, transfer] at ok
  exact ok.2.1

theorem guarded_edge {g : Graph} {strong : Bool} (h : accepted g strong) {p : Nat} {r : Row}
    (hr : g[p]? = some r) (pre : r.guarded) (openPath : r.fence = false)
    {q : Nat} (edge : q ∈ edges r) : g[q]?.any (·.guarded) := by
  have ok := checked h hr
  simp only [rowOK, Bool.and_eq_true] at ok
  have guard := ok.2.2.1
  simp [closed, pre, openPath] at guard
  simpa using guard q edge

-- Each changed register is a function of the decoded inputs, except
-- memory and call results licensed by the public policy.
-- Local stack words have a meaning only on the edges that need them.
def Effects (r : Row) (after : Nat) (a b x y : Regs) : Prop :=
  (∀ i, after.testBit i → r.writes.testBit i = false → a i = b i → x i = y i) ∧
  (∀ i, after.testBit i → r.writes.testBit i → r.result.testBit i = false → Agree r.inputs a b →
        (r.externalWrites.testBit i → r.release.testBit i) → x i = y i)

theorem propagate {r : Row} {after : Nat} (ok : edgeOK r after)
    {a b x y : Regs} (same : Agree r.before a b) (eff : Effects r after a b x y)
    (out : Agree r.result x y) :
    Agree after x y := by
  simp only [edgeOK, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at ok
  intro i hi
  cases hw : r.writes.testBit i with
  | false =>
    have bit := member ok.1.1 hi
    simp [Nat.testBit_or, hw] at bit
    exact eff.1 i hi hw (same i bit)
  | true =>
    cases result : r.result.testBit i with
    | true => exact out i result
    | false =>
      have both : (after &&& r.writes).testBit i := by simp [Nat.testBit_and, hi, hw]
      have dep := ok.1.2.resolve_left (by intro hz; simp [hz] at both)
      apply eff.2 i hi hw result (mono dep same)
      intro ext
      exact member ok.2 (by simp [Nat.testBit_and, hi, ext])

-- A finite trace ends at a return, a call boundary or the fuel limit.
-- Calls can be followed into the callee with public argument registers,
-- or across a call using the explicit result summary at its continuation.
structure State where
  pc : Nat
  regs : Regs

def Related (g : Graph) (a b : State) : Prop :=
  a.pc = b.pc ∧ ∃ r, g[a.pc]? = some r ∧ Agree r.before a.regs b.regs

def event (g : Graph) (s : State) : Nat × Regs :=
  let r := g[s.pc]?.getD default
  (s.pc, fun i => if r.observe.testBit i then s.regs i else 0)

theorem equal_event {g : Graph} {a b : State} {r : Row}
    (pc : a.pc = b.pc) (hr : g[a.pc]? = some r) (obs : Agree r.observe a.regs b.regs) :
    event g a = event g b := by
  simp only [event, ← pc, hr, Option.getD_some]
  congr 1
  funext i
  split <;> simp [obs i, *]

-- A completed pair of leaf executions. At RET each execution copies its
-- own return registers to the continuation. Agreement between the two
-- results is a conclusion, never an input to a return step.
inductive LeafRun (g : Graph) (mask : Nat) (u v : Regs) : Row → State → State → Prop
  | done {r : Row} {a b : State} (last : r.successors = [])
      (left : Agree mask a.regs u) (right : Agree mask b.regs v) :
      LeafRun g mask u v r a b
  | next {r t : Row} {a b x y : State} (edge : x.pc ∈ r.successors)
      (dest : g[x.pc]? = some t)
      (exec : event g a = event g b →
        x.pc = y.pc ∧ Effects r t.before a.regs b.regs x.regs y.regs)
      (tail : LeafRun g mask u v t x y) : LeafRun g mask u v r a b

theorem trans {s t u : Nat} (a : subset s t) (b : subset t u) : subset s u := by
  unfold subset
  apply beq_iff_eq.mpr
  rw [← eq_of_beq a, Nat.and_assoc, eq_of_beq b]

theorem nonzero {s t : Nat} (nz : s ≠ 0) (bound : subset s t) : t ≠ 0 := by
  intro hz
  simp [subset, hz] at bound
  exact nz bound.symm

theorem leaf_return {g : Graph} {strong : Bool} (h : accepted g strong)
    {mask : Nat} {u v : Regs} {r : Row} {a b : State}
    (run : LeafRun g mask u v r a b) (nz : mask ≠ 0)
    (hr : g[a.pc]? = some r) (pc : a.pc = b.pc)
    (low : Agree r.before a.regs b.regs) (bound : subset mask r.returns) :
    Agree mask u v := by
  induction run with
  | @done r a b last left right =>
    have ok := checked h hr
    simp only [rowOK, Bool.and_eq_true] at ok
    have leaf := ok.2.2.2.2
    have ne := nonzero nz bound
    simp [leafOK, ne, last] at leaf
    have eq := mono (trans bound leaf.2.2) low
    exact fun i hi => (left i hi).symm.trans ((eq i hi).trans (right i hi))
  | @next r t a b x y edge dest exec _ ih =>
    have ok := checked h hr
    simp only [rowOK, Bool.and_eq_true, List.all_eq_true] at ok
    have leaf := ok.2.2.2.2
    have ne := nonzero nz bound
    have nonempty : r.successors ≠ [] := by intro he; simp [he] at edge
    simp [leafOK, ne, nonempty] at leaf
    have carry := leaf.2.2 _ edge
    have guard := ok.1.2 _ edge
    simp [dest] at carry guard
    obtain ⟨next, eff⟩ := exec (equal_event pc hr (mono ok.1.1.1 low))
    have zero : Agree r.result x.regs y.regs := by simp [Agree, leaf.2.1.2]
    exact ih dest next (propagate guard low eff zero) (trans bound carry)

def Completed (g : Graph) (r : Row) (u v : Regs) : Prop :=
  r.result ≠ 0 → ∃ t a b, g[r.callee]? = some t ∧ a.pc = r.callee ∧ a.pc = b.pc ∧
    Agree (callArgs r) a.regs b.regs ∧ LeafRun g r.result u v t a b

-- An ISA step chooses its successor from PC and the observable inputs.
-- For a call edge into a callee, the register inputs are unchanged
-- except for the same public adjustment to the stack pointer.
def Compatible (g : Graph) (r : Row) (a b x y : State) : Prop :=
  event g a = event g b →
    x.pc = y.pc ∧ ((x.pc ∈ r.successors ∧ Effects r (g[x.pc]?.getD default).before
      a.regs b.regs x.regs y.regs ∧ Completed g r x.regs y.regs) ∨
     (x.pc = r.callee ∧ r.callee ≠ 0 ∧ Passed r a.regs b.regs x.regs y.regs))

theorem step {g : Graph} {strong : Bool} (h : accepted g strong)
    {a b x y : State} (same : Related g a b)
    (exec : ∀ r, g[a.pc]? = some r → Compatible g r a b x y) :
    event g a = event g b ∧ Related g x y := by
  obtain ⟨pc, r, hr, low⟩ := same
  have ok := checked h hr
  simp only [rowOK, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, List.all_eq_true] at ok
  have obs := mono ok.1.1.1 low
  have e := equal_event pc hr obs
  obtain ⟨next, cases⟩ := exec r hr e
  refine ⟨e, next, ?_⟩
  rcases cases with ⟨mem, eff, completed⟩ | ⟨callee, nz, args⟩
  · have out : Agree r.result x.regs y.regs := by
      by_cases hz : r.result = 0
      · simp [Agree, hz]
      obtain ⟨t, i, j, found, start, eq, args, run⟩ := completed hz
      have leaf := ok.2.2.2.2
      simp [leafOK, hz, found] at leaf
      have arg := ok.1.1.2.resolve_left leaf.1.1.1.1
      simp [found] at arg
      exact leaf_return h run hz (by rw [start, found]) eq (mono arg args) leaf.1.2
    have guard := ok.1.2 _ mem
    cases found : g[x.pc]? with
    | none => simp [found] at guard
    | some dest =>
      simp [found] at guard
      simp only [found, Option.getD_some] at eff
      exact ⟨dest, rfl, propagate guard low eff out⟩
  · have guard := ok.1.1.2.resolve_left nz
    rw [callee]
    cases found : g[r.callee]? with
    | none => simp [found] at guard
    | some dest =>
      simp [found] at guard
      exact ⟨dest, rfl, mono guard (passed_words low args)⟩

theorem traces {g : Graph} {strong : Bool} (h : accepted g strong) (a b : Nat → State)
    (entry : Related g (a 0) (b 0)) (n : Nat)
    (runs : ∀ k < n, ∀ r, g[(a k).pc]? = some r →
      Compatible g r (a k) (b k) (a (k+1)) (b (k+1))) :
    Related g (a n) (b n) ∧ ∀ k < n, event g (a k) = event g (b k) := by
  induction n with
  | zero => exact ⟨entry, by simp⟩
  | succ n ih =>
    obtain ⟨now, prev⟩ := ih fun k hk => runs k (by omega)
    obtain ⟨last, next⟩ := step h now (runs n (by omega))
    refine ⟨next, fun k hk => ?_⟩
    by_cases eq : k = n
    · exact eq ▸ last
    · exact prev k (by omega)

def parse (line : String) : Option Row := do
  let "v4" :: fields := line.splitOn " " | none
  let before :: obs :: writes :: inputs :: rel :: ext :: result :: returns :: borrow :: bar :: ctrl :: pre :: lin :: target ::
      callee :: rest ← fields.mapM String.toNat? | none
  guard (bar ≤ 1 ∧ ctrl ≤ 1 ∧ pre ≤ 1)
  return ⟨before, obs, writes, inputs, rel, ext, result, returns, borrow, bar == 1, ctrl == 1, pre == 1,
          lin, target, callee, rest⟩

-- Small failures at the trust boundary, independent of any artifact.
#guard !edgeOK { (default : Row) with writes := 1, inputs := 2 } 1
#guard !edgeOK { (default : Row) with writes := 1, externalWrites := 1 } 1
#guard edgeOK { (default : Row) with writes := 1, externalWrites := 1, release := 1 } 1
#guard !rowOK #[default] true { (default : Row) with transfer := true }
#guard !rowOK #[default] false { (default : Row) with observe := 1 }
#guard !rowOK #[default] false { (default : Row) with release := 1 }
#guard !licensed { (default : Row) with callee := 1, writes := 1 }
#guard !rowOK #[default] false { (default : Row) with writes := 2^64, externalWrites := 2^64 }
#guard (parse "2 0 0 0 0 0 0 0 0 0 0 0 0").isNone
#guard (parse "v2 0 0 0 0 0 0 2 0 0 0 0 0").isNone
#guard (parse "v4 0 0 0 0 0 0 0 0 0 2 0 0 0 0 0").isNone

-- A return requirement must reach all exits, and cannot be a release.
#guard !leafOK #[default] { (default : Row) with returns := 1 }
#guard leafOK #[default] { (default : Row) with before := 1, returns := 1 }
#guard !leafOK #[default, { (default : Row) with returns := 1 }] {
  (default : Row) with returns := 1, successors := [1, 0] }
#guard !leafOK #[default, { (default : Row) with returns := 1 }] {
  (default : Row) with result := 1, writes := 1, externalWrites := 1, callee := 1 }

#guard !licensed { (default : Row) with callee := 1, before := 2^80, borrow := 2^80 }
#guard !licensed { (default : Row) with callee := 1, borrow := 2^64 }
#guard licensed { (default : Row) with callee := 1, before := 2^64, borrow := 2^64 }
#guard callArgs { (default : Row) with before := 2^80 + 2^64, borrow := 2^64 } == 2^64
#print axioms passed_words

-- A local spill may flow through an edge, but cannot enter a callee.
#guard edgeOK { (default : Row) with before := 2^64 } (2^64)
#guard !edgeOK (default : Row) (2^64)
#guard callArgs { (default : Row) with before := 2^64 + 1 } == 1
#guard !rowOK #[default, { (default : Row) with before := 2^64 }] false
  { (default : Row) with before := 2^64, callee := 1 }
-- With mixed outputs only the externally supplied one requires a release.
#guard edgeOK { (default : Row) with writes := 3, externalWrites := 2 } 1
#guard !edgeOK { (default : Row) with writes := 3, externalWrites := 2 } 2

end X86Trace
open X86Trace

#print axioms X86Trace.barriers
#print axioms X86Trace.traces
#print axioms X86Trace.leaf_return
#print axioms X86Trace.guarded_edge

def main (args : List String) : IO Unit := do
  let [profile, path] := args | throw (IO.userError "expected profile and certificate")
  let lines := (← IO.FS.lines path)
  let some rows := lines.mapM parse | throw (IO.userError "invalid trace certificate")
  let graph := #[default] ++ rows
  unless !rows.isEmpty && accepted graph (profile == "fenced") do
    throw (IO.userError "rejected trace certificate")
  IO.println s!"trace_certificate=PASS profile={profile} instructions={rows.size}"
