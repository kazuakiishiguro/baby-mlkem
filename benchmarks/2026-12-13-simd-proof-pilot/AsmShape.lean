import Std

/-!
# M4b: instruction subsequences in the two AVX2 builds

The product check searches the disassembly of `ntt_mont_lazy_avx2`. The
separate 32-bit benchmark check searches `ntt_tail_avx2`. Each input list
represents one symbol in address order. An unrelated instruction is skipped,
even when it is another multiply-low. Only the immediate of the right shift
matters for the tail shape.

This models the match rule in `scripts/check_ntt_butterfly_asm.py`. The
disassembler and parser are trusted. A match establishes opcode presence
only. The model makes no claim about data flow, addresses or execution.
-/

namespace AVX2BF

inductive Op where
  | vpmullw | vpmulhw | vpsubw | vpmulld | vpsrlq (shift : Nat) | other
  deriving DecidableEq, Repr

def montgomeryShape : List Op :=
  [ .vpmullw, .vpmulhw, .vpmulhw, .vpsubw ]

def tailShape : List Op := [ .vpmulld, .vpsrlq 40 ]

/-- Greedily consume the next expected instruction inside one symbol. -/
def hasShape (shape code : List Op) : Bool := shape.isSublist code

theorem hasShape_iff (shape code : List Op) :
    hasShape shape code = true ↔ shape.Sublist code :=
  List.isSublist_iff_sublist

theorem hasShape_prefix (shape code pre : List Op) (h : hasShape shape code = true) :
    hasShape shape (pre ++ code) = true :=
  (hasShape_iff ..).mpr (((hasShape_iff ..).mp h).trans (List.sublist_append_right ..))

theorem shape_self : montgomeryShape = [ .vpmullw, .vpmulhw, .vpmulhw, .vpsubw ] := rfl

theorem shape_ends :
    montgomeryShape.head? = some .vpmullw ∧
      montgomeryShape.getLast? = some .vpsubw := by decide

theorem shape_two_highs :
    (montgomeryShape.count .vpmulhw) = 2 := by decide

/-- A counter that resets on every low multiply would miss this match. -/
theorem shape_interleaved :
    hasShape montgomeryShape [ .vpmullw, .vpmulhw, .vpmullw, .vpmulhw, .vpsubw ] = true :=
  by decide

/-- Each symbol is scanned separately, even when the two halves would match together. -/
theorem shape_split_rejected :
    [[.vpmullw, .vpmulhw], [.vpmulhw, .vpsubw]].any (hasShape montgomeryShape) = false :=
  by decide

theorem tail_shift :
    hasShape tailShape [ .vpmulld, .other, .vpsrlq 40 ] = true ∧
    hasShape tailShape [ .vpmulld, .vpsrlq 32 ] = false := by decide

end AVX2BF
