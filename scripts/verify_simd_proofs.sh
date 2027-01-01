#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the independent pilot modules in a clean directory. Some of them
# intentionally define the same names, so audit their theorems separately.
set -euo pipefail
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --neon-only ) ]]; then
  echo "usage: $0 [--neon-only]" >&2
  exit 2
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
pilot="$root/benchmarks/2026-12-13-simd-proof-pilot"
ELAN_TOOLCHAIN="$(cat "$pilot/lean-toolchain")"
export ELAN_TOOLCHAIN
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export LEAN_PATH="$work"

version="$(lean --version)"
echo "$version"
[[ "$version" == "Lean (version ${ELAN_TOOLCHAIN##*:v},"* ]] || {
  echo "Expected $ELAN_TOOLCHAIN" >&2
  exit 1
}
python3 -B "$root/scripts/test_zeta_precomp.py"
cp "$pilot"/*.lean "$work/"
python3 "$root/scripts/verify_zeta_precomp.py" --emit-lean "$work/ForwardFactors.lean"
cd "$work"

check_module() {
  local module="$1" ns=AVX2BF name
  if [[ "$module" == NEON* ]]; then ns=NEON; fi
  if [[ "$module" == ImplicitRejection || "$module" == DecisionSchedule ]]; then
    ns=Rejection
  fi
  shift
  echo "Checking $module"
  lean -DwarningAsError=true -o "$module.olean" "$module.lean"
  # A deleted theorem or a declaration replaced by an axiom can still compile.
  {
    echo 'import Lean'
    echo "import $module"
    printf 'open Lean\nrun_cmd do\n  for name in ['
    for name in "$@"; do printf '``%s.%s, ' "$ns" "$name"; done
    cat <<'LEAN'
] do
    let .thmInfo _ ← getConstInfo name | throwError "{name} must be a theorem"
    if (← collectAxioms name).contains ``sorryAx then
      throwError "unfinished proof {name}"
LEAN
  } | lean --stdin
}

lean -DwarningAsError=true -o ForwardFactors.olean ForwardFactors.lean
check_module ImplicitRejection step_zero scan_zero mask_correct choose_correct \
  select_correct decision_correct scan_indices select_indices \
  add_correct sub_correct message_addend
check_module DecisionSchedule iterations_same compare_refines choose_refines \
  decision_value comparison_schedule selection_schedule decision_schedule \
  decision_cost key_fields digest_ok
lean -DwarningAsError=true --run "$root/scripts/trace_decision.lean" > decision.txt
compilers=(clang gcc)
if [[ "${1:-}" == --neon-only ]]; then compilers=("${CC:-clang}"); fi
for cc in "${compilers[@]}"; do
  echo "Checking rejection decision against Lean with $cc"
  "$cc" -O2 -std=gnu11 -DBABY_MLKEM_DISABLE_INTERNAL_CACHES \
    "$root/scripts/check_decision.c" -o decision
  ./decision < decision.txt
done
check_module NEONSchedule valid_sites paired_sites vector_partition same_owner final_partition
check_module NEONNTT roots_ok product_all center_all canonical_all forward_lane \
  inverse_lane invariant forward_correct inverse_correct
check_module NEONProducts mul_bounds reduce32_ok narrow32_ok finish32_ok acc3_correct dot_bounds pair_correct
check_module NEONKeccak Keccak.wiring Keccak.xar_ok Keccak.shuffle_lane Keccak.round_lane \
  Keccak.rounds_lane Keccak.padding Keccak.extract_lane Keccak.shake_lane \
  Keccak.matrix_hash_schedule Keccak.hash_blocks Keccak.hash_padding \
  Keccak.matrix_hash_low Keccak.matrix_hash_high
if [[ $(uname -m) == arm64 || $(uname -m) == aarch64 ]]; then
  lean -DwarningAsError=true --run "$root/scripts/trace_neon_ntt.lean" > neon.txt
  python3 -B "$root/scripts/check_neon_helpers.py" --trace neon.txt
  lean -DwarningAsError=true --run "$root/scripts/trace_neon_sha3.lean" > sha3.txt
  python3 -B "$root/scripts/check_neon_sha3.py" --trace sha3.txt
fi
echo 'neon_proofs_verified=1'
if [[ "${1:-}" == --neon-only ]]; then exit 0; fi

python3 -B "$root/scripts/test_inverse_factors.py"
python3 -B "$root/scripts/verify_inverse_factors.py" --emit-lean "$work/InverseFactors.lean"
lean -DwarningAsError=true -o InverseFactors.olean InverseFactors.lean
check_module ButterflyShipped shipped_factors_ok shipped_twiddles_ok
check_module ButterflyBounds kernel_in_q_range add_no_wrap sub_no_wrap
check_module LayerL1 tail_twiddles_count tail_reduce_correct tail_add_sub_range
check_module Wiring pack_exact layer_pointwise layer_pointwise_pair
check_module LayerModel blockStep_lanes blockStep_lane_local
check_module Asym mask_selects_odd asym_even_unchanged asym_odd_weighted asym_lane_local
check_module Address partition pairs_distinct pair_count halves_disjoint
check_module AddressLanes exact_schedule cover_all distinct_all counts \
  reject_old_l1 reject_swapped_twiddle
check_module Canonicalize canonicalize_all barrett_residual_range canonicalize_correct
check_module ForwardNTT lane_product stage_no_wrap lane_step valid_sites paired_sites \
  head_sites tail_sites stage_invariant forward_correct
check_module InverseLanes inverse_fused_wiring inverse_fused_correct \
  inverse_gcc_fused_wiring inverse_gcc_fused_correct inverse_clang_schedule \
  inverse_clang_levels_correct
check_module ForwardFused ForwardFused.wiring ForwardFused.eval_step ForwardFused.local_reads ForwardFused.correct
check_module InverseNTT inverse_factors_ok inverse_sites inverse_barrett inverse_bounds \
  inverse_no_wrap inverse_lane inverse_invariant inverse_scale inverse_final_lane \
  inverse_before_final_eq inverse_final_sites inverse_correct
check_module InverseFinish finish_reductions finish_add inverse_add_correct \
  inverse_add2_correct inverse_sub_correct message_mask_ok message_sites \
  message_lane_ok inverse_message_correct
check_module CiphertextEncoding compress_lanes pack4_ok d4_sites encode4_correct \
  pack10_ok d10_sites encode10_correct inverse_encode10_correct inverse_encode4_correct
check_module InPlace vector_partition same_owner block_invariant in_place_layer \
  in_place_stages finish_prefix in_place_correct
check_module BufferSpans head_byte_spans tail_byte_spans final_byte_spans \
  byte_address_no_wrap span_address_no_wrap
check_module AsmShape shape_self shape_ends shape_two_highs hasShape_iff \
  hasShape_prefix shape_interleaved shape_split_rejected tail_shift
for src in *.lean; do
  [[ -f "${src%.lean}.olean" ]] || { echo "Unlisted pilot module $src" >&2; exit 1; }
done
printf 'import AddressLanes\n' > Trace.lean
lean --run Trace.lean > expected.txt
printf 'import ForwardNTT\n#eval AVX2BF.emitHeadSchedule\n' | lean --stdin > head.txt
python3 -B "$root/scripts/check_ntt_tail_addresses.py" "$work/expected.txt" "$work/head.txt"
python3 -B "$root/scripts/check_ntt_helpers.py"
"$root/scripts/verify_ntt_tail_trace.sh" "$work/expected.txt"
lean -DwarningAsError=true "$root/scripts/trace_inverse_ntt.lean" > inverse.txt
flags=(-std=c99 -O3 -D_GNU_SOURCE -DBABY_MLKEM_DISABLE_INTERNAL_CACHES
       -march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f)
for cc in clang gcc; do
  echo "Checking inverse NTT against Lean with $cc"
  extra=(-Wno-attributes)
  if [[ $cc == clang ]]; then
    extra=(-DMLKEM_AVX2_EXTERNAL_INV_MONT -DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS
           "$root/ntt_roots_avx2_constants.S" "$root/avx2_shared_constants.S")
  fi
  "$cc" "${flags[@]}" "$root/scripts/check_inverse_ntt.c" "${extra[@]}" -o inverse
  awk -v cc="$cc" '$1 == cc {$1 = ""; print}' inverse.txt | ./inverse
done
echo 'simd_proofs_verified=1'
