# AGENT.md

## Objective

Maintain and verify "the world's fastest ML-KEM implementation" in this
repository.

## Acceptance criteria

The objective counts as met only when all of the following hold.

1. Correctness gate
   - `make clean && make test` succeeds.

2. Standard comparison gate
   - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 600 2`
     succeeds, and every label reports
     `local_speedup_vs_competitor >= 1.000x`.

3. Latest comparison gate
   - `PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=1 MAX_RETRIES=2 RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 600 2`
     succeeds, and every label reports
     `local_speedup_vs_competitor >= 1.000x`.

4. Strict two-stage gate
   - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest_strict.sh 600 2`
     succeeds and prints `verify_world_fastest_strict=PASS`.

## Language

Repository documents — this file, `README.md`, `note.md`, `plan.md`, and commit
messages — are written in English.

## Notes

- If `git pull --ff-only` fails while updating a comparator checkout, the
  fallback shallow clone in the comparator script is allowed.
- Controlled retries of the kyber labels are allowed, to absorb measurement
  noise.
