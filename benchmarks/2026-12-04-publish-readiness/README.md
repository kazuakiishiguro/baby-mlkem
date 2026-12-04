# Publish-readiness review (2026-12-04)

A Codex review (`gpt-6.2-astra`, reasoning effort xhigh) was asked whether the
repository is ready for a public release.  It answered **NOT READY** with three
blockers.  This directory keeps the transcript and records what was checked.

## Blockers, and what the code shows

1. **Decapsulation is not constant time.**  The FIPS 203 comparison is
   `if (clen != CT_BYTES || memcmp(c, cdash, clen) != 0)` (baby-mlkem.c:10338)
   followed by the rejection hash only in that branch, so the rejection
   decision and its work are visible in the timing.  The repository does not
   claim constant time in its README, but it invites deployment use.
2. **The API is not reentrant.**  The K-PKE paths keep their workspace in
   file-scope statics (`static poly256 u[K], v;`, `static poly256 w;`,
   `static poly256 ...` in keygen), so concurrent calls on the same process
   share buffers.  The `void` API also leaves randomness to the caller and
   documents no threading contract.
3. **The headline evidence mixes sources.**  README's PQClean 2.10x is the
   single-run log (`pqclean.log`); the paired run in `fair.log` reports
   2.0628x and its suite stops after PQClean, so there is no recorded passing
   run of the full comparator gate.  The Botan explanation in the README was
   also wrong: the committed log shows the build script's cache audit rejecting
   the checkout ("Botan product retained persistent key or matrix cache
   metadata"), not a constructor change.

## Also raised

- Licensing and provenance: `include/kyber_upstream/` has no upstream LICENSE
  file (PQClean's is present); the MIT RNG and the Gladman headers used by the
  test vectors are not inventoried in THIRD_PARTY_NOTICES.md; the notices still
  mention a tutorial that is no longer in the tree.
- Build instructions: changing `CC` or `ARCH_CFLAGS` can reuse stale objects;
  the freestanding dependency set is `memcpy`/`bcmp` for clang but includes
  `memset`/`memcmp` for some configurations.
- No CI; the Lean proofs cover bounded reductions and selected instruction
  sequences only.
- Hygiene: 33 tracked files contain absolute `/home/...` paths (inside recorded
  logs), and the history exposes an author e-mail address.

## Status

Follow-up work, all verified with `make test` (clang and gcc, native/AVX2/scalar),
`make test-product`, `scripts/verify_thread_safety.sh` and
`scripts/verify_cross_path_corpus.sh`:

- B1 constant-time decapsulation: done (no early exit, unconditional rejection
  key, mask selection).
- B2 reentrancy: the contract is now explicit.  Scratch is thread-local under
  `-DMLKEM_THREAD_SAFE`, the cache buffers are thread-local in that
  configuration, both lazy initialisers are atomic onces, and the default build
  is documented as single-threaded.  ThreadSanitizer is clean.
- B3 evidence: records and revisions are in
  `benchmarks/2026-12-04-full-gate/` and the README table follows it.  The
  remaining gaps (libcrux version audit, libjade distribution, Botan cache
  audit) are stated as not re-verified, and each per-comparator log is a
  single paired run, which the record says.
- S1/S2 licensing and build instructions: done.
- N1 hygiene: done (paths normalised, `.verify-work/` ignored, no tracked
  binaries).

A second review of this state found one real bug, now fixed with a regression
test: the message recovery treated `Compress_1(833)` as 0, while FIPS 203 says
1 (see the fix commit and `test_recover_message_boundary`).  It also asked for
the constant-time claim to be narrowed: the selection compiles to a masked
load, which is branch-free, but the README now leaves the guarantee to the
FIPS 203 comparison and the rejection key rather than claiming more.  The transcript
is in [`codex-review.txt`](codex-review.txt).

## Hygiene

The recorded build logs contain absolute paths (`/home/<user>/...`); they
were normalised to `/home/user/...` before publication.  No credentials, keys or
private material were found in the tracked tree.
