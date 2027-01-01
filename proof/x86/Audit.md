# Reproducing the linked x86 checks

Use Linux x86-64, GNU binutils and make, Python 3.10 or later, the
[Lean toolchain](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)
and the compiler versions in the evidence. For example, on the recorded
Threadripper 7980X the following commands build and check seven profiles.
Choose a new directory for each collection.

```sh
d=$(mktemp -d)/evidence
python3 -B proof/x86/audit.py collect "$d" \
  --profiles native avx2 clang-v3 gcc-v3 clang-v4 gcc-v4 znver4
(cd "$d" && sha256sum -c SHA256SUMS)
python3 -B "$d/source/proof/x86/audit.py" replay "$d"
```

The default profiles are `native` and `avx2`, using the measurement
flags. The other builds use the Makefile defaults and the indicated
architecture. Choose `--profiles clang-v3 gcc-v3` on a matching AVX2
host. Collection runs target binaries. It checks the Linux loader's
reported architecture levels, the visible CPU model and the microcode
inventory before and after the build. The explicit znver4 execution
profile is scoped to the recorded family and model. Review the
deployment configuration separately, including virtual CPU and OS
feature exposure. No processor configuration is changed.

## Evidence and replay

- `source/` holds the build, harness and proof sources selected by the
  collector. The snapshot omits repository metadata and comparator trees.
- `host.json` lists the supported levels, intersection of flags on the
  allowed CPUs, kernel, tools, and review status. A feature flag alone
  cannot establish an instruction latency or speculation property.
- `coverage.tsv` binds each executable, object, policy and certificate by
  SHA-256. Each profile has the API test and two benchmarks for each of
  the regular and fenced variants. The build log includes functional
  tests, decision and hash checks, trace checks and cleanup results.
- `SHA256SUMS` is a consistency manifest. Authenticate its digest through
  a separate trusted channel before relying on received material.
  A checksum alone cannot identify a reviewer or establish independence.

Review the supplied sources before running them. Replay works offline
with the listed tools already installed. It checks the manifest, relinks
each harness with the supplied object, redoes the [translation](Trace.md),
runs Lean and compares the executable, policy, certificate and coverage
table byte for byte. It does not execute the supplied product binaries.
For an independent build, run `collect` again from the source snapshot
into a fresh directory and compare the coverage tables. Native code
generation depends on the build host.

## Erasure checks

The translator checks the linked `mlkem_cleanse` body for a call to
`memset` with the original pointer, zero value and original length.
`make test-x86-fenced` additionally links [a test harness](test_cleanup.c)
with each unchanged product object. GNU ld wraps `memset` in these test
links only. A guarded explicit clear identifies the helper's return
address so unrelated initializations are excluded. The observer reads
the cleared range through a volatile pointer immediately after the real
call. It records addresses and sizes internally and prints only counts.

The harness checks ordered lengths on nine calls, including the two
checked API error exits, both valid and modified ciphertexts and the
fixed-size APIs. It relates the early key-copy and re-encryption-coin
clears to the two halves of the final 64-byte hash and checks the
caller destinations on error. The source test separately checks named
objects. This evidence concerns normal execution of those fixtures.
It leaves register contents, spills, other copies, exceptional exits,
runtime memory management and the actual deployment library out of scope.

## Independent review checklist

An independent reviewer should record the source and manifest digests,
reviewer identity and independence, dates, CPU and microcode, compiler,
linker, exact build flags and production linkage. Rebuild and reconcile
each hash. Review the ABI and memory assumptions, the instruction
translator, the Lean theorem statements and axiom lists, the policy
entries, the cleanup scope and the deployment's documented instruction
timing and fence conditions. State the supported claims, exclusions,
open conditions and review outcome in a separately authenticated report.
Keep any additional deployment profile separate from the measured build.
The local collection leaves independent review pending.
