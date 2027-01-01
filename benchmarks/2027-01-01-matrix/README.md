# Matrix sampling in the linked x86-64 product, January 1, 2027

All 24 linked trace checks passed. The native fixed-size benchmark
used the same executable in all four speed comparisons and in the
regular trace check. Its SHA-256 was
`bafe04997b9ed7655ea431ec3c4e30149ab33af41984c102a1425ffd3455b23a`.

## Coverage

The [link records](links.tsv) identify the product object and each
executable by SHA-256. Each row below covers two links in both
regular and fenced mode. Counts refer to one link. Clang native and
znver4 produced identical product objects on this machine.

| Build | Parser call sites | Indexed table loads | Direct permutation handoffs | Initial lanes traced to producer | Refill lanes checked | Public result assumptions |
|---|---:|---:|---:|---:|---:|---:|
| Clang native | 13 | 0 | 3 | 8 | 8 | 33 |
| Clang znver4 | 13 | 0 | 3 | 8 | 8 | 33 |
| Clang v3 | 9 | 5 | 1 | 0 | 0 | 26 |
| Clang v4 | 13 | 5 | 3 | 8 | 8 | 34 |
| GCC v3 | 9 | 5 | 3 | 0 | 0 | 106 |
| GCC v4 | 8 | 5 | 2 | 0 | 8 | 79 |

Every direct parser call has a checked 168-byte or 504-byte read
window. The table check covers all 256 rows and the indexed addresses.
The native Clang build uses vector compression and omits the table.
The v3 builds use four-lane sampling, so the eight-lane dispatcher
check does not apply. GCC v4 reuses one call in a loop. Its refill
check starts at the dispatcher arguments. The two Clang eight-lane
schedules also bind the stream and capacity to their producer.

The [trace model](../../proof/x86/Trace.md#read-only-constants-and-matrix-inputs)
distinguishes these checks from the public memory and call results
assumed by the Lean theorem. It assumes valid input buffers and private
stack space. The results leave the four-lane producer, the GCC initial
loop, full functional equivalence, target instruction latency and
independent review open.

## Functional checks

- The core and API tests passed with Clang 18.1.3 and GCC 13.3.0 on
  Linux. The new tests exercise all four mask bytes, narrow stores,
  genuine fourth blocks at all nine matrix positions, repeated refills,
  preserved prefixes and an already complete lane.
- All 31 translator fixtures passed. These include malformed table
  bytes, out-of-range indices and loads, mismatched capacity words,
  changed state pointers and out-of-bounds overlapping stores.
- Each regular and fenced link passed the register-trace check.
  The regular product, two regular links and the size comparison
  object passed the compiled decision and Keccak checks. The SIMD
  proofs passed with Lean 4.37.0.
- The 16-build corpus and the checked Linux AArch64 run under QEMU
  yielded 381,228 bytes with SHA-256
  `e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
  The fenced benchmark reproduced that corpus in each
  x86 build.
- OpenSSL interoperability passed 64 cases each for Clang native,
  Clang v3/v4 and GCC v3/v4. The stage benchmarks completed on those
  same builds. ASan, UBSan, LeakSanitizer and the four-thread product
  smoke test passed.

## Native comparison

The [paired roundtrip data](roundtrips.tsv) include comparator
revisions and executable hashes. These are fixed-size ML-KEM-768 calls
on an AMD Ryzen Threadripper 7980X, CPU 0, with Clang and the native ISA.
Each label had one warmup and two measured pairs of 600 iterations
in opposite orders. Speedup is the comparator median divided by the
local median. The numbers describe this host and these runs. The
sample is too small to rank individual operations or other CPUs.

| Gate | Labels at or above 1.000× | Smallest speedup |
|---|---:|---:|
| Standard | 11/11 | 1.310603× |
| Updated checkouts | 11/11 | 1.139560× |
| Strict first stage | 11/11 | 1.239796× |
| Strict updated stage | 11/11 | 1.269662× |

The minimum in all four rows was Kyber AVX2 with upstream flags.
The scripts ran from an isolated copy of `fe34a62` with the matrix
changes. The updated stages used the repository's shallow-clone
fallback for OpenSSL when its local checkout could not fast-forward.
Both stages of `verify_world_fastest_strict.sh` passed.

## Local change against fe34a62

[Before and after](before-after.tsv) contains 12 alternating pairs per
profile after one discarded warmup pair, with 6,000 iterations per
process on CPU 0. The last column is the median of paired ratios.
The differences are small and do not establish a performance gain.

| Clang profile | Previous median ns | New median ns | Previous / new |
|---|---:|---:|---:|
| Native | 12,141.67 | 12,032.26 | 1.0071× |
| x86-64-v3 | 15,821.41 | 15,883.39 | 0.9966× |

GNU `size` reported native text plus read-only data changing from
54,386 to 54,204 bytes and BSS from 18,004 to 18,000. On v3 the
corresponding changes were 44,864 to 46,523 and 26,596 to 24,544.
The 2,048-byte selection table moved into read-only storage on v3.
Both products had zero initialized writable data.

## Reproduction

Use the commands in [AGENT.md](../../AGENT.md) for the native speed
comparisons. For the linked checks, run the following from the root
on an x86-64 host supporting each target. The command for the checked
AArch64 build also needs the cross toolchain and QEMU.

```sh
set -eu
python3 -B proof/x86/test_models.py
./scripts/verify_simd_proofs.sh
for cc in clang gcc; do
  for arch in x86-64-v3 x86-64-v4 native znver4; do
    case "$cc/$arch" in
      gcc/native|gcc/znver4) continue ;;
      clang/x86-64-v4|clang/native|clang/znver4) strict=1 ;;
      *) strict=0 ;;
    esac
    make clean
    REQUIRE_X86_MATRIX_INPUTS="$strict" make -j4 CC="$cc" ARCH_CFLAGS="-march=$arch" \
      test test-product bench-stages verify-x86-decision verify-x86-keccak \
      verify-x86-path test-x86-fenced
  done
done
./scripts/verify_cross_path_corpus.sh
./scripts/verify_sanitizers.sh
./scripts/verify_thread_safety.sh
make test-aarch64-checked
```
