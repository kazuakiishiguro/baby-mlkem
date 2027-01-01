# ML-KEM-768 product assurance and measurements, 2027-01-01

**All 44 roundtrip comparisons passed on one Threadripper 7980X.**
Of 176 checks, 167 passed. The nine misses are listed below. This
run used the product from `dbf597d81779457918896ed32450926194cacd2a`.
The verification changes leave its C and assembly code unchanged.
The measured executables and the four regular links in the new
[coverage table](coverage.tsv) have the same SHA-256 digests.

## Paired measurements

Each profile and API was compared to eleven configurations from ten
projects, using 4 warmups, 20 alternating pairs of 1,200 iterations
and 20,000 bootstrap resamples per comparison. The host used Linux
6.8.0-163-generic, CPU 0 and Clang 18.1.3. The profiles ran in the
order shown. The speedup ranges are paired geometric means. A value
above one favors the local product.

| Raw pairs | Roundtrip wins | Range across configurations | Passed operations including roundtrips |
| --- | ---: | ---: | ---: |
| [Native fixed](native-core.log) | 220/220 | 1.3047–3.9425× | 44/44 |
| [Native checked](native-checked.log) | 220/220 | 1.2003–3.5287× | 42/44 |
| [AVX2 fixed](avx2-core.log) | 220/220 | 1.2502–2.8371× | 43/44 |
| [AVX2 checked](avx2-checked.log) | 220/220 | 1.1252–2.5367× | 38/44 |

The smallest roundtrip advantage was against libjade with AVX2 and
per-call validation. The paired 95% interval was 1.1191–1.1305×.
The roundtrip gate requires a median ratio of at least 1.05 and a
lower interval endpoint above 1. The individual-operation gate requires
both metrics to be at least 1. These thresholds apply to unrounded values.
The intervals describe this session. CPU 0 was pinned for the benchmarks.
Other work, including proof development, took place on the same host.
The compared libraries use different key import and validation policies.
See the [prior methodology](../2027-01-01-checked-api/README.md) for
context on these costs.

### All nine individual misses

| Profile | API | Comparator | Operation | Ratio of medians | Lower 95% endpoint |
| --- | --- | --- | --- | ---: | ---: |
| Native | Checked | Kyber upstream | Decapsulation | 0.9945 | 0.9918 |
| Native | Checked | Kyber matched flags | Decapsulation | 1.0025 | 0.9934 |
| AVX2 | Fixed | OpenSSL | Encapsulation | 0.9500 | 0.9309 |
| AVX2 | Checked | Kyber upstream | Decapsulation | 0.9284 | 0.9291 |
| AVX2 | Checked | Kyber matched flags | Decapsulation | 0.9341 | 0.9216 |
| AVX2 | Checked | PQClean | Decapsulation | 0.9760 | 0.9706 |
| AVX2 | Checked | OpenSSL | Encapsulation | 0.9213 | 0.9125 |
| AVX2 | Checked | OpenSSL | Decapsulation | 0.9863 | 0.9608 |
| AVX2 | Checked | wolfSSL | Decapsulation | 1.0071 | 0.9934 |

Seven ratios fell below 1. In two cases only the interval missed.
The [complete output](results.txt) retains every check and failure reason.
The separate short [standard](standard.log), [upstream](latest.log) and
[two-stage strict](strict.log) gates passed all labels with 600 iterations
and two runs. Their threshold is 1.000× on native fixed-size roundtrips.
They do not require a win on every individual operation.

## Linked evidence

The [host inventory](host.json) records the tools, microcode, loader
levels and CPU features. There were three executables for each of two
variants per build, for 42 checked links. The last column counts clear
events observed over nine API operations **per object** in a separate
test link. See the [cleanup scope](../../proof/x86/Audit.md#erasure-checks).
The AVX2 measurement uses dedicated profile flags. Its executable differs
from the default Clang v3 build. Clang native and znver4 produced
identical objects here.

| Build | Public result assumptions | Initial lanes | Producer-backed refill lanes | Cleanup events |
| --- | ---: | ---: | ---: | ---: |
| Clang native | 8 | 8 | 8 | 108 |
| Clang AVX2 measurement | 26 | 4 | 0 | 200 |
| Clang v3 | 26 | 4 | 0 | 200 |
| GCC v3 | 106 | 4 | 0 | 200 |
| Clang v4 | 9 | 8 | 8 | 108 |
| GCC v4 | 79 | 8 | 8 | 100 |
| Clang znver4 | 8 | 8 | 8 | 108 |

The original [native](native-proof.log) and [AVX2](avx2-proof.log)
build logs precede the stronger checker. In the new
[native fixed policy](native-core.policy), 23 dispatcher loads derive
from eight count stores and eight output-pointer stores. Two additional
stack reloads derive from saved arguments. This reduces the public
result assumptions from 33 to eight on the same native binary. These
remaining assumptions are two validation results, the output pointer
reload during decapsulation and five shared parser reads. The counts
describe the proof obligations of each compilation. They are unsuitable
for ranking implementation security.

The [trace model](../../proof/x86/Trace.md) details the GCC eight-lane
loop, the symbolic four-lane comparison, the ABI contracts and the
trusted translation. The AVX2 scalar refill and other mixed producers
retain separate input obligations. A [QEMU AArch64 run](aarch64-qemu.log)
passed the existing trace, functional, thread and corpus tests.
Only the Threadripper was exercised on physical hardware. Instruction
latency, physical side channels, arbitrary transient execution and
untracked copies of secrets remain outside these checks. **Independent
review remains pending.** No audit report was supplied.

## Reproduction

Run the first command to reconstruct all 176 checks and compare with
the archived output, including its nine misses. The second command
applies the speed gate directly and returns 1 for this snapshot.

```sh
b=benchmarks/2027-01-01-product-assurance
bash "$b/check.sh" --reproduce
bash "$b/check.sh"
```

The checker binds each timed binary and product object to the current
coverage table and checks comparator binary equality across the API
policies. For a fresh timing run, use the
[measurement procedure](../2027-01-01-checked-api/README.md) with this
directory's [revisions](revisions.txt) and [Rust lockfile](Cargo.lock).
Run the profiles in the outer loop and the two APIs in the inner loop
to preserve the order of this session.

The [offline collection and replay procedure](../../proof/x86/Audit.md)
regenerates all 42 records. The local archive contains a source snapshot,
objects, executable images, logs, policies and certificates. Its manifest
covers 239 files. These digests identify this specific local collection.
They do not constitute a reviewer signature.

| File | SHA-256 |
| --- | --- |
| SHA256SUMS | `6e28a6ff67bdb2fb804d56b29ff534e4b11368af97961be93c228a118c478f26` |
| linked-x86.tar.gz | `051c87102ca3a7723762b2538143be435ef6f80552d952fef901f2e77a581955` |
