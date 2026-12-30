#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and check the separate Linux AArch64 ELF profile."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUTPUT = ROOT / "baby_mlkem768_aarch64_checked.o"
TOOLCHAIN = ROOT / "benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain"
# Pin the complete text as well as the export boundaries. Changing any
# release site requires reviewing the corresponding data source again.
TEXT_HASH = "017ff6c1526595c4166091d343926b22f0767ab8bcc149c7aceec728b491f331"
SIZES = {
    "clear": 84, "validate_ek": 572, "validate_dk": 13012,
    "keypair_derand": 48048, "encaps_derand": 53408, "decaps": 60616,
    "encaps_derand_checked": 53752, "decaps_checked": 73328,
}
CORPUS = "e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67"


def require(ok, msg):
    if not ok:
        raise SystemExit(msg)


def text_symbols(path, linked=False):
    """Read only the ELF64 layout produced by the local toolchain."""
    data = path.read_bytes()
    ident, kind, machine, _, _, _, shoff, _, _, _, _, stride, count, _ = \
        struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 183 and stride == 64
            and (kind in (2, 3) if linked else kind == 1), "expected little-endian AArch64 ELF64")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i*stride)
                for i in range(count)]
    if not linked:
        require(all(s[1] not in (4, 9, 19) for s in sections), "unexpected relocations")
        allocated = [i for i, s in enumerate(sections) if s[2] & 2 and s[5]]
        require(len(allocated) == 1, "expected only code in the object")
        code = sections[allocated[0]]
        require(code[1:4] == (1, 6, 0) and code[5] == sum(SIZES.values()),
                "unexpected text section")
    symtab, = [s for s in sections if s[1] == 2]
    strings = sections[symtab[6]]
    names = data[strings[4]:strings[4]+strings[5]]
    offsets = {}
    end = 0
    for name, size in SIZES.items():
        offsets[name] = end
        end += size
    functions = {}
    for off in range(symtab[4], symtab[4]+symtab[5], 24):
        idx, info, _, ndx, addr, size = struct.unpack_from("<IBBHQQ", data, off)
        if info >> 4 == 0:
            continue
        name = names[idx:names.index(b"\0", idx)].decode()
        if linked and not name.startswith("baby_mlkem768_"):
            continue
        key = name.removeprefix("baby_mlkem768_")
        require(name == "baby_mlkem768_" + key and key not in functions and info == 0x12
                and SIZES.get(key) == size and 0 < ndx < count, f"unexpected export {name}")
        section = sections[ndx]
        pos = addr - section[3]
        require(section[2] & 4 and 0 <= pos <= section[5]-size and pos % 4 == 0,
                f"invalid extent of {name}")
        if not linked:
            require(ndx == allocated[0] and pos == offsets[key],
                    f"unexpected offset of {name}")
        start = section[4] + pos
        functions[key] = data[start:start+size]
    require(functions.keys() == SIZES.keys(), "missing API functions")
    digest = hashlib.sha256(b"".join(functions[k] for k in SIZES)).hexdigest()
    require(digest == TEXT_HASH, f"unrecognized text in {path.name}, sha256={digest}")
    print(f"{path.name} text_sha256={digest}", flush=True)
    return functions


def run(*args, **kwargs):
    return subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def prove(work, functions):
    for name, code in functions.items():
        (work / name).write_bytes(code)
    pin = TOOLCHAIN.read_text().strip()
    env = dict(os.environ, ELAN_TOOLCHAIN=pin, LEAN_PATH=str(work))
    version = run("lean", "--version", env=env, stdout=subprocess.PIPE, text=True).stdout
    require(version.startswith("Lean (version " + pin.split(":v")[1] + ","), f"expected {pin}")
    log = run("lean", "-DwarningAsError=true", "--run", HERE / "Machine.lean", work,
              env=env, stdout=subprocess.PIPE, text=True).stdout
    print(log, end="", flush=True)
    for name in ("entry_agreement", "fenced_predictions"):
        expected = f"'Profile.{name}' depends on axioms: [propext, Classical.choice, Quot.sound]"
        require(expected in log.splitlines(), f"missing theorem or unexpected axiom in {name}")
    require(log.endswith("aarch64_trace_check=PASS\n"), "incomplete Lean check")


def test(work, obj, cc, native):
    runner = [] if native else ["qemu-aarch64", "-cpu", "max", "-L",
                                os.getenv("AARCH64_SYSROOT", "/usr/aarch64-linux-gnu")]
    for src, flags in [("test_product", []), ("test_threads", ["-pthread"]),
                       ("bench", ["-DUSE_BABY_MLKEM_PRODUCT_API"])]:
        exe = work / src
        run(cc, "-O2", "-std=gnu11", *flags, src+".c", obj, "-o", exe)
        text_symbols(exe, linked=True)
        if src == "bench":
            data = run(*runner, exe, "--emit-corpus", stdout=subprocess.PIPE).stdout
            require(len(data) == 381228 and hashlib.sha256(data).hexdigest() == CORPUS,
                    "product corpus mismatch")
            print(f"corpus_bytes={len(data)} sha256={CORPUS}")
        else:
            run(*runner, exe)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    native = platform.machine() == "aarch64" and sys.platform == "linux"
    cc = os.getenv("AARCH64_CC") or ("cc" if native else "aarch64-linux-gnu-gcc")
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        work = Path(tmp)
        asm, obj = work / "product.S", work / OUTPUT.name
        with asm.open("w") as f:
            run(sys.executable, "-B", HERE / "generate.py", stdout=f)
        run(cc, "-c", asm, "-o", obj)
        prove(work, text_symbols(obj))
        if args.test:
            test(work, obj, cc, native)
        obj.replace(OUTPUT)


if __name__ == "__main__":
    main()
