#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify both single-state x86 kernels and the compiled rejection caller."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check import function, output, require, run_check

from lift import AVX512 as SYMBOL, lift

CORE = 0x380  # fixed direct call target, checked with the wrapper encoding
END = CORE + 981
DISP = CORE + 9  # PC-relative LEA in the private entry sequence


def relocation_target(path, fn):
    # In ET_REL the displacement is zero. Resolve R_X86_64_PC32 against
    # the read-only data section. An additional relocation in either
    # checked code range would invalidate the pre-link byte check.
    section = ""
    target = None
    for line in output("readelf", "-rW", path).splitlines():
        match = re.match(r"Relocation section '([^']+)'", line)
        if match:
            section = match[1]
            require(section not in (".rela.rodata", ".rel.rodata"),
                    f"unexpected relocation in read-only data in {path}")
        if section not in (".rela" + fn.name, ".rel" + fn.name):
            continue
        if not re.match(r"^[0-9a-f]+\s", line):
            continue
        fields = line.split()
        pos = int(fields[0], 16) - fn.start
        if not (0 <= pos < fn.size or CORE <= pos < END):
            continue
        require(target is None and pos == DISP and len(fields) == 7 and
                fields[2] == "R_X86_64_PC32" and fields[4] == ".rodata" and fields[5] in ("+", "-"),
                f"unexpected Keccak relocation in {path}")
        target = int(fields[3], 16) + int(fields[5] + fields[6], 16) + 4
    require(target is not None, f"missing Keccak constant table relocation in {path}")
    return target


def extract(path):
    fn = function(path, SYMBOL)
    require(fn.size == 309 and fn.start + END <= len(fn.section),
            f"unexpected Keccak wrapper or core extent in {path}")
    code = fn.section[fn.start:fn.start + END]
    disp = int.from_bytes(code[DISP:DISP + 4], "little", signed=True)
    if path.suffix == ".o":
        require(disp == 0, f"unexpected unlinked displacement in {path}")
        target = relocation_target(path, fn)
    else:
        target = fn.address + fn.start + DISP + 4 + disp
        # Integration guard for the first, middle and last block call sites.
        # This does not establish the loop trip count in the compiled caller.
        caller = output("objdump", "-dw", "--disassemble=shake256_mlkem768_rejection", path)
        calls = re.findall(r"\bcallq?\s+([0-9a-f]+) <" + SYMBOL + ">", caller)
        require(len(calls) == 3 and all(int(pc, 16) == fn.address + fn.start for pc in calls),
                f"expected three direct calls to {SYMBOL} from the rejection hash in {path}")
    match = re.search(r"^\s*\[\s*\d+\]\s+\.rodata\s+PROGBITS\s+(.+)$",
                      output("readelf", "-SW", path), re.MULTILINE)
    require(match, f"missing read-only data in {path}")
    addr, off, size, _, flags = match[1].split()[:5]
    pos = target - int(addr, 16)
    require(flags == "A" and 0 <= pos <= int(size, 16) - 192, f"bad constant extent in {path}")
    start = int(off, 16) + pos
    table = path.read_bytes()[start:start + 192]
    # Lean checks these 192 bytes against independently generated constants.
    # Omit the unrelated public-key hash between wrapper and private core.
    return code[:fn.size] + code[CORE:DISP] + bytes(4) + code[DISP + 4:] + table


def certificate(path, profile):
    # Link each relocatable object independently to resolve all internal
    # pointers. Do not load or execute the shared image.
    with tempfile.TemporaryDirectory() as tmp:
        linked = path
        if path.suffix == ".o":
            linked = Path(tmp) / "check.so"
            subprocess.run(["ld", "-shared", "-o", linked, path], check=True)
        data = lift(linked, profile)
        if profile == "avx512":
            image = extract(path)
            if path != linked:
                require(image == extract(linked), f"permutation changed during link of {path}")
            print(f"{path} normalized_keccak_sha256={hashlib.sha256(image).hexdigest()}")
            data += image
        return data


def main():
    require(len(sys.argv) == 7 and sys.argv[1] in ("avx2", "avx512"),
            "use make verify-x86-keccak with an x86-64-v3 or v4 ELF target")
    profile = sys.argv[1]
    lines = run_check(sys.argv[2:], lambda p: certificate(p, profile), "hash_certificate",
                      "NEONKeccak", "HashCheck", "keccak_round=PASS", profile, modules=("Keccak",))
    for theorem in ("checked_permutation", "checked_reads", "checked_rejection",
                    "checked_packed", "packed_caller", "compact_caller"):
        allowed = "propext, Classical.choice, Quot.sound"
        require(f"'X86Keccak.{theorem}' depends on axioms: [{allowed}]" in lines,
                f"missing theorem or unexpected axiom in {theorem}")


if __name__ == "__main__":
    main()
