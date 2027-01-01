#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the exact decision leaf in unstripped Linux x86-64 build products."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
PILOT = HERE.parents[1] / "benchmarks/2026-12-13-simd-proof-pilot"
SYMBOL = "mlkem_decide_x86"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def output(*args, **kwargs):
    # Parse stable GNU binutils headings even on a localized host.
    if args[0] in ("readelf", "objdump"):
        kwargs["env"] = dict(os.environ, LC_ALL="C")
    return subprocess.check_output(args, text=True, **kwargs)


class Function(NamedTuple):
    name: str
    section: bytes
    address: int
    start: int
    size: int


def function(path, symbol):
    # Only ELF metadata is used to locate the bytes. Lean checks the
    # encodings independently of objdump's instruction rendering.
    data = path.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and data[18:20] == b"\x3e\0",
            f"{path} is not little-endian x86-64 ELF")
    elf_type = int.from_bytes(data[16:18], "little")
    allowed = (1,) if path.suffix == ".o" else (2, 3)  # ET_REL or ET_EXEC/ET_DYN
    require(elf_type in allowed, f"unexpected ELF type in {path}")
    symbols = output("readelf", "-sW", path).splitlines()
    matches = [s.split() for s in symbols if s.endswith(" " + symbol)]
    require(len(matches) == 1, f"expected one {symbol} in {path}")
    _, value, size, kind, bind, vis, ndx, _ = matches[0]
    require(kind == "FUNC" and ndx.isdecimal() and (vis == "HIDDEN" or bind == "LOCAL"),
            f"unexpected binding in {path}")
    table = output("readelf", "-SW", path)
    section = re.search(r"^\s*\[\s*" + ndx + r"\]\s+(.+)$", table, re.MULTILINE)
    require(section, f"missing code section in {path}")
    name, typ, addr, offset, length, _, flags = section[1].split()[:7]
    start, size = int(value, 16) - int(addr, 16), int(size)
    require(typ == "PROGBITS" and flags == "AX" and 0 <= start <= int(length, 16) - size,
            f"unexpected function extent in {path}")
    offset, length = int(offset, 16), int(length, 16)
    require(offset + length <= len(data), f"truncated text in {path}")
    return Function(name, data[offset:offset+length], int(addr, 16), start, size)


def extract(path):
    name, data, _, start, size = function(path, SYMBOL)
    if path.suffix == ".o":
        require(name == ".text.mlkem_decide" and start == 0 and size == len(data),
                f"unexpected decision section in {path}")
        relocs = output("readelf", "-rW", path)
        require(".rela.text.mlkem_decide" not in relocs and ".rel.text.mlkem_decide" not in relocs
                and re.search(r"R_X86_64_(PLT32|PC32)\s+\w+\s+" + SYMBOL + r"\s+- 4", relocs),
                f"unexpected leaf relocation or missing call in {path}")
    else:
        # This is an integration guard, not a proof about the C caller.
        caller = ""
        for line in output("objdump", "-dw", path).splitlines():
            label = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
            if label:
                caller = label[1]
            if (re.search(r"\bcallq?\s+[0-9a-f]+ <" + SYMBOL + r">", line) and
                    caller.startswith(("baby_mlkem768_decaps", "mlkem_decaps"))):
                break
        else:
            raise SystemExit(f"missing direct decapsulation call in {path}")
    return data[start:start + size]


def run_check(inputs, extract_image, label, dependency, model, marker, *args, modules=()):
    """Use the same toolchain and isolated workspace for both Lean checks."""
    pin = (PILOT / "lean-toolchain").read_text().strip()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        env = dict(os.environ, LEAN_PATH=tmp, ELAN_TOOLCHAIN=pin)
        require(output("lean", "--version", env=env).startswith("Lean (version " +
                pin.split(":v")[1] + ","), f"expected {pin}")
        paths = []
        for arg in inputs:
            path = Path(arg)
            require(path.name not in paths, f"duplicate artifact {path.name}")
            binary = extract_image(path)
            (work / path.name).write_bytes(binary)
            paths.append(path.name)
            print(f"{path} {label}_sha256={hashlib.sha256(binary).hexdigest()}", flush=True)
        lean = ["lean", "-DwarningAsError=true"]
        subprocess.run([*lean, "-o", work / f"{dependency}.olean", f"{dependency}.lean"],
                       cwd=PILOT, env=env, check=True)
        for module in modules:
            subprocess.run([*lean, "-o", work / f"{module}.olean", f"{module}.lean"],
                           cwd=HERE, env=env, check=True)
        log = output(*lean, "--run", HERE / f"{model}.lean", *args, *paths,
                     cwd=work, env=env)
        print(log, end="")
        require(log.count(marker) == len(paths), f"incomplete {model} check")
        return log.splitlines()


def main():
    require(len(sys.argv) == 7 and sys.argv[1] in ("avx2", "avx512"),
            "use make verify-x86-decision with an x86-64 ELF AVX2 or AVX-512 profile")
    lines = run_check(sys.argv[2:], extract, "decision", "ImplicitRejection",
                      "Decision", "decision_text=", sys.argv[1])
    for theorem in ("accepted_leaf", "scrubbed", "accesses", "block_partition"):
        allowed = "propext" if theorem == "block_partition" else "propext, Classical.choice, Quot.sound"
        require(f"'X86Decision.{theorem}' depends on axioms: [{allowed}]" in lines,
                f"missing theorem or unexpected axiom in {theorem}")


if __name__ == "__main__":
    main()
