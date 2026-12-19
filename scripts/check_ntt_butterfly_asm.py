# SPDX-License-Identifier: Apache-2.0
"""Find a single ordered subsequence inside each required disassembly symbol.

The match rule is List.isSublist in AsmShape.lean. Only opcode presence
and the tail shift immediate are checked. Instructions can be arbitrarily
far apart within a symbol, with unrelated registers and control flow.
"""
import re
import sys
from pathlib import Path

MONTGOMERY = ("vpmullw", "vpmulhw", "vpmulhw", "vpsubw")
TAIL = ("vpmulld", "vpsrlq $40")
SYMBOL = re.compile(r"^\s*[0-9a-fA-F]+\s+<(.+)>:\s*$")
INSTRUCTION = re.compile(r"^\s*([0-9a-fA-F]+):\s+(\S+)\s*(.*)$")


def symbol_instructions(lines, target):
    """Parse LLVM's AT&T output with --no-show-raw-insn, ignoring comments."""
    active = False
    seen = False
    for line in lines:
        header = SYMBOL.match(line)
        if header:
            active = header[1] == target
            if active and seen:
                raise ValueError(f"ambiguous symbol <{target}>")
            seen = seen or active
        elif line.lstrip().startswith("Disassembly of section "):
            active = False
        elif active:
            insn = INSTRUCTION.match(line.split("#", 1)[0])
            if insn:
                address, opcode, operands = insn.groups()
                if opcode == "vpsrlq" and re.match(r"\$(?:0x28|40)\s*,", operands):
                    opcode = "vpsrlq $40"
                yield address, opcode
    if not seen:
        raise ValueError(f"missing symbol <{target}>")


def match(lines, target, shape):
    """Return one witness in address order. A mismatch never resets progress."""
    offsets = []
    for address, opcode in symbol_instructions(lines, target):
        if len(offsets) < len(shape) and opcode == shape[len(offsets)]:
            offsets.append(address)
    if len(offsets) != len(shape):
        raise ValueError(f"<{target}> lacks subsequence {' '.join(shape)}")
    return offsets


def check(path, target, shape):
    with Path(path).open() as lines:
        offsets = match(lines, target, shape)
    witness = " ".join(f"{addr}:{op}" for addr, op in zip(offsets, shape))
    print(f"{Path(path).name} <{target}> {witness}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} PRODUCT.asm BENCH_NTT.asm")
    try:
        check(sys.argv[1], "ntt_mont_lazy_avx2", MONTGOMERY)
        check(sys.argv[2], "ntt_tail_avx2", TAIL)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
