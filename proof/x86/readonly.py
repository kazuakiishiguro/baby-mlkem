# SPDX-License-Identifier: Apache-2.0
"""Locate immutable inputs of a linked Linux x86-64 product."""
from dataclasses import dataclass
import re

from check import output, require
from matrix import WIDTHS


@dataclass(frozen=True)
class ReadOnly:
    start: int
    data: bytes

    @classmethod
    def linked(cls, path):
        return cls.from_headers(path.read_bytes(), output("readelf", "-SW", path),
                                output("readelf", "-lW", path), output("readelf", "-dW", path))

    @classmethod
    def from_headers(cls, image, sections, segments, dynamic):
        # The section and the actual loader mapping must name the same
        # file bytes. Reject overlapping load pages and text relocations.
        matches = re.findall(r"^\s*\[\s*\d+\]\s+\.rodata\s+PROGBITS\s+(.+)$", sections, re.M)
        require(len(matches) == 1 and "TEXTREL" not in dynamic, "expected fixed .rodata")
        addr, off, length, _, flags = matches[0].split()[:5]
        start, pos, size = (int(s, 16) for s in (addr, off, length))
        end = start + size
        require(flags == "A" and size and pos + size <= len(image), "invalid .rodata extent")
        covered = False
        for line in segments.splitlines():
            fields = line.split()
            if fields[:1] != ["LOAD"]:
                continue
            offset, base, _, filesz, memsz = (int(s, 16) for s in fields[1:6])
            if not memsz or (base + memsz - 1) // 4096 < start // 4096 or base // 4096 > (end - 1) // 4096:
                continue
            require(not covered and fields[6:-1] == ["R"] and
                    base <= start and end <= base + filesz and filesz <= memsz and
                    offset + filesz <= len(image) and offset + start - base == pos and
                    (offset - base) % 4096 == 0, "unexpected .rodata load mapping")
            covered = True
        require(covered, "missing .rodata load mapping")
        return cls(start, image[pos:pos+size])

    def read(self, addr, size):
        pos = addr - self.start
        if size > 0 and 0 <= pos <= len(self.data) - size:
            return self.data[pos:pos+size]
        return None

    def constant(self, row):
        # Only an ordinary source operand may be replaced by a literal.
        # Keep the other dependencies, including the addend of VPADDQ.
        if not row.load or row.op not in ("mov", "movzx", "vmovdqa", "vmovdqa64",
                                          "vpbroadcastd", "vpbroadcastw", "vpbroadcastq", "vpaddq"):
            return None
        m = re.fullmatch(r"(\w+) PTR \[rip([+-]0x[0-9a-f]+)\]", row.args[-1])
        if not m or m[1] not in WIDTHS:
            return None
        addr = row.end + int(m[2], 0)
        data = self.read(addr, WIDTHS[m[1]])
        return (addr, data) if data is not None else None
