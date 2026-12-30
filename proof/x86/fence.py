#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Produce the fenced Linux x86-64 build from the same optimized C and assembly."""
from pathlib import Path
import re
import subprocess
import sys


def instrument(text):
    # Only add fences at code symbols and direct control-flow boundaries.
    # Verify placement again on the final linked instruction stream.
    targets = set(re.findall(r"^\s*\.type\s+([\w.$]+),\s*[@%]function", text, re.M))
    targets.update(re.findall(r"^\s*(?:j\w+|callq?)\s+([\w.$]+)", text, re.M))
    for line in text.splitlines():
        label = re.match(r"^([\w.$]+):(?:\s*#.*)?\s*$", line)
        yield line
        if ((label and label[1] in targets) or
                re.match(r"^\s*(?:j\w+|callq?|retq?)\b", line)):
            yield "\tlfence"


def main():
    out = Path(sys.argv[1])
    cc, inputs = sys.argv[2], sys.argv[3:]
    # Work on compiler assembly after optimization and preprocessed .S files.
    for name in inputs:
        src = Path(name)
        target = out / (src.stem + ".fenced.s")
        target.write_text("\n".join(instrument(src.read_text())) + "\n")
        subprocess.run([cc, "-c", "-Wa,--noexecstack", target, "-o",
                        out / (src.stem + ".o")], check=True)


if __name__ == "__main__":
    main()
