#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression check for the boundary barriers in the regular Linux product."""
import os
import re
import subprocess
import sys

obj = "baby_mlkem768_product.o"
dump = subprocess.check_output(
    [os.environ.get("OBJDUMP", "objdump"), "-d", "--no-show-raw-insn", obj], text=True
)
if "elf64-x86-64" in dump:
    patterns = [("lfence",)]
elif "elf64-littleaarch64" in dump.lower():
    patterns = [("dsb sy", "isb"), ("sb",)]
else:
    sys.exit(f"unsupported object format for {obj}")

functions = {}
body = []
for line in dump.splitlines():
    symbol = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
    if symbol:
        body = []
        # LLVM may print the GCC local alias at the public symbol's address.
        functions[symbol[1].removesuffix(".localalias")] = body
    elif re.match(r"^\s*[0-9a-f]+:", line):
        body.append(" ".join(line.split(":", 1)[1].split()))

# Checked wrappers can call or inline the validator, KEM and clear functions.
# Require the barrier in each of those independently addressable functions.
for name in ("clear", "validate_ek", "validate_dk", "keypair_derand", "encaps_derand", "decaps"):
    symbol = "baby_mlkem768_" + name
    ops = functions.get(symbol, [])
    if not any(tuple(ops[i:i+len(p)]) == p for i in range(len(ops)) for p in patterns):
        sys.exit(f"missing boundary barrier in {symbol}")
print("api_boundary_barriers=PASS")
