#!/usr/bin/env bash
# Check the machine-code proofs.  The file imports only Std.Tactic.BVDecide, so
# any Lean 4.35 project that provides it works; the commands below use the Lean
# toolchain installed for the NoCompiler study.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
lean_dir="${LEAN_DIR:?set LEAN_DIR to a Lean project directory with Std.Tactic.BVDecide}"
cp "$here/MachineEquiv.lean" "$lean_dir/"
(cd "$lean_dir" && lake env lean MachineEquiv.lean)
