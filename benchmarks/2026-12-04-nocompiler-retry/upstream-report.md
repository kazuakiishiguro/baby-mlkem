# Report: RISC-V compressed instructions are accepted silently

Draft for an upstream issue against NoCompiler (reproduced with v0.1.2).

## Summary

NoCompiler's RV64 model does not decode compressed (RVC) instructions, but it
accepts input that contains them without any diagnostic.  The proof then fails
for a pair of functions that is trivially equivalent, which reads as "the tool
cannot prove this", not as "the input was mis-decoded".

## Reproduction

`probe/two_instr_rvc.s` and `probe/two_instr_norvc.s` define the same two
two-instruction functions (one copies `a0` to `a0`).  The only difference is the
attribute line:

```
    .attribute 5, "rv64imafdc"     # rvc enabled; assembled with compressed encodings
    .option norvc                  # rvc disabled
```

```
$ nocompiler equiv prove probe/two_instr_rvc.s:f probe/two_instr_rvc.s:g --outs a0 --prove
{"verdict":"reject", ... "dag":"failed", "why":["..."]}      # no diagnostic about the encoding

$ nocompiler equiv prove probe/two_instr_norvc.s:f probe/two_instr_norvc.s:g --outs a0 --prove
{"verdict":"accept", "proof":"total", ...}
```

`Code.fetch` requires `pc % 4 == 0`; the tool silently reads misaligned halves
of compressed instructions and compares the wrong code.

## Impact

- A user who compiles with a normal `-march=rv64gc` toolchain (the default for
  most distributions) gets failures that look like checker limitations.
- It cost us a full investigation round: the same pair of functions "failed" for
  months until the attribute line was found (see
  `benchmarks/2026-12-03-nocompiler-feasibility/README.md` section 4b for the
  confounded result).
- Silence is the problem: a warning, or a hard error when a 2-byte instruction
  or an RVC-enabled section is encountered, would have pointed at the cause
  immediately.

## Suggested fix

Either decode RVC (the RV64 model is otherwise complete for our use), or reject
the input with an explicit diagnostic when an instruction is 2 bytes wide or when
the section carries the C extension.  A diagnostic alone would be enough to save
the next user this round.
