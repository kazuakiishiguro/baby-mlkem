# SPDX-License-Identifier: Apache-2.0
"""Compare AVX2 tail call sites in Clang's C AST with AddressLanes.lean.

Expand only fixed loops over a valid 256-element int16_t buffer. The helper
contracts supply the contiguous access widths. This checks their arguments,
not their implementations, C pointer provenance or generated machine code.
The normal layout is parsed by Clang too, independently of GCC code generation.
The separate runtime trace checks the effective scalar ZETA index.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEFORE = "ntt_tail_before_l1_mont_lazy_raw_avx2"
LAST = "ntt_tail_mont_lazy_raw_avx2"
BENCH = "ntt_tail_avx2"
BASE = ("+", "f", "start")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def functions(path):
    flags = ["-std=c99", "-O3", "-D_GNU_SOURCE", "-march=x86-64-v3",
             "-mavx2", "-mbmi2", "-mpopcnt", "-mno-avx512f"]
    if path != "benchmark":
        flags.append("-DBABY_MLKEM_DISABLE_INTERNAL_CACHES")
    if path != "normal":
        flags += ["-DMLKEM_AVX2_EXTERNAL_INV_MONT", "-DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS"]
    source = "bench_ntt.c" if path == "benchmark" else "baby_mlkem_api.c"
    names = [BENCH] if path == "benchmark" else [BEFORE, LAST]
    # Clang's substring filter emits a stream of JSON documents.
    data = subprocess.check_output(
        ["clang", *flags, "-fsyntax-only", "-Xclang", "-ast-dump=json",
         "-Xclang", "-ast-dump-filter=ntt_tail_", source], cwd=ROOT, text=True)
    result = {}
    while data:
        node, end = json.JSONDecoder().raw_decode(data)
        data = data[end:].lstrip()
        name = node.get("name")
        if name in names:
            require(node["kind"] == "FunctionDecl" and name not in result, f"ambiguous {name}")
            arg, body = node["inner"]
            require(arg["name"] == "f" and arg["type"]["qualType"] == "int16_t *"
                    and body["kind"] == "CompoundStmt", f"unexpected signature of {name}")
            result[name] = body
    require(set(result) == set(names), f"missing function in {path}")
    return result


def syntax(node):
    """Keep a small, explicit subset of the AST. Discard only inert wrappers."""
    if not node:  # empty condition-variable slot in a C ForStmt
        return None
    k = node["kind"]
    children = tuple(map(syntax, node.get("inner", [])))
    if k == "ParenExpr" or (k == "ImplicitCastExpr" and node["castKind"] in
                            ("NoOp", "LValueToRValue", "FunctionToPointerDecay", "ArrayToPointerDecay")):
        child, = children
        return child
    if k == "IntegerLiteral":
        return int(node["value"])
    if k == "DeclRefExpr":
        return node["referencedDecl"]["name"]
    if k == "VarDecl":
        return (node["name"], node["type"]["qualType"], *children)
    if k in ("BinaryOperator", "UnaryOperator", "CompoundAssignOperator"):
        return (node["opcode"], *children)
    if k == "CStyleCastExpr" and node["castKind"] == "ToVoid" and children == (0,):
        return None  # disabled trace hook
    if k == "CompoundStmt":
        return tuple(c for c in children if c is not None)
    if k in ("DeclStmt", "CallExpr", "ForStmt", "ArraySubscriptExpr", "ConditionalOperator"):
        return (k, *children)
    raise ValueError(f"unsupported AST node {k}")


def offset(expr):
    if expr == BASE:
        return 0
    require(isinstance(expr, tuple) and len(expr) == 3 and expr[:2] == ("+", BASE)
            and isinstance(expr[2], int), f"expected f + start + constant, got {expr}")
    return expr[2]


def arguments(call, name, count):
    require(call[:2] == ("CallExpr", name) and len(call) == count + 2,
            f"unexpected call to {name}")
    return call[2:]


def factor(path, level, part):
    if path == "reversed":
        row = ("-", ("-", 23, ("*", 8, level)), "i")
        return ("ArraySubscriptExpr", f"ZETA_NTT_INV_MONT_{part}", row)
    table = f"ZETA_NTT_TAIL_MONT_{part}"
    return ("ConditionalOperator", ("==", level, 0),
            ("ArraySubscriptExpr", table + "_L0", "i"),
            ("ArraySubscriptExpr", ("ArraySubscriptExpr", table + "_L12", ("-", level, 1)), "i"))


def addresses(loop, path, layer, width):
    require(loop[:-1] == ("ForStmt", ("DeclStmt", ("start", "int", 0), ("i", "int", 0)),
                          None, ("<", "start", 256), (",", ("+=", "start", 2 * width), ("++", "i"))),
            "unexpected loop bound, initializer or stride")
    groups = width // (1 << layer)
    if path == "benchmark":
        helper = {3: "8", 2: "4x2", 1: "2x4_lazy"}[layer]
        call, = loop[-1]
        *args, table = arguments(call, f"ntt_butterfly{helper}_avx2", 2 * groups + 1)
        require(table == ("ArraySubscriptExpr", f"ZETA_NTT_TAIL_L{layer}", "i"), "bad table")
        # The benchmark helpers update each (a,b) argument pair in place.
        return (args[::2], args[1::2]) * 2

    helper = {3: "i16x8_pair", 2: "i16x4_quad_avx2", 1: "i16x2_oct_avx2"}[layer]
    vectors = []
    for name, decl in zip("abt", loop[-1]):
        require(decl[0] == "DeclStmt" and len(decl) == 2 and decl[1][:2] == (name, "__m256i"),
                f"unexpected declaration for {name}")
        vectors.append(decl[1][2])
    a, b, t = vectors
    require(arguments(t, "ntt_mont_mul_precomp_i16x16", 3) ==
            ("b", factor(path, 3 - layer, "LO"), factor(path, 3 - layer, "HI")), "bad factors")
    spans = [arguments(call, "load_" + helper, groups) for call in (a, b)]
    store_a, store_b = loop[-1][3:]
    for op, call in (("add", store_a), ("sub", store_b)):
        *args, value = arguments(call, "store_" + helper, groups + 1)
        require(value == ("CallExpr", f"_mm256_{op}_epi16", "a", "t"), f"bad {op} store")
        spans.append(args)
    return spans


def check(path, bodies, expected):
    if path == "benchmark":
        *loops, final = syntax(bodies[BENCH])
        require(final == ("CallExpr", "ntt_reduce_once_avx2", "f"), "bad final reduction")
        width = 8
    else:
        first, last = syntax(bodies[LAST])
        require(first == ("CallExpr", BEFORE, "f"), "bad tail entry")
        loops = (*syntax(bodies[BEFORE]), last)
        width = 16
    require(len(loops) == 3, "expected exactly three layers")
    for layer, loop in zip((3, 2, 1), loops):
        args = addresses(loop, path, layer, width)
        offsets = [list(map(offset, group)) for group in args]
        for n in range(128):
            block, lane = divmod(n, width)
            group, within = divmod(lane, 1 << layer)
            # Each group pointer supplies 8, 4 or 2 consecutive int16_t values.
            actual = [2 * width * block + row[group] + within for row in offsets]
            key = (path, layer, block, lane)
            require(all(0 <= pos < 256 for pos in actual), f"{key} outside coefficient array")
            require(actual == expected[key], f"{key} expected {expected[key]}, got {actual}")


def regressions(bodies, expected):
    """Mutate the parsed first loop in memory, leaving the source untouched."""
    def walk(node):
        yield node
        for child in node.get("inner", []):
            yield from walk(child)

    nodes = list(walk(bodies[BEFORE]))
    load = next(n for n in nodes if n.get("kind") == "CallExpr")
    callee, a, b = load["inner"]
    bound = next(n for n in nodes if n.get("kind") == "IntegerLiteral" and n["value"] == "256")
    for node, key, bad in ((load, "inner", [callee, b, a]), (bound, "value", "288")):
        original, node[key] = node[key], bad
        try:
            check("normal", bodies, expected)
        except ValueError:
            pass
        else:
            raise ValueError("accepted a mutated tail schedule")
        finally:
            node[key] = original


def main(schedule):
    expected = {}
    for row in Path(schedule).read_text().splitlines():
        path, *fields = row.split()
        layer, block, lane, a, b, _zeta, store_a, store_b = map(int, fields)
        key = (path, layer, block, lane)
        require(key not in expected, f"duplicate {key}")
        expected[key] = [a, b, store_a, store_b]
    require(len(expected) == 1152, "expected three layouts of 384 pairs")
    for path in ("normal", "reversed", "benchmark"):
        bodies = functions(path)
        check(path, bodies, expected)
        if path == "normal":
            regressions(bodies, expected)
        print(f"ntt_tail_addresses={path} pairs=384")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} ADDRESS_LANES_OUTPUT")
    try:
        main(sys.argv[1])
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        sys.exit(f"NTT tail address mismatch: {exc}")
