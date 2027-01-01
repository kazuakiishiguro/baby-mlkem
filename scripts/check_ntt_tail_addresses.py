# SPDX-License-Identifier: Apache-2.0
"""Compare the AVX2 forward C loops in Clang's AST with the Lean schedules.

Expand only fixed loops over a valid 256-element int16_t buffer. The helper
contracts supply the contiguous access widths. This checks their arguments,
not their implementations, C pointer provenance or generated machine code.
The normal layout is parsed by Clang too, independently of GCC code generation.
The separate runtime trace checks the tail's effective scalar ZETA index.
The optional head schedule comes from ForwardNTT.headSchedule.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "ntt_mont_lazy_avx2"
FINAL = "ntt_canonicalize_signed_avx2"
HEAD = "ntt_head_mont_lazy_raw_avx2"
LAST = "ntt_tail_mont_lazy_raw_avx2"
BENCH = "ntt_tail_avx2"
BASE = ("+", "f", "start")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def functions(path, symbol=None):
    flags = ["-std=c99", "-O3", "-D_GNU_SOURCE", "-march=x86-64-v3",
             "-mavx2", "-mbmi2", "-mpopcnt", "-mno-avx512f"]
    if path != "benchmark":
        flags.append("-DBABY_MLKEM_DISABLE_INTERNAL_CACHES")
    if path != "normal":
        flags += ["-DMLKEM_AVX2_EXTERNAL_INV_MONT", "-DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS"]
    source = "bench_ntt.c" if path == "benchmark" else "baby_mlkem_api.c"
    names = [BENCH] if path == "benchmark" else [LAST]
    if symbol:
        names = [symbol]
    pattern = symbol or "ntt_tail_"
    # Clang's substring filter emits a stream of JSON documents.
    data = subprocess.check_output(
        ["clang", *flags, "-fsyntax-only", "-Xclang", "-ast-dump=json",
         "-Xclang", "-ast-dump-filter=" + pattern, source], cwd=ROOT, text=True)
    result = {}
    while data:
        node, end = json.JSONDecoder().raw_decode(data)
        data = data[end:].lstrip()
        name = node.get("name")
        if name in names:
            require(node["kind"] == "FunctionDecl" and name not in result, f"ambiguous {name}")
            arg, *extra, body = node["inner"]
            require([(p["name"], p["type"]["qualType"]) for p in extra] ==
                    ([("finish_l1", "int")] if name == LAST else []), f"bad parameters of {name}")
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
                            ("NoOp", "BuiltinFnToFnPtr", "LValueToRValue", "FunctionToPointerDecay", "ArrayToPointerDecay")):
        child, = children
        return child
    if k == "ImplicitCastExpr" and node["castKind"] == "IntegralCast":
        return ("cast", node["type"]["qualType"], *children)
    if k == "CStyleCastExpr" and node["castKind"] == "NoOp":
        child, = children
        return child
    if k == "IntegerLiteral":
        return int(node["value"])
    if k == "DeclRefExpr":
        return node["referencedDecl"]["name"]
    if k == "VarDecl":
        return (node["name"], node["type"]["qualType"], *children)
    if k == "UnaryOperator" and not node["isPostfix"]:
        return ("prefix", node["opcode"], *children)  # ++k differs from k++ in HI[k++]
    if k in ("BinaryOperator", "UnaryOperator", "CompoundAssignOperator"):
        return (node["opcode"], *children)
    if k == "CStyleCastExpr" and node["castKind"] == "BitCast":
        return ("cast", node["type"]["qualType"], *children)
    if k == "CStyleCastExpr" and node["castKind"] == "ToVoid" and children == (0,):
        return None  # disabled trace hook
    if k == "CompoundStmt":
        return tuple(c for c in children if c is not None)
    if k in ("DeclStmt", "CallExpr", "ForStmt", "IfStmt", "ArraySubscriptExpr", "ConditionalOperator"):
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


def benchmark_addresses(loop, layer, width):
    require(loop[:-1] == ("ForStmt", ("DeclStmt", ("start", "int", 0), ("i", "int", 0)),
                          None, ("<", "start", 256), (",", ("+=", "start", 2 * width), ("++", "i"))),
            "unexpected loop bound, initializer or stride")
    groups = width // (1 << layer)
    helper = {3: "8", 2: "4x2", 1: "2x4_lazy"}[layer]
    call, = loop[-1]
    *args, table = arguments(call, f"ntt_butterfly{helper}_avx2", 2 * groups + 1)
    require(table == ("ArraySubscriptExpr", f"ZETA_NTT_TAIL_L{layer}", "i"), "bad table")
    # The benchmark helpers update each (a,b) argument pair in place.
    return (args[::2], args[1::2]) * 2


def check_fused(path, body, expected):
    """Follow each logical coefficient through the actual intrinsic arguments.

    A label (layer, address) identifies the next reader of a value. The
    physical stores must return all 32 labels to their original addresses.
    """
    loop, = syntax(body)
    require(loop[:-1] == ("ForStmt", ("DeclStmt", ("start", "int", 0), ("i", "int", 0)),
                          None, ("<", "start", 256), (",", ("+=", "start", 32), ("++", "i"))),
            "bad fused loop")
    require(sum(stmt[0] == "IfStmt" for stmt in loop[-1]) == 1, "expected one final guard")
    for block in range(8):
        for finish in (False, True):
            check_block(path, block, loop[-1], finish, expected)


def check_block(path, block, statements, finish, expected):
    start = 32 * block
    regs, stores = {}, {}
    layer = 3

    def vector(expr):
        if isinstance(expr, str):
            return regs[expr]
        if expr[:1] == ("cast",) and expr[1] in ("__m256i", "__m256", "__v8si", "__v8sf"):
            return vector(expr[2])
        require(expr[0] == "CallExpr", f"bad vector {expr}")
        name, *args = expr[1:]
        if name == "load_i16x8_pair":
            require(len(args) == 2 and layer == 3, "bad initial load")
            return [(3, start + offset(p) + j) for p in args for j in range(8)]
        if name == "ntt_mont_mul_precomp_i16x16":
            b, lo, hi = args
            require((lo, hi) == tuple(factor(path, 3 - layer, part) for part in ("LO", "HI")),
                    "wrong fused factor")
            return [("product", lane, tag) for lane, tag in enumerate(vector(b))]
        if name in ("_mm256_add_epi16", "_mm256_sub_epi16"):
            a, t = map(vector, args)
            dest = 2 if name == "_mm256_add_epi16" else 3
            result = []
            for lane in range(16):
                row = expected[path, layer, block, lane]
                require(a[lane] == (layer, row[0]) and
                        t[lane] == ("product", lane, (layer, row[1])),
                        f"wrong {path} operands at {layer}/{block}/{lane}")
                result.append((layer - 1, row[dest]))
            return result
        if name in ("_mm256_castsi256_ps", "_mm256_castps_si256"):
            arg, = args
            return vector(arg)
        if name in ("_mm256_unpacklo_epi32", "_mm256_unpackhi_epi32",
                    "_mm256_unpacklo_epi64", "_mm256_unpackhi_epi64"):
            x, y = map(vector, args)
            width = 2 if name.endswith("32") else 4
            first = 4 if "unpackhi" in name else 0
            return [v[base + pos + j] for base in (0, 8) for pos in range(first, first + 4, width)
                    for v in (x, y) for j in range(width)]
        if name in ("__builtin_ia32_shufps256", "__builtin_ia32_pshufd256"):
            *vectors, imm = args
            if name.endswith("pshufd256"):
                x, = map(vector, vectors)
                y = x
            else:
                x, y = map(vector, vectors)
            return [(x if j < 2 else y)[base + 2 * ((imm >> (2 * j)) & 3) + k]
                    for base in (0, 8) for j in range(4) for k in range(2)]
        if name == "__builtin_ia32_permti256":
            x, y, imm = args
            require(not imm & 0x88, "zeroed output half")
            lanes = vector(x) + vector(y)
            return [lanes[8 * ((imm >> shift) & 3) + j] for shift in (0, 4) for j in range(8)]
        raise ValueError(f"unsupported vector op {name}")

    for stmt in statements:
        if stmt[0] == "IfStmt":
            require(stmt[1] == "finish_l1" and len(stmt) == 3 and layer == 1, "bad final guard")
            group = stmt[2] if finish else ()
        else:
            group = (stmt,)
        for item in group:
            if item[0] == "CallExpr":
                ptr, value = arguments(item, "_mm256_storeu_si256", 2)
                require(ptr[:2] == ("cast", "__m256i *") and ptr[2][:2] == ("cast", "void *"),
                        "bad output pointer")
                pos = offset(ptr[2][2])
                require(pos in (0, 16) and pos not in stores and layer == int(not finish),
                        "bad or premature output store")
                stores[pos] = vector(value)
                continue
            if item[0] == "DeclStmt":
                _, (reg, ty, expr) = item
                require(ty == "__m256i" and reg not in regs, "unexpected vector declaration")
            else:
                op, reg, expr = item
                require(op == "=" and reg in regs, "unexpected register update")
            require(not stores, "register update after store")
            regs[reg] = vector(expr)
            if reg == "diff":
                require(expr == ("CallExpr", "_mm256_sub_epi16", "a", "t"),
                        "expected difference to complete a layer")
                layer -= 1
    require(stores[0] + stores[16] == [(int(not finish), start + i) for i in range(32)],
            "wrong final coefficient order")


def check(path, bodies, expected):
    if path != "benchmark":
        check_fused(path, bodies[LAST], expected)
        return
    *loops, final = syntax(bodies[BENCH])
    require(final == ("CallExpr", "ntt_reduce_once_avx2", "f"), "bad final reduction")
    width = 8
    require(len(loops) == 3, "expected exactly three layers")
    for layer, loop in zip((3, 2, 1), loops):
        args = benchmark_addresses(loop, layer, width)
        offsets = [list(map(offset, group)) for group in args]
        for n in range(128):
            block, lane = divmod(n, width)
            group, within = divmod(lane, 1 << layer)
            # Each group pointer supplies 8, 4 or 2 consecutive int16_t values.
            actual = [2 * width * block + row[group] + within for row in offsets]
            key = (path, layer, block, lane)
            require(all(0 <= pos < 256 for pos in actual), f"{key} outside coefficient array")
            require(actual == expected[key], f"{key} expected {expected[key]}, got {actual}")


def fixed_loop(loop, var, init, test, update):
    require(loop[:-1] == ("ForStmt", ("DeclStmt", (var, "int", init)), None, test, update),
            f"unexpected loop for {var}")
    return loop[-1]


def head_pointer(ptr, qualifier):
    # Pointer arithmetic must happen in units of int16_t before either cast.
    require(ptr[:2] == ("cast", qualifier + "__m256i *") and
            ptr[2][:2] == ("cast", qualifier + "void *"), "bad head pointer casts")
    pos = ptr[2][2]
    base = ("+", BASE, "j")
    require(pos in (base, ("+", base, "length")), f"bad head address {pos}")
    return int(pos != base)  # number of length-sized offsets from f + start + j


def check_head(body, expected):
    """Recognize the nested loops, then expand all four stages in lane order."""
    init, stages = syntax(body)
    require(init == ("DeclStmt", ("k", "int", 0)), "bad head factor counter")
    length, groups = fixed_loop(stages, "log2len", 7, (">", "log2len", 3), ("--", "log2len"))
    require(length == ("DeclStmt", ("length", "int", ("<<", 1, "log2len"))), "bad length")
    lo, hi, vectors = fixed_loop(groups, "start", 0, ("<", "start", 256),
                                ("+=", "start", ("*", 2, "length")))
    for decl, part, row in ((lo, "lo", "k"), (hi, "hi", ("++", "k"))):
        factor = ("ArraySubscriptExpr", "ZETA_NTT_HEAD_MONT_" + part.upper(), row)
        require(decl == ("DeclStmt", ("zeta_" + part, "__m256i", factor)),
                f"bad head {part} factor or counter order")
    a, b, t, add, sub = fixed_loop(vectors, "j", 0, ("<", "j", "length"), ("+=", "j", 16))
    offsets = []
    for decl, var in ((a, "a"), (b, "b")):
        require(decl[0] == "DeclStmt" and len(decl) == 2 and decl[1][:2] == (var, "__m256i"),
                f"bad head load {var}")
        ptr, = arguments(decl[1][2], "_mm256_loadu_si256", 1)
        offsets.append(head_pointer(ptr, "const "))
    product = ("CallExpr", "ntt_mont_mul_precomp_i16x16", "b", "zeta_lo", "zeta_hi")
    require(t == ("DeclStmt", ("t", "__m256i", product)), "bad head Montgomery product")
    for call, op in ((add, "add"), (sub, "sub")):
        ptr, value = arguments(call, "_mm256_storeu_si256", 2)
        require(value == ("CallExpr", f"_mm256_{op}_epi16", "a", "t"), f"bad head {op}")
        offsets.append(head_pointer(ptr, ""))

    k = 0
    for stage, log2len in enumerate(range(7, 3, -1)):
        length = 1 << log2len
        block = 0
        for start in range(0, 256, 2 * length):
            k += 1  # ZETA index is one greater than the zero-based HI/LO row.
            for j in range(0, length, 16):
                for lane in range(16):
                    pos = [start + j + lane + delta * length for delta in offsets]
                    require(all(0 <= p < 256 for p in pos), "head outside coefficient array")
                    actual = (stage, block, lane, *pos[:2], k, *pos[2:])
                    want = expected[128 * stage + 16 * block + lane]
                    require(actual == want, f"head expected {want}, got {actual}")
                block += 1


def check_pipeline(path, entry, final):
    """Require all three calls on the same buffer and a final pointwise pass."""
    require(syntax(entry) == (("CallExpr", HEAD, "f"), ("CallExpr", LAST, "f", 1),
                              ("CallExpr", FINAL, "f")),
            "unexpected AVX2 forward call order or buffer")
    *constants, loop = syntax(final)
    values = (3329, 20159)
    names = ("q", "barrett")
    require(len(constants) == len(names), "wrong final constant count")
    for decl, var, value in zip(constants, names, values):
        source = (f"MLKEM_AVX2_{var.upper()}_I16" if path == "reversed" else
                  ("CallExpr", "_mm256_set1_epi16", ("cast", "short", value)))
        require(decl == ("DeclStmt", (var, "const __m256i", source)), f"bad {var} source")

    body = fixed_loop(loop, "i", 0, ("<", "i", 256), ("+=", "i", 16))
    read = ("cast", "const __m256i *", ("cast", "const void *", ("+", "f", "i")))
    write = ("cast", "__m256i *", ("cast", "void *", ("+", "f", "i")))

    def op(name, *args):
        return ("CallExpr", "_mm256_" + name, *args)

    require(body == (
        ("DeclStmt", ("v", "__m256i", op("loadu_si256", read))),
        ("DeclStmt", ("quot", "__m256i", op("srai_epi16", op("mulhi_epi16", "v", "barrett"), 10))),
        ("=", "v", op("sub_epi16", "v", op("mullo_epi16", "quot", "q"))),
        ("=", "v", op("min_epu16", "v", op("sub_epi16", "v", "q"))),
        op("storeu_si256", write, "v")), "unexpected final reduction or buffer access")


def walk(node):
    yield node
    for child in node.get("inner", []):
        yield from walk(child)


def reject_mutations(validate, mutations):
    """Mutate the parsed loops in memory, leaving the source untouched."""
    for node, key, bad in mutations:
        original, node[key] = node[key], bad
        try:
            validate()
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted mutated {node['kind']} {key}")
        finally:
            node[key] = original


def regressions(bodies, expected):
    nodes = list(walk(bodies[LAST]))
    load = next(n for n in nodes if n.get("kind") == "CallExpr")
    callee, a, b = load["inner"]
    bound = next(n for n in nodes if n.get("kind") == "IntegerLiteral" and n["value"] == "256")
    shuffle = next(n for n in nodes if n.get("value") == "136")
    permute = next(n for n in nodes if n.get("value") == "49")
    reject_mutations(lambda: check("normal", bodies, expected), [
        (load, "inner", [callee, b, a]), (bound, "value", "288"),
        (shuffle, "value", "221"), (permute, "value", "32")])


def head_regressions(body, expected):
    nodes = list(walk(body))
    counter = next(n for n in nodes if n.get("opcode") == "++")
    bounds = {n["value"]: n for n in nodes if n.get("kind") == "IntegerLiteral"}
    load_a, load_b, store_a, store_b = [
        n for n in nodes if n.get("kind") == "CallExpr"
        and syntax(n)[1] in ("_mm256_loadu_si256", "_mm256_storeu_si256")]
    store, _, value = store_b["inner"]
    reject_mutations(lambda: check_head(body, expected), [
        (counter, "isPostfix", False), (bounds["3"], "value", "2"),
        (bounds["16"], "value", "8"), (load_b, "inner", load_a["inner"]),
        (store_b, "inner", [store, store_a["inner"][1], value])])


def main(schedule, head_schedule=None):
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
    if head_schedule is not None:
        rows = [tuple(map(int, line.split())) for line in Path(head_schedule).read_text().splitlines()]
        require(len(rows) == 512, "expected four head stages of 128 pairs")
        for path in ("normal", "reversed"):
            body = functions(path, HEAD)[HEAD]
            check_head(body, rows)
            entry = functions(path, ENTRY)[ENTRY]
            final = functions(path, FINAL)[FINAL]
            check_pipeline(path, entry, final)
            if path == "normal":
                head_regressions(body, rows)
                stride = next(n for n in walk(final) if n.get("value") == "16")
                reject_mutations(lambda: check_pipeline(path, entry, final), [
                    (entry, "inner", entry["inner"][::-1]), (stride, "value", "32")])
            print(f"ntt_head_addresses={path} pairs=512 final_lanes=256")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(f"usage: {sys.argv[0]} ADDRESS_LANES_OUTPUT [HEAD_SCHEDULE_OUTPUT]")
    try:
        main(*sys.argv[1:])
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        sys.exit(f"NTT address mismatch: {exc}")
