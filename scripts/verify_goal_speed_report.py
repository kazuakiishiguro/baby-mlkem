#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0


import argparse
import math
import re
import sys
from pathlib import Path

from paired_benchmark_stats import paired_statistics

OPERATIONS = ("keygen", "encaps", "decaps", "roundtrip")
BLOCK_PATTERN = re.compile(r"^\[([a-z0-9_]+)\]$")
RUN_PATTERN = re.compile(
    r"^\[([a-z0-9_]+)\] run=(\d+)/(\d+) "
    r"order=(local-first|competitor-first)$"
)
WARMUP_PATTERN = re.compile(
    r"^\[([a-z0-9_]+)\] warmup=(\d+)/(\d+) "
    r"order=(local-first|competitor-first)$"
)
HEADER_PATTERN = re.compile(r"^iters=(\d+) runs=(\d+)$")
PAIR_PATTERN = re.compile(
    r"\[([a-z0-9_]+)\] run=(\d+)"
    + "".join(rf" {op}=([0-9.]+)/([0-9.]+)" for op in OPERATIONS)
)
BINARY_PATTERN = re.compile(
    r"\[([a-z0-9_]+)\] (local|competitor)_binary_sha256=([0-9a-f]{64})"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify a baby-mlkem external speed report against the goal gate."
    )
    parser.add_argument("report", type=Path)
    parser.add_argument("--expected-suites", required=True)
    parser.add_argument("--expected-profile")
    parser.add_argument("--expected-local-sha256", help="SHA-256 of the verified benchmark")
    parser.add_argument("--checked", action="store_true", help="require the checked API harness")
    parser.add_argument("--min-runs", type=int, default=15)
    parser.add_argument("--min-warmups", type=int, default=3)
    parser.add_argument("--min-bootstrap-samples", type=int, default=20000)
    parser.add_argument("--min-aggregate-speedup", type=float, default=1.05)
    parser.add_argument("--min-operation-speedup", type=float, default=1.0)
    parser.add_argument("--require-updated-repos", action="store_true")
    return parser.parse_args()


def expected_order(index: int) -> str:
    return "local-first" if index % 2 == 1 else "competitor-first"


def parse_positive_int(value: str, context: str) -> int:
    if not re.fullmatch(r"[0-9]+", value):
        raise ValueError(f"{context}: invalid integer: {value}")
    number = int(value)
    if number <= 0:
        raise ValueError(f"{context}: expected a positive integer")
    return number


def parse_report(path: Path):
    metadata = {}
    blocks = {}
    measured_orders = {}
    warmup_orders = {}
    pairs = {}
    binaries = {}
    current_block = None
    header_runs = None

    for line_number, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        line = raw_line.strip()
        if not line:
            continue

        match = HEADER_PATTERN.fullmatch(line)
        if match:
            if header_runs is not None:
                raise ValueError(f"{path}:{line_number}: duplicate iters/runs header")
            parse_positive_int(match.group(1), "iters")
            metadata["iters"] = match.group(1)
            header_runs = int(match.group(2))
            metadata["runs"] = match.group(2)
            continue

        match = RUN_PATTERN.fullmatch(line) or WARMUP_PATTERN.fullmatch(line)
        if match:
            label, index_text, total_text, order = match.groups()
            index = int(index_text)
            orders = measured_orders if match.re is RUN_PATTERN else warmup_orders
            entries = orders.setdefault(label, {})
            if index != len(entries) + 1:
                raise ValueError(f"{path}:{line_number}: unexpected order index for {label}")
            entries[index] = (int(total_text), order)
            continue

        match = PAIR_PATTERN.fullmatch(line)
        if match:
            label, index, *times = match.groups()
            samples = pairs.setdefault(label, [])
            if int(index) != len(samples) + 1:
                raise ValueError(f"{path}:{line_number}: unexpected pair index for {label}")
            samples.append(tuple(map(float, times)))
            continue

        match = BINARY_PATTERN.fullmatch(line)
        if match:
            label, side, digest = match.groups()
            if (label, side) in binaries:
                raise ValueError(f"{path}:{line_number}: duplicate {side} digest for {label}")
            binaries[label, side] = digest
            continue

        match = BLOCK_PATTERN.fullmatch(line)
        if match:
            current_block = match.group(1)
            if current_block in blocks:
                raise ValueError(f"{path}:{line_number}: duplicate block {current_block}")
            blocks[current_block] = {}
            continue

        if line.startswith("["):
            if re.match(r"^\[.*?\] (run=|warmup=|(?:local|competitor)_binary_sha256=)", line):
                raise ValueError(f"{path}:{line_number}: malformed measurement record")
            continue

        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        target = metadata if current_block is None else blocks[current_block]
        if key in target and target[key] != value:
            raise ValueError(f"{path}:{line_number}: conflicting value for {key}")
        target[key] = value

    if header_runs is None:
        raise ValueError(f"{path}: missing iters/runs header")
    return metadata, blocks, measured_orders, warmup_orders, pairs, binaries


def require_metadata(metadata, key: str) -> str:
    if key not in metadata:
        raise ValueError(f"missing report metadata: {key}")
    return metadata[key]


AVX2_FLAG_KEYS = (
    "local_ARCH_CFLAGS",
    "mlkem_native_cflags",
    "mlkem_native_harness_cflags",
    "upstream_cflags",
    "fair_upstream_cflags",
    "pqclean_clean_cflags",
    "pqclean_avx2_cflags",
    "pqclean_harness_cflags",
    "liboqs_cflags",
    "liboqs_harness_cflags",
    "boringssl_c_flags",
    "boringssl_cxx_flags",
    "boringssl_harness_flags",
    "libcrux_harness_cflags",
    "libjade_harness_cflags",
    "botan_cxxflags",
    "botan_harness_cxxflags",
    "openssl_cflags",
    "openssl_harness_cflags",
)


def validate_goal_profile(metadata, profile: str, failures: list[str]) -> None:
    if require_metadata(metadata, "bench_isa_profile") != profile:
        failures.append("bench_isa_profile does not match goal_profile")
    if require_metadata(metadata, "allow_cached_comparator") != "0":
        failures.append("cached comparator override is not disabled")

    expected_tag = f"goal-{profile}"
    if require_metadata(metadata, "bench_profile_tag") != expected_tag:
        failures.append(f"bench_profile_tag is not {expected_tag}")

    c_compiler = Path(require_metadata(metadata, "C_COMPILER")).name
    cxx_compiler = Path(require_metadata(metadata, "CXX_COMPILER")).name
    botan_cxx = Path(require_metadata(metadata, "botan_cxx")).name
    if not require_metadata(metadata, "compiler_version").strip():
        failures.append("compiler_version is empty")
    if not require_metadata(metadata, "cxx_compiler_version").strip():
        failures.append("cxx_compiler_version is empty")
    if "clang" in c_compiler:
        expected_cxx_family = "clang++"
        expected_botan_family = "clang"
    elif "gcc" in c_compiler:
        expected_cxx_family = "g++"
        expected_botan_family = "gcc"
    else:
        failures.append(f"unsupported C compiler family: {c_compiler}")
        expected_cxx_family = ""
        expected_botan_family = ""
    if expected_cxx_family:
        if not cxx_compiler.startswith(expected_cxx_family):
            failures.append("CXX_COMPILER does not match C_COMPILER")
        if not botan_cxx.startswith(expected_cxx_family):
            failures.append("botan_cxx does not match C_COMPILER")
        if require_metadata(metadata, "botan_cc_family") != expected_botan_family:
            failures.append("botan_cc_family does not match C_COMPILER")
    if require_metadata(metadata, "botan_allow_compiler_fallback") != "0":
        failures.append("Botan compiler fallback is not disabled")

    if profile == "native":
        if require_metadata(metadata, "local_ARCH_CFLAGS") != "-march=native":
            failures.append("native local_ARCH_CFLAGS is not -march=native")
        if require_metadata(metadata, "local_avx512_instruction_audit") != (
            "not-applicable"
        ):
            failures.append("native local AVX512 audit marker is invalid")
        return

    if profile != "avx2":
        failures.append(f"unsupported profile metadata: {profile}")
        return

    required_tokens = ("-march=x86-64-v3", "-mavx2", "-mno-avx512f")
    for key in AVX2_FLAG_KEYS:
        value = require_metadata(metadata, key)
        tokens = value.split()
        for token in required_tokens:
            if token not in tokens:
                failures.append(f"{key} is missing {token}")
        if "-march=native" in tokens:
            failures.append(f"{key} contains forbidden -march=native")
        positive_avx512 = [
            token
            for token in tokens
            if token.startswith("-mavx512") and not token.startswith("-mno-")
        ]
        if positive_avx512:
            failures.append(
                f"{key} enables forbidden AVX512 flags: {positive_avx512}"
            )

    exact_values = {
        "mlkem_native_auto": "1",
        "liboqs_dist_build": "OFF",
        "liboqs_opt_target": "x86-64-v3",
        "libcrux_rustflags": "-C target-cpu=x86-64-v3 -C codegen-units=1",
        "botan_disabled_modules": "keccak_perm_avx512",
        "openssl_ia32cap": ":~0x10000",
        "local_avx512_instruction_audit": "pass",
    }
    for key, expected in exact_values.items():
        if require_metadata(metadata, key) != expected:
            failures.append(f"{key} does not match the AVX2-only policy")


def validate_orders(
    label: str, orders, expected_count: int, kind: str, failures: list[str]
) -> None:
    observed = orders.get(label, {})
    expected_indices = set(range(1, expected_count + 1))
    if set(observed) != expected_indices:
        failures.append(
            f"{label}: {kind} indices are incomplete: "
            f"expected={sorted(expected_indices)} observed={sorted(observed)}"
        )
        return
    for index in sorted(observed):
        total, order = observed[index]
        if total != expected_count:
            failures.append(
                f"{label}: {kind} {index} reports total={total}, "
                f"expected={expected_count}"
            )
        required_order = expected_order(index)
        if order != required_order:
            failures.append(
                f"{label}: {kind} {index} order={order}, expected={required_order}"
            )


def main() -> int:
    args = parse_args()
    if args.min_runs <= 0 or args.min_warmups <= 0:
        raise ValueError("minimum run and warmup counts must be positive")
    if args.min_bootstrap_samples <= 0:
        raise ValueError("minimum bootstrap sample count must be positive")
    if any(not math.isfinite(x) or x <= 0
           for x in (args.min_aggregate_speedup, args.min_operation_speedup)):
        raise ValueError("speedup thresholds must be positive")

    expected_suites = args.expected_suites.split(",")
    if not expected_suites or any(not suite for suite in expected_suites):
        raise ValueError("expected-suites must be a non-empty comma-separated list")
    if len(set(expected_suites)) != len(expected_suites):
        raise ValueError("expected-suites contains duplicates")

    metadata, blocks, measured_orders, warmup_orders, pairs, binaries = parse_report(args.report)
    failures = []

    runs = parse_positive_int(require_metadata(metadata, "runs"), "runs")
    warmups = parse_positive_int(
        require_metadata(metadata, "warmup_runs"), "warmup_runs"
    )
    bootstrap_samples = parse_positive_int(
        require_metadata(metadata, "bootstrap_samples"), "bootstrap_samples"
    )
    if runs < args.min_runs:
        failures.append(f"runs={runs} is below required {args.min_runs}")
    if warmups < args.min_warmups:
        failures.append(f"warmup_runs={warmups} is below required {args.min_warmups}")
    if bootstrap_samples < args.min_bootstrap_samples:
        failures.append(
            f"bootstrap_samples={bootstrap_samples} is below required "
            f"{args.min_bootstrap_samples}"
        )

    if require_metadata(metadata, "bench_suites") != args.expected_suites:
        failures.append("bench_suites does not exactly match the required comparator set")
    api = "checked" if args.checked else "core"
    harness = "bench_checkedc" if args.checked else "bench_productc"
    if require_metadata(metadata, "local_roundtrip_metric") != f"mlkem_roundtrip_{api}_ns_per_op":
        failures.append(f"expected the {api} roundtrip metric")
    if Path(require_metadata(metadata, "local_bench_bin")).name != harness:
        failures.append(f"expected the {harness} harness")
    for records in (pairs, measured_orders, warmup_orders):
        if set(records) != set(expected_suites):
            raise ValueError("measurement labels differ from expected suites")
    if set(binaries) != {(s, side) for s in expected_suites for side in ("local", "competitor")}:
        raise ValueError("missing or unexpected binary digests")
    digest = args.expected_local_sha256
    if digest is None:
        digest = binaries[expected_suites[0], "local"]
    for label in expected_suites:
        if binaries[label, "local"] != digest:
            raise ValueError(f"{label}: local executable SHA-256 mismatch")
    if require_metadata(metadata, "stats_mode") != "median":
        failures.append("stats_mode is not median")
    if args.expected_profile is not None:
        if require_metadata(metadata, "goal_profile") != args.expected_profile:
            failures.append("goal_profile does not match the requested profile")
        validate_goal_profile(metadata, args.expected_profile, failures)
    if args.require_updated_repos and require_metadata(metadata, "UPDATE_REPOS") != "1":
        failures.append("UPDATE_REPOS is not 1")
    if args.require_updated_repos and require_metadata(
        metadata, "git_repos_preupdated"
    ) != "1":
        failures.append("git_repos_preupdated is not 1")

    if set(blocks) != set(expected_suites):
        failures.append(
            "report blocks do not exactly match expected suites: "
            f"expected={sorted(expected_suites)} observed={sorted(blocks)}"
        )

    print("label operation ratio_of_medians ci95_low status")
    for label in expected_suites:
        validate_orders(label, measured_orders, runs, "run", failures)
        validate_orders(label, warmup_orders, warmups, "warmup", failures)
        values = blocks.get(label)
        if values is None:
            continue

        try:
            block_bootstrap_samples = parse_positive_int(
                values["paired_bootstrap_samples"],
                f"{label}.paired_bootstrap_samples",
            )
            if block_bootstrap_samples != bootstrap_samples:
                failures.append(
                    f"{label}: paired bootstrap samples={block_bootstrap_samples}, "
                    f"expected={bootstrap_samples}"
                )
        except KeyError:
            failures.append(f"{label}: missing statistic paired_bootstrap_samples")

        if len(pairs[label]) != runs:
            raise ValueError(f"{label}: expected {runs} raw pairs, got {len(pairs[label])}")
        for offset, operation in enumerate(OPERATIONS):
            local = [row[2 * offset] for row in pairs[label]]
            other = [row[2 * offset + 1] for row in pairs[label]]
            stats = paired_statistics(operation, local, other, bootstrap_samples)
            for key, value in stats.fields.items():
                if values.get(key) != value:
                    raise ValueError(f"{label}.{key}: recorded statistic differs from raw pairs")

            # Gate on the original numbers, even when the printed ratio rounds to 1.
            ratio, ci_low = stats.median_ratio, stats.ci_low
            operation_failures = []
            if operation == "roundtrip":
                reported = float(require_metadata(values, "local_speedup_unrounded"))
                if not math.isclose(reported, ratio, rel_tol=1e-13):
                    raise ValueError(f"{label}: roundtrip median ratio differs from raw pairs")
                if ratio < args.min_aggregate_speedup:
                    operation_failures.append(
                        f"ratio={ratio:.4f} < {args.min_aggregate_speedup:.4f}"
                    )
                if ci_low <= 1.0:
                    operation_failures.append(f"CI lower={ci_low:.4f} is not > 1.0")
            else:
                if ratio < args.min_operation_speedup:
                    operation_failures.append(
                        f"ratio={ratio:.4f} < {args.min_operation_speedup:.4f}"
                    )
                if ci_low < 1.0:
                    operation_failures.append(f"CI lower={ci_low:.4f} is below 1.0")

            status = "FAIL" if operation_failures else "PASS"
            print(f"{label} {operation} {ratio:.4f}x {ci_low:.4f}x {status}")
            for detail in operation_failures:
                failures.append(f"{label}.{operation}: {detail}")

    if failures:
        print("goal_speed_gate=FAIL")
        for failure in failures:
            print(f"failure={failure}")
        return 1

    print("goal_speed_gate=PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f"verify_goal_speed_report: {error}", file=sys.stderr)
        sys.exit(2)
