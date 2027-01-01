#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0


import argparse
import math
import random
import re
import statistics
import sys
from pathlib import Path
from typing import NamedTuple


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Report paired benchmark speedup statistics."
    )
    parser.add_argument("--metric", required=True)
    parser.add_argument("--local", required=True, type=Path)
    parser.add_argument("--competitor", required=True, type=Path)
    parser.add_argument("--expected-runs", required=True, type=int)
    parser.add_argument("--bootstrap-samples", type=int, default=20000)
    return parser.parse_args()


def read_values(path: Path) -> list[float]:
    values = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for line_number, line in enumerate(lines, 1):
        text = line.strip()
        if not text:
            continue
        try:
            value = float(text)
        except ValueError as error:
            raise ValueError(f"{path}:{line_number}: invalid number: {text}") from error
        if not math.isfinite(value) or value <= 0.0:
            raise ValueError(f"{path}:{line_number}: expected a positive finite value")
        values.append(value)
    return values


def geometric_mean(values: list[float]) -> float:
    return math.exp(statistics.fmean(math.log(value) for value in values))


def bootstrap_interval(
    values: list[float], samples: int, seed: int
) -> tuple[float, float]:
    rng = random.Random(seed)
    count = len(values)
    estimates = []
    for _ in range(samples):
        resample = [values[rng.randrange(count)] for _ in range(count)]
        estimates.append(geometric_mean(resample))
    estimates.sort()
    low_index = int(0.025 * (samples - 1))
    high_index = int(0.975 * (samples - 1))
    return estimates[low_index], estimates[high_index]


class PairedStatistics(NamedTuple):
    fields: dict[str, str]
    median_ratio: float
    ci_low: float


def paired_statistics(
    metric: str, local: list[float], competitor: list[float], samples: int
) -> PairedStatistics:
    """Compute the report fields from the original, ordered pairs."""
    if not local or len(local) != len(competitor):
        raise ValueError(f"{metric}: missing or unpaired samples")
    if any(not math.isfinite(v) or v <= 0.0 for v in local + competitor):
        raise ValueError(f"{metric}: expected a positive finite value")
    ratios = [other / own for own, other in zip(local, competitor)]
    seed = 0x4D4C4B454D + sum(metric.encode("ascii"))
    ci_low, ci_high = bootstrap_interval(ratios, samples, seed)
    median_ratio = statistics.median(competitor) / statistics.median(local)
    fields = {
        "runs": str(len(ratios)),
        "local_mean_ns": f"{statistics.fmean(local):.2f}",
        "local_median_ns": f"{statistics.median(local):.2f}",
        "competitor_mean_ns": f"{statistics.fmean(competitor):.2f}",
        "competitor_median_ns": f"{statistics.median(competitor):.2f}",
        "speedup_ratio_of_medians": f"{median_ratio:.4f}x",
        "speedup_gmean": f"{geometric_mean(ratios):.4f}x",
        "speedup_ci95_low": f"{ci_low:.4f}x",
        "speedup_ci95_high": f"{ci_high:.4f}x",
        "speedup_median": f"{statistics.median(ratios):.4f}x",
        "wins": f"{sum(ratio > 1.0 for ratio in ratios)}/{len(ratios)}",
        "local_first_median": f"{statistics.median(ratios[0::2]):.4f}x",
        "competitor_first_median": (
            f"{statistics.median(ratios[1::2]):.4f}x" if len(ratios) > 1 else "n/a"
        ),
    }
    return PairedStatistics(
        {f"{metric}_{key}": value for key, value in fields.items()}, median_ratio, ci_low
    )


def main() -> int:
    args = parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9_]*", args.metric):
        raise ValueError("metric must match [a-z][a-z0-9_]*")
    if args.expected_runs <= 0:
        raise ValueError("expected-runs must be positive")
    if args.bootstrap_samples <= 0:
        raise ValueError("bootstrap-samples must be positive")

    local = read_values(args.local)
    competitor = read_values(args.competitor)
    if len(local) != args.expected_runs or len(competitor) != args.expected_runs:
        raise ValueError(
            f"expected {args.expected_runs} pairs, got local={len(local)} "
            f"competitor={len(competitor)}"
        )

    stats = paired_statistics(args.metric, local, competitor, args.bootstrap_samples)
    for key, value in stats.fields.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f"paired_benchmark_stats: {error}", file=sys.stderr)
        sys.exit(1)
