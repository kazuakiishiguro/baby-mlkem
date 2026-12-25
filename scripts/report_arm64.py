#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect paired ARM measurements or recompute the summary from a saved CSV."""

import argparse
import csv
import math
import re
from pathlib import Path
from statistics import median

from paired_benchmark_stats import bootstrap_interval, geometric_mean


NAMES = ("mlkem-native", "liboqs", "PQClean")
OPS = ("keygen", "encaps", "decaps", "roundtrip")
COLUMNS = [f"{side}_{op}_ns" for side in ("native", "other") for op in OPS]
HEADER = ["comparator", "pair", "order"] + COLUMNS


def metrics(path):
    values = dict(line.split("=", 1) for line in path.read_text().splitlines())
    if values["mlkem_bench_iterations"] != "1000":
        raise ValueError(f"{path}: expected 1000 iterations")
    return [values[f"mlkem_{op}_core_ns_per_op"] for op in OPS]


def collect(work):
    rows = []
    baselines = [p.name for p in work.glob("baseline-*") if p.is_dir()]
    for name in (*NAMES, *baselines):
        for i in range(1, 21):
            base = work / name / "pairs" / f"run_{i}"
            order = base.with_suffix(".order").read_text().strip()
            rows.append([name, str(i), order] + metrics(base.with_suffix(".local"))
                        + metrics(base.with_suffix(".other")))
    return rows


def report(rows):
    names = NAMES
    if rows and rows[-1] and re.fullmatch(r"baseline-[a-f0-9]{12}", rows[-1][0]):
        names += (rows[-1][0],)
    if len(rows) != 20 * len(names):
        raise ValueError("expected 20 pairs per comparator")
    for n, name in enumerate(names):
        data = []
        for i, row in enumerate(rows[n * 20:(n + 1) * 20], start=1):
            order = "local-first" if i % 2 else "competitor-first"
            if row[:3] != [name, str(i), order] or len(row) != len(HEADER):
                raise ValueError(f"{name} pair {i}: unexpected row or order")
            values = list(map(float, row[3:]))
            if not all(math.isfinite(v) and v > 0 for v in values):
                raise ValueError(f"{name} pair {i}: invalid timing")
            data.append(values)
        print(name)
        for col, values in zip(COLUMNS, zip(*data)):
            print(f"  {col} median={median(values):.3f}")
        ratios = [r[7] / r[3] for r in data]
        seed = 0x4D4C4B454D + sum(b"roundtrip")
        low, high = bootstrap_interval(ratios, 20000, seed)
        print(f"  roundtrip speedup={geometric_mean(ratios):.4f}x "
              f"95% CI=[{low:.4f}, {high:.4f}] "
              f"wins={sum(r > 1 for r in ratios)}/{len(ratios)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="benchmark work directory or pairs.csv")
    path = parser.parse_args().path
    if path.is_dir():
        rows = collect(path)
        report(rows)
        with (path / "pairs.csv").open("w", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(HEADER)
            writer.writerows(rows)
    else:
        with path.open(newline="") as stream:
            reader = csv.reader(stream)
            if next(reader, None) != HEADER:
                raise ValueError("unexpected CSV columns")
            report(list(reader))


if __name__ == "__main__":
    main()
