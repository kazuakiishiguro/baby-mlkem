# SPDX-License-Identifier: Apache-2.0
"""Recompute paired intervals from the recorded samples."""
import csv
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[1] / "scripts"))
from paired_benchmark_stats import paired_statistics

pairs = {}
data = Path(sys.argv[1]) if len(sys.argv) > 1 else here / "pairs.csv"
with data.open() as f:
    for row in csv.DictReader(f):
        group = tuple(row[key] for key in ("cpu", "profile", "reference", "operation"))
        local, other = pairs.setdefault(group, ([], []))
        if int(row["pair"]) != len(local):
            raise ValueError(f"Invalid pair index in {group}")
        local.append(float(row["local_ns"]))
        other.append(float(row["reference_ns"]))
if len(pairs) != 24:
    raise ValueError("Missing comparison")
print("cpu profile reference operation local_ns reference_ns speedup ci95_low ci95_high wins")
for key, (local, other) in pairs.items():
    if len(local) != 30:
        raise ValueError(f"Missing pair in {key}")
    op = key[3]
    stats = paired_statistics(op, local, other, 20000).fields
    fields = ("local_median_ns", "competitor_median_ns", "speedup_gmean",
              "speedup_ci95_low", "speedup_ci95_high", "wins")
    print(*key, *(stats[op + "_" + field] for field in fields))
