#!/usr/bin/env python3
"""
Combine several runs of bench_primitives.py into one summary table.

For every (algorithm, operation) it reports
  median_of_medians_ms   the number to put in the paper
  min_ms, max_ms         range of the per-run medians
  spread_pct             (max - min) / median_of_medians * 100  -> how noisy the machine was
  p95_ms                 median of the per-run 95th percentiles
and the sizes (identical in every run).

Usage:
    python benchmarks/aggregate_runs.py data/bench_run*.csv --out data/bench_primitives_summary.csv

Uses only the Python standard library.
"""
import argparse
import csv
import glob
import statistics
import sys
from collections import defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", help="run CSVs (wildcards are expanded here, also on Windows)")
    ap.add_argument("--out", default="bench_primitives_summary.csv")
    args = ap.parse_args()

    paths = sorted({p for pattern in args.files for p in glob.glob(pattern)})
    if len(paths) < 2:
        sys.exit(f"Need at least 2 run files, found {len(paths)}: {paths}")

    medians, p95s, sizes, meta = defaultdict(list), defaultdict(list), {}, {}
    for path in paths:
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                key = (r["family"], r["algorithm"], r["operation"])
                medians[key].append(float(r["median_ms"]))
                p95s[key].append(float(r["p95_ms"]))
                sizes[key] = (r["public_key_bytes"], r["ciphertext_or_signature_bytes"])
                meta[key] = r["device"]

    rows = []
    for key, vals in medians.items():
        med = statistics.median(vals)
        spread = 100 * (max(vals) - min(vals)) / med if med else 0
        rows.append(
            {
                "device": meta[key], "family": key[0], "algorithm": key[1], "operation": key[2],
                "runs": len(vals), "median_of_medians_ms": round(med, 4),
                "min_ms": round(min(vals), 4), "max_ms": round(max(vals), 4),
                "spread_pct": round(spread, 1), "p95_ms": round(statistics.median(p95s[key]), 4),
                "public_key_bytes": sizes[key][0], "ciphertext_or_signature_bytes": sizes[key][1],
            }
        )

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"Combined {len(paths)} runs: {', '.join(paths)}\n")
    print(f"{'ALGORITHM':<22}{'OPERATION':<13}{'MEDIAN ms':>10}{'MIN':>9}{'MAX':>9}{'SPREAD %':>10}{'PK B':>7}{'CT/SIG B':>10}")
    for r in rows:
        print(
            f"{r['algorithm']:<22}{r['operation']:<13}{r['median_of_medians_ms']:>10}{r['min_ms']:>9}"
            f"{r['max_ms']:>9}{r['spread_pct']:>10}{r['public_key_bytes']:>7}{str(r['ciphertext_or_signature_bytes']):>10}"
        )
    noisy = [r for r in rows if r["spread_pct"] > 30]
    if noisy:
        print(f"\n{len(noisy)} operations varied by more than 30% between runs (noisy). "
              "Close other programs and re-run, or report the spread in the paper.")
    print(f"\nSaved {args.out}")


if __name__ == "__main__":
    main()
