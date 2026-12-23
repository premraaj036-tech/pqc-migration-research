#!/usr/bin/env python3
"""
Analyse scanner output: summary tables + Z sensitivity analysis.

Usage:
    python scanner/analyze.py data/results.csv

Writes (next to results.csv):
    summary_keys.csv      key algorithm counts and shares
    summary_category.csv  per-category counts
    sensitivity.csv       % of hosts rated HIGH for each category and each Z
    sensitivity.png       chart of the overall share rated HIGH as Z changes

Sensitivity needs no re-scan: margin = X + Y - Z is recomputed from the CSV.
"""
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

Z_VALUES = [5, 8, 10, 12, 15, 20, 25, 30]

# Chart colours (light surface)
SURFACE, INK, INK2, GRID, SERIES1 = "#ffffff", "#191919", "#666666", "#e5e5e5", "#257de0"


def main(path):
    out_dir = os.path.dirname(os.path.abspath(path))
    df = pd.read_csv(path)
    ok = df[df["risk"] != "ERROR"].copy()
    print(f"Hosts in file: {len(df)}   scanned OK: {len(ok)}   errors: {len(df) - len(ok)}\n")

    # 1. Key algorithm summary
    keys = (
        ok.groupby(["key_algorithm", "key_size_or_curve"]).size().rename("hosts").reset_index()
    )
    keys["share_pct"] = (100 * keys["hosts"] / len(ok)).round(1)
    keys = keys.sort_values("hosts", ascending=False)
    keys.to_csv(os.path.join(out_dir, "summary_keys.csv"), index=False)
    print("KEY ALGORITHMS\n", keys.to_string(index=False), "\n")

    # 2. Per-category summary at the Z used in the scan
    cat = ok.groupby("category").agg(
        hosts=("host", "count"),
        rsa=("key_algorithm", lambda s: (s == "RSA").sum()),
        high=("risk", lambda s: (s == "HIGH").sum()),
        medium=("risk", lambda s: (s == "MEDIUM").sum()),
        low=("risk", lambda s: (s == "LOW").sum()),
    )
    cat.to_csv(os.path.join(out_dir, "summary_category.csv"))
    print("BY CATEGORY (at scan Z)\n", cat.to_string(), "\n")

    # 3. Sensitivity: recompute risk for different Z values
    vuln = ok[ok["quantum_vulnerable"] == True].copy()  # noqa: E712
    base = vuln["X_shelf_life"] + vuln["Y_migration"]
    rows = []
    for z in Z_VALUES:
        high = (base - z) > 0
        row = {"Z_years": z, "ALL": round(100 * high.mean(), 1)}
        for c, g in vuln.groupby("category"):
            row[c] = round(100 * high[g.index].mean(), 1)
        rows.append(row)
    sens = pd.DataFrame(rows)
    sens.to_csv(os.path.join(out_dir, "sensitivity.csv"), index=False)
    print("SENSITIVITY: % of hosts HIGH risk for each assumed Z\n", sens.to_string(index=False))

    # 4. Chart: overall share rated HIGH vs Z
    fig, ax = plt.subplots(figsize=(7.2, 4.2), facecolor=SURFACE)
    ax.set_facecolor(SURFACE)
    ax.plot(
        sens["Z_years"], sens["ALL"], color=SERIES1, linewidth=2, marker="o",
        markersize=8, markeredgecolor=SURFACE, markeredgewidth=2,
    )
    for _, r in sens.iterrows():
        ax.annotate(
            f"{r['ALL']:.0f}%", (r["Z_years"], r["ALL"]), textcoords="offset points",
            xytext=(0, 10), ha="center", fontsize=9, color=INK,
        )
    ax.set_ylim(0, 105)
    ax.set_xticks(Z_VALUES)
    ax.set_xlabel("Assumed years until a quantum computer can break RSA/ECC (Z)", color=INK2, fontsize=10)
    ax.set_ylabel("% of scanned hosts rated HIGH", color=INK2, fontsize=10)
    ax.set_title(
        "How the HIGH-risk share changes with the quantum-arrival assumption",
        loc="left", color=INK, fontsize=12, pad=12,
    )
    ax.grid(axis="y", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=INK2, length=0, labelsize=9)
    fig.text(
        0.01, 0.01,
        f"n = {len(vuln)} hosts with a quantum-vulnerable certificate key. "
        "X and Y are category assumptions.",
        fontsize=8, color=INK2,
    )
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    png = os.path.join(out_dir, "sensitivity.png")
    fig.savefig(png, dpi=200, facecolor=SURFACE)
    print(f"\nSaved: summary_keys.csv, summary_category.csv, sensitivity.csv, {os.path.basename(png)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/results.csv")
