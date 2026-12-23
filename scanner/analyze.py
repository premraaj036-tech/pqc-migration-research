#!/usr/bin/env python3
"""
Analyse scanner output: summary tables + sensitivity to Z (quantum arrival)
and to Y (migration-time scenario).

Usage:
    python scanner/analyze.py data/results.csv

Writes (next to results.csv):
    summary_keys.csv      key algorithm counts and shares
    summary_category.csv  per-category counts at the scan's Z and scenario
    sensitivity.csv       % of hosts rated HIGH for each Z, both Y scenarios
    sensitivity.png       chart: share rated HIGH vs Z, baseline vs conservative Y

No re-scan is needed: margin = X + Y - Z is recomputed from category and asset type.
"""
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pqc_scanner import ASSET_Y_FACTOR, CATEGORY_X, Y_BY_SCENARIO  # noqa: E402

Z_VALUES = [5, 8, 10, 12, 15, 20, 25, 30]

# Chart colours (light surface, categorical slots 1 and 2)
SURFACE, INK, INK2, GRID = "#ffffff", "#191919", "#666666", "#e5e5e5"
COLORS = {"baseline": "#257de0", "conservative": "#f47230"}
LABELS = {"baseline": "Baseline Y (3-5 yr leader estimates)", "conservative": "Conservative Y (peer-reviewed 5-12 yr)"}


def total_y(row, scenario):
    base = Y_BY_SCENARIO[scenario].get(row["category"], Y_BY_SCENARIO[scenario]["general"])
    return base * ASSET_Y_FACTOR.get(row.get("asset_type", "web"), 1.0)


def main(path):
    out_dir = os.path.dirname(os.path.abspath(path))
    df = pd.read_csv(path)
    ok = df[df["risk"] != "ERROR"].copy()
    print(f"Hosts in file: {len(df)}   scanned OK: {len(ok)}   errors: {len(df) - len(ok)}\n")

    # 1. Key algorithm summary
    keys = ok.groupby(["key_algorithm", "key_size_or_curve"]).size().rename("hosts").reset_index()
    keys["share_pct"] = (100 * keys["hosts"] / len(ok)).round(1)
    keys = keys.sort_values("hosts", ascending=False)
    keys.to_csv(os.path.join(out_dir, "summary_keys.csv"), index=False)
    print("KEY ALGORITHMS\n", keys.to_string(index=False), "\n")

    # 2. Per-category summary at the scan's own Z and scenario
    cat = ok.groupby("category").agg(
        hosts=("host", "count"),
        rsa=("key_algorithm", lambda s: (s == "RSA").sum()),
        high=("risk", lambda s: (s == "HIGH").sum()),
        medium=("risk", lambda s: (s == "MEDIUM").sum()),
        low=("risk", lambda s: (s == "LOW").sum()),
    )
    cat.to_csv(os.path.join(out_dir, "summary_category.csv"))
    print("BY CATEGORY (at the scan's Z and Y scenario)\n", cat.to_string(), "\n")

    # 3. Sensitivity to Z for both Y scenarios
    vuln = ok[ok["quantum_vulnerable"] == True].copy()  # noqa: E712
    vuln["X"] = vuln["category"].map(lambda c: CATEGORY_X.get(c, CATEGORY_X["general"]))
    for sc in Y_BY_SCENARIO:
        vuln[f"Y_{sc}"] = vuln.apply(lambda r: total_y(r, sc), axis=1)

    rows = []
    for z in Z_VALUES:
        row = {"Z_years": z}
        for sc in Y_BY_SCENARIO:
            high = (vuln["X"] + vuln[f"Y_{sc}"] - z) > 0
            row[f"{sc}_ALL"] = round(100 * high.mean(), 1)
            for c, g in vuln.groupby("category"):
                row[f"{sc}_{c}"] = round(100 * high[g.index].mean(), 1)
        rows.append(row)
    sens = pd.DataFrame(rows)
    sens.to_csv(os.path.join(out_dir, "sensitivity.csv"), index=False)
    print("SENSITIVITY: % of hosts HIGH risk (overall) for each assumed Z")
    print(sens[["Z_years"] + [f"{sc}_ALL" for sc in Y_BY_SCENARIO]].to_string(index=False))

    # 4. Chart: two lines, share HIGH vs Z
    fig, ax = plt.subplots(figsize=(8, 4.6), facecolor=SURFACE)
    ax.set_facecolor(SURFACE)
    for sc in Y_BY_SCENARIO:
        ax.plot(
            sens["Z_years"], sens[f"{sc}_ALL"], color=COLORS[sc], linewidth=2, marker="o",
            markersize=8, markeredgecolor=SURFACE, markeredgewidth=2, label=LABELS[sc],
        )
        # direct label at the right-hand end of each line
        ax.annotate(
            sc.capitalize(), (sens["Z_years"].iloc[-1], sens[f"{sc}_ALL"].iloc[-1]),
            textcoords="offset points", xytext=(8, 0), va="center", fontsize=9, color=INK,
        )
    ax.set_ylim(0, 105)
    ax.set_xlim(Z_VALUES[0] - 1, Z_VALUES[-1] + 6)
    ax.set_xticks(Z_VALUES)
    ax.set_xlabel("Assumed years until a quantum computer can break RSA/ECC (Z)", color=INK2, fontsize=10)
    ax.set_ylabel("% of scanned hosts rated HIGH", color=INK2, fontsize=10)
    ax.set_title(
        "HIGH-risk share vs. quantum-arrival (Z) and migration-time (Y) assumptions",
        loc="left", color=INK, fontsize=12, pad=12,
    )
    ax.grid(axis="y", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=INK2, length=0, labelsize=9)
    leg = ax.legend(frameon=False, loc="upper right", fontsize=9)
    for t in leg.get_texts():
        t.set_color(INK)
    fig.text(
        0.01, 0.01,
        f"n = {len(vuln)} hosts with a quantum-vulnerable certificate key. "
        "X, Y per paper/assumptions_and_sources.md.",
        fontsize=8, color=INK2,
    )
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    png = os.path.join(out_dir, "sensitivity.png")
    fig.savefig(png, dpi=200, facecolor=SURFACE)
    print(f"\nSaved: summary_keys.csv, summary_category.csv, sensitivity.csv, {os.path.basename(png)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/results.csv")
