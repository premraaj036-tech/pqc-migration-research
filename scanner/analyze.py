#!/usr/bin/env python3
"""
Analyse scanner output (v4): certificate keys, key exchange, risk, and sensitivity to Z and Y.

Usage:
    python scanner/analyze.py data/results.csv

Writes next to results.csv:
    summary_keys.csv       certificate key algorithm counts
    summary_kex.csv        negotiated key-exchange groups, and the share that is hybrid post-quantum
    summary_category.csv   per category: hosts, RSA certs, hybrid hosts, HIGH counts
    sensitivity.csv        % of hosts rated HIGH for each Z and both Y scenarios
    sensitivity.png        chart: share rated HIGH vs Z, baseline vs conservative Y
    kex_adoption.png       chart: hybrid post-quantum vs classical key exchange per category

Risk is recomputed from category and asset type, so no re-scan is needed for the sensitivity part:
    key exchange (confidentiality): HIGH if X + Y - Z > 0, unless a hybrid post-quantum group was negotiated
    certificate  (authentication) : HIGH if Y - Z > 0   (nothing recorded today is exposed, so X = 0)
"""
import os
import sys

import matplotlib
import matplotlib.ticker

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pqc_scanner import ASSET_Y_FACTOR, CATEGORY_X, Y_BY_SCENARIO  # noqa: E402

Z_VALUES = [5, 8, 10, 12, 15, 20, 25, 30]

# Chart colours (light surface, categorical slots 1 and 2)
SURFACE, INK, INK2, GRID = "#ffffff", "#191919", "#666666", "#e5e5e5"
BLUE, ORANGE = "#257de0", "#f47230"
COLORS = {"baseline": BLUE, "conservative": ORANGE}
LABELS = {
    "baseline": "Baseline Y (3-5 yr leader estimates)",
    "conservative": "Conservative Y (peer-reviewed 5-12 yr)",
}


def style_axes(ax):
    ax.set_facecolor(SURFACE)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=INK2, length=0, labelsize=9)


def total_y(row, scenario):
    base = Y_BY_SCENARIO[scenario].get(row["category"], Y_BY_SCENARIO[scenario]["general"])
    return base * ASSET_Y_FACTOR.get(row.get("asset_type", "web"), 1.0)


def main(path):
    out = os.path.dirname(os.path.abspath(path))
    df = pd.read_csv(path)
    if "pq_hybrid" not in df:  # results from an older scanner version
        df["pq_hybrid"], df["kex_group"] = False, "not_probed"
    df["pq_hybrid"] = df["pq_hybrid"].fillna(False).astype(bool)
    ok = df[df["risk"] != "ERROR"].copy()
    probed = (ok["kex_group"] != "not_probed").any()
    print(f"Hosts in file: {len(df)}   scanned OK: {len(ok)}   errors: {len(df) - len(ok)}\n")

    # 1. Certificate keys
    keys = ok.groupby(["key_algorithm", "key_size_or_curve"]).size().rename("hosts").reset_index()
    keys["share_pct"] = (100 * keys["hosts"] / len(ok)).round(1)
    keys = keys.sort_values("hosts", ascending=False)
    keys.to_csv(os.path.join(out, "summary_keys.csv"), index=False)
    print("CERTIFICATE KEYS\n", keys.to_string(index=False), "\n")

    # 2. Key exchange
    if probed:
        kex = ok.groupby("kex_group").size().rename("hosts").reset_index().sort_values("hosts", ascending=False)
        kex["share_pct"] = (100 * kex["hosts"] / len(ok)).round(1)
        kex.to_csv(os.path.join(out, "summary_kex.csv"), index=False)
        print("KEY EXCHANGE (negotiated group)\n", kex.to_string(index=False))
        n_h = int(ok["pq_hybrid"].sum())
        print(f"\nHybrid post-quantum key exchange: {n_h} of {len(ok)} hosts ({100 * n_h / len(ok):.1f}%)\n")

        # Why are the other hosts not hybrid? (TLS 1.2 only, no handshake, classical TLS 1.3 ...)
        if "kex_note" in ok.columns:
            nh = ok[~ok["pq_hybrid"]].copy()
            nh["kex_note"] = nh["kex_note"].fillna("").replace("", "TLS 1.3 works, classical group only")
            why = nh.groupby(["kex_note"]).size().rename("hosts").reset_index().sort_values("hosts", ascending=False)
            why.to_csv(os.path.join(out, "summary_nonhybrid_reasons.csv"), index=False)
            print("WHY NOT HYBRID? (non-hybrid hosts by reason)\n", why.to_string(index=False), "\n")
            odd = nh[nh["kex_group"].astype(str).str.startswith(("TLS1.2", "not_negotiated"))]
            if len(odd):
                print("HOSTS WITHOUT TLS 1.3 / UNPROBEABLE\n",
                      odd[["host", "category", "kex_group", "kex_note"]].to_string(index=False), "\n")
    else:
        print("Key exchange was not probed (scan was run without OpenSSL >= 3.5).\n")

    # 3. Per category at the scan's own Z and scenario
    cat = ok.groupby("category").agg(
        hosts=("host", "count"),
        rsa_cert=("key_algorithm", lambda s: (s == "RSA").sum()),
        hybrid_kex=("pq_hybrid", "sum"),
        conf_high=("conf_risk", lambda s: (s == "HIGH").sum()) if "conf_risk" in ok else ("host", "count"),
        auth_high=("auth_risk", lambda s: (s == "HIGH").sum()) if "auth_risk" in ok else ("host", "count"),
        high_overall=("risk", lambda s: (s == "HIGH").sum()),
    )
    cat.to_csv(os.path.join(out, "summary_category.csv"))
    print("BY CATEGORY (at the scan's Z and Y scenario)\n", cat.to_string(), "\n")

    # 4. Sensitivity to Z, both Y scenarios
    ok["X"] = ok["category"].map(lambda c: CATEGORY_X.get(c, CATEGORY_X["general"]))
    for sc in Y_BY_SCENARIO:
        ok[f"Y_{sc}"] = ok.apply(lambda r: total_y(r, sc), axis=1)
    cert_vuln = ok["quantum_vulnerable"].astype(bool)

    rows = []
    for z in Z_VALUES:
        row = {"Z_years": z}
        for sc in Y_BY_SCENARIO:
            conf_high = (~ok["pq_hybrid"]) & ((ok["X"] + ok[f"Y_{sc}"] - z) > 0)
            auth_high = cert_vuln & ((ok[f"Y_{sc}"] - z) > 0)
            high = conf_high | auth_high
            row[f"{sc}_ALL"] = round(100 * high.mean(), 1)
            for c, g in ok.groupby("category"):
                row[f"{sc}_{c}"] = round(100 * high[g.index].mean(), 1)
        rows.append(row)
    sens = pd.DataFrame(rows)
    sens.to_csv(os.path.join(out, "sensitivity.csv"), index=False)
    print("SENSITIVITY: % of hosts rated HIGH (overall) for each assumed Z")
    print(sens[["Z_years"] + [f"{sc}_ALL" for sc in Y_BY_SCENARIO]].to_string(index=False))

    # 5a. Chart: HIGH share vs Z
    fig, ax = plt.subplots(figsize=(8, 4.6), facecolor=SURFACE)
    for sc in Y_BY_SCENARIO:
        ax.plot(sens["Z_years"], sens[f"{sc}_ALL"], color=COLORS[sc], linewidth=2, marker="o",
                markersize=8, markeredgecolor=SURFACE, markeredgewidth=2, label=LABELS[sc])
        ax.annotate(sc.capitalize(), (sens["Z_years"].iloc[-1], sens[f"{sc}_ALL"].iloc[-1]),
                    textcoords="offset points", xytext=(8, 0), va="center", fontsize=9, color=INK)
    style_axes(ax)
    ax.set_ylim(0, 105)
    ax.set_xlim(Z_VALUES[0] - 1, Z_VALUES[-1] + 6)
    ax.set_xticks(Z_VALUES)
    ax.set_xlabel("Assumed years until a quantum computer can break RSA/ECC (Z)", color=INK2, fontsize=10)
    ax.set_ylabel("% of scanned hosts rated HIGH", color=INK2, fontsize=10)
    ax.set_title("HIGH-risk share vs. quantum-arrival (Z) and migration-time (Y) assumptions",
                 loc="left", color=INK, fontsize=12, pad=12)
    ax.grid(axis="y", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    leg = ax.legend(frameon=False, loc="upper right", fontsize=9)
    for t in leg.get_texts():
        t.set_color(INK)
    fig.text(0.01, 0.01, f"n = {len(ok)} reachable hosts. HIGH = key-exchange risk (unless hybrid PQ) "
             "or certificate risk. X, Y: paper/assumptions_and_sources.md.", fontsize=8, color=INK2)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(os.path.join(out, "sensitivity.png"), dpi=200, facecolor=SURFACE)
    plt.close(fig)
    saved = ["summary_keys.csv", "summary_category.csv", "sensitivity.csv", "sensitivity.png"]

    # 5b. Chart: key-exchange adoption by category
    if probed:
        g = ok.groupby("category")["pq_hybrid"].agg(hybrid="sum", total="count")
        g["classical"] = g["total"] - g["hybrid"]
        g = g.sort_values(["hybrid", "total"])
        fig, ax = plt.subplots(figsize=(8, 4.2), facecolor=SURFACE)
        ax.barh(g.index, g["hybrid"], color=BLUE, edgecolor=SURFACE, linewidth=2, height=0.6,
                label="Hybrid post-quantum (ML-KEM)")
        ax.barh(g.index, g["classical"], left=g["hybrid"], color=ORANGE, edgecolor=SURFACE,
                linewidth=2, height=0.6, label="Classical only")
        for i, (cat_name, r) in enumerate(g.iterrows()):
            if r["hybrid"] > 0:
                ax.text(r["hybrid"] / 2, i, int(r["hybrid"]), ha="center", va="center", fontsize=9, color=INK)
            if r["classical"] > 0:
                ax.text(r["hybrid"] + r["classical"] / 2, i, int(r["classical"]), ha="center",
                        va="center", fontsize=9, color=INK)
        style_axes(ax)
        ax.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
        ax.set_xlabel("Number of scanned hosts", color=INK2, fontsize=10)
        ax.set_title("Key exchange negotiated by category", loc="left", color=INK, fontsize=12, pad=12)
        leg = ax.legend(frameon=False, loc="lower right", fontsize=9)
        for t in leg.get_texts():
            t.set_color(INK)
        ax.grid(axis="x", color=GRID, linewidth=1)
        ax.set_axisbelow(True)
        fig.text(0.01, 0.01, f"n = {len(ok)} reachable hosts; client offered X25519MLKEM768 first, "
                 "classical groups as fallback.", fontsize=8, color=INK2)
        fig.tight_layout(rect=(0, 0.03, 1, 1))
        fig.savefig(os.path.join(out, "kex_adoption.png"), dpi=200, facecolor=SURFACE)
        plt.close(fig)
        saved += ["summary_kex.csv", "kex_adoption.png"]

    print("\nSaved:", ", ".join(saved))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/results.csv")
