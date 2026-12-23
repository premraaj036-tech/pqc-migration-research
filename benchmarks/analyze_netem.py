#!/usr/bin/env python3
"""Turn data/cert_chain_results.csv and data/netem_results.csv into paper tables (markdown) and one figure.
Run:  python benchmarks/analyze_netem.py data/cert_chain_results.csv data/netem_results.csv
Needs pandas + matplotlib."""
import os, sys
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

chain_csv, net_csv = sys.argv[1], sys.argv[2]
out = os.path.dirname(net_csv) or "."
ch = pd.read_csv(chain_csv); nt = pd.read_csv(net_csv)
SIGS = ["ECDSA-P256", "RSA-2048", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
BLUE, ORANGE, INK, GRID, SURF = "#257de0", "#f47230", "#1f2328", "#e3e6ea", "#ffffff"

# ---- Table 1: bytes -------------------------------------------------------
t1 = ch[ch.kex == "X25519"].set_index("signature").loc[SIGS]
h = ch[ch.kex == "X25519MLKEM768"].set_index("signature").loc[SIGS]
tab1 = pd.DataFrame({"Chain sent (B)": t1.chain_sent_B, "Server->client, X25519 (B)": t1.server_to_client_B,
                     "Server->client, hybrid (B)": h.server_to_client_B,
                     "Over ~14.6 KB initial window (X25519)": t1.server_to_client_B > 14600})
tab1["Chain vs ECDSA"] = (t1.chain_sent_B / t1.chain_sent_B["ECDSA-P256"]).round(1).astype(str) + "x"
# ---- Table 2: time --------------------------------------------------------
def pivot(rtt, loss, col):
    d = nt[(nt.rtt_ms == rtt) & (nt.loss_pct == loss)].pivot(index="signature", columns="kex", values=col).loc[SIGS]
    return d
rows = []
for rtt in sorted(nt.rtt_ms.unique()):
    for loss in sorted(nt.loss_pct.unique()):
        m, p = pivot(rtt, loss, "median_ms"), pivot(rtt, loss, "p90_ms")
        for s in SIGS:
            rows.append({"RTT ms": rtt, "loss %": loss, "signature": s, "X25519 median": m.loc[s, "X25519"],
                         "hybrid median": m.loc[s, "X25519MLKEM768"], "X25519 p90": p.loc[s, "X25519"],
                         "hybrid p90": p.loc[s, "X25519MLKEM768"]})
tab2 = pd.DataFrame(rows)
with open(os.path.join(out, "paper_tables.md"), "w") as f:
    f.write("### Table 1. Certificate chain and server flight size\n\n" + tab1.to_markdown() + "\n\n")
    f.write("### Table 2. Handshake time (ms) under delay and loss\n\n" + tab2.to_markdown(index=False) + "\n")
print(tab1.to_string()); print(); print(tab2[tab2["loss %"] == 0].to_string(index=False))

# ---- Figure: two panels ---------------------------------------------------
plt.rcParams.update({"font.size": 10, "axes.edgecolor": INK, "text.color": INK, "axes.labelcolor": INK,
                     "xtick.color": INK, "ytick.color": INK})
fig, axes = plt.subplots(1, 2, figsize=(11, 4.4), facecolor=SURF, sharey=False)
def panel(ax, rtt, loss, col, title):
    d = pivot(rtt, loss, col); x = range(len(SIGS)); w = 0.38
    top = max(d.max()) * 1.28; ax.set_ylim(0, top)
    b1 = ax.bar([i - w / 2 for i in x], d["X25519"], w - 0.04, color=BLUE, label="X25519 (classical)")
    b2 = ax.bar([i + w / 2 for i in x], d["X25519MLKEM768"], w - 0.04, color=ORANGE, label="X25519MLKEM768 (hybrid PQ)")
    for bars in (b1, b2):
        for b in bars: ax.text(b.get_x() + b.get_width() / 2, b.get_height() + top * 0.012, f"{b.get_height():.0f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(list(x)); ax.set_xticklabels(SIGS, rotation=15); ax.set_title(title, loc="left", fontsize=10.5)
    ax.set_ylabel("ms"); ax.set_facecolor(SURF); ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.grid(axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
rtt = 50
panel(axes[0], rtt, 0, "median_ms", f"Median handshake time, RTT {rtt} ms, no loss")
panel(axes[1], rtt, 3, "p90_ms", f"90th percentile, RTT {rtt} ms, 3% loss")
axes[0].legend(frameon=False, loc="upper left")
fig.tight_layout(); fig.savefig(os.path.join(out, "handshake_time.png"), dpi=160, facecolor=SURF)
print("\nSaved paper_tables.md, handshake_time.png in", out)
