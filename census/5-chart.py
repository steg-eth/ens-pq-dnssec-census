#!/usr/bin/env python3
"""census/5-chart.py: bar chart of current-suffix-list TLDs by DNSSEC signing algorithm.

Usage: python3 census/5-chart.py <results dir>     (reads tld-algorithm-buckets.csv, writes tlds-by-algorithm.png)
Needs: matplotlib (pip install matplotlib).
"""
import csv, os, sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RES = sys.argv[1]
rows = [(r["bucket"], int(r["tlds"])) for r in csv.DictReader(open(os.path.join(RES, "tld-algorithm-buckets.csv")))]
rows.sort(key=lambda r: r[1])
total = sum(n for _, n in rows)
fig, ax = plt.subplots(figsize=(9, 4.8), dpi=150)
bars = ax.barh([b for b, _ in rows], [n for _, n in rows], color="#4a6fa5")
for bar, (_, n) in zip(bars, rows):
    ax.text(bar.get_width() + total * 0.005, bar.get_y() + bar.get_height() / 2, f"{n:,}", va="center", fontsize=9)
ax.set_xlabel("TLDs")
ax.set_title(f"TLDs on ENS's current public suffix list by DNSSEC signing algorithm (n = {total:,})", fontsize=11)
ax.spines[["top", "right"]].set_visible(False)
ax.set_xlim(0, max(n for _, n in rows) * 1.1)
fig.tight_layout()
fig.savefig(os.path.join(RES, "tlds-by-algorithm.png"))
print("wrote", os.path.join(RES, "tlds-by-algorithm.png"))
