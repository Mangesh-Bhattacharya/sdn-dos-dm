#!/usr/bin/env python3
"""Compute detection time, mitigation time, false positives from controller CSVs.
usage: analyze.py <results_dir>"""
import sys, os
import pandas as pd

d = sys.argv[1]
ev = pd.read_csv(os.path.join(d, "events.csv"))
sm = pd.read_csv(os.path.join(d, "samples.csv"))
att_file = os.path.join(d, "attack_start.txt")
print(f"events: {len(ev)}  samples: {len(sm)}")
det = ev[ev.event == "detected"]
drop = ev[ev.event == "drop_sent"]
conf = ev[ev.event == "drop_confirmed"]
thr = sm.threshold.dropna()
if len(thr):
    print(f"threshold T = {thr.iloc[-1]:.1f} pps")
if os.path.exists(att_file):
    # attack_start is wall clock; controller t is relative to controller start.
    # Use first sample time with pps > T as the attack onset proxy.
    T = thr.iloc[-1] if len(thr) else 50
    onset = sm[sm.pps > T].groupby("src").t.min()
    for _, r in det.iterrows():
        src = r.src
        if src in onset:
            print(f"{src}: onset {onset[src]:.1f}s detected {r.t:.1f}s  detection_time {r.t - onset[src]:.1f}s")
for _, r in conf.iterrows():
    print(f"{r.src}: {r.detail}")
fp = drop[drop.src.isin(["10.0.0.1", "10.0.0.4"])]
print("false positives (drop rules installed on legit hosts):", len(fp))
try:
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(8, 4))
    for src, g in sm.groupby("src"):
        ax.plot(g.t, g.pps, label=src)
    if len(thr):
        ax.axhline(thr.iloc[-1], ls="--", c="k", label="threshold")
    for _, r in drop.iterrows():
        ax.axvline(r.t, c="r", alpha=.4)
    ax.set_xlabel("time (s)"); ax.set_ylabel("packets/s per source"); ax.legend()
    fig.savefig(os.path.join(d, "pps.png"), dpi=150, bbox_inches="tight")
    print("plot:", os.path.join(d, "pps.png"))
except Exception as e:
    print("plot skipped:", e)
