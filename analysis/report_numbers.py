#!/usr/bin/env python3
"""Calculations for the report: threshold derivation and repeat-run statistics.

  python3 analysis/report_numbers.py threshold results/<baseline run>
  python3 analysis/report_numbers.py repeats results/*_A_single      (5 runs of one scenario)

These print the numbers and the formulas behind them. Interpreting them, and writing
them up, is your own work.
"""
import json, math, os, statistics, sys
import pandas as pd


def threshold(d):
    sm = pd.read_csv(os.path.join(d, "samples.csv"))
    ev = pd.read_csv(os.path.join(d, "events.csv"))
    # baseline window: per-source PPS samples from the first 30 s after the first sample
    # (all clients together, as the detector does)
    t0 = sm.t.min()
    base = sm[(sm.t - t0) <= 30].pps
    n = len(base); mean = base.mean(); sigma = base.std(ddof=0)
    print(f"samples in baseline window n = {n}")
    print(f"mean = sum(x)/n = {mean:.3f} pps")
    print(f"sigma = sqrt(sum((x-mean)^2)/n) = {sigma:.3f} pps")
    print(f"mean + 3*sigma = {mean + 3 * sigma:.3f} pps")
    print("T = max(mean + 3*sigma, floor 50) =", round(max(mean + 3 * sigma, 50.0), 3), "pps")
    logged = sm.threshold.dropna()
    if len(logged):
        print("threshold logged by the controller:", logged.iloc[-1])


def repeats(dirs):
    rows = []
    for d in dirs:
        p = os.path.join(d, "summary.json")
        if not os.path.exists(p):
            sys.exit(f"{p} missing: run analysis/analyze.py {d} first")
        rows.append(json.load(open(p)))
    det = [e["detection_time_s"] for r in rows for e in r["blocked"].values() if "detection_time_s" in e]
    bar = [e["barrier_ms"] for r in rows for e in r["blocked"].values() if "barrier_ms" in e]
    fb = [r["false_blocks"] for r in rows]

    def stat(name, xs, unit):
        if not xs:
            print(f"{name}: no data"); return
        sd = statistics.stdev(xs) if len(xs) > 1 else 0.0
        se = sd / math.sqrt(len(xs))
        print(f"{name}: n={len(xs)} mean={statistics.mean(xs):.2f} sd={sd:.2f} "
              f"min={min(xs):.2f} max={max(xs):.2f} 95%CI(+/-)={1.96 * se:.2f} {unit}")
    print(f"runs: {len(rows)}")
    stat("detection time", det, "s")
    stat("barrier delay", bar, "ms")
    print("false blocks per run:", fb, "total", sum(fb))
    print("formulas: mean = sum(x)/n ; sd = sqrt(sum((x-mean)^2)/(n-1)) ; CI = 1.96*sd/sqrt(n)")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("threshold", "repeats"):
        sys.exit(__doc__)
    threshold(sys.argv[2]) if sys.argv[1] == "threshold" else repeats(sys.argv[2:])
