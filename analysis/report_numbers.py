#!/usr/bin/env python3
"""Calculations for the report: threshold derivation and repeat-run statistics.

  python3 analysis/report_numbers.py threshold results/<baseline run>
  python3 analysis/report_numbers.py repeats results/*_A_single      (5 runs of one scenario)

These print the numbers and the formulas behind them. Interpreting them, and writing
them up, is your own work.
"""
import json, math, os, statistics, sys
import pandas as pd
import yaml


def threshold(d):
    sm = pd.read_csv(os.path.join(d, "samples.csv"))
    # the run's own parameters (run_demo.sh writes run_config.yaml); design defaults otherwise
    cfg = {"baseline_s": 30, "sigma_mult": 3.0, "floor_pps": 200}
    p = os.path.join(d, "run_config.yaml")
    if os.path.exists(p):
        cfg.update({k: v for k, v in (yaml.safe_load(open(p)) or {}).items() if k in cfg})
    base_s, mult, floor = cfg["baseline_s"], cfg["sigma_mult"], cfg["floor_pps"]
    # baseline window: per-source PPS samples from the first baseline_s seconds after the
    # first sample (all clients together, as the detector does). The first row of each
    # source is its first counter reading, not a rate (logged as 0), so it is left out,
    # as the detector leaves it out.
    t0 = sm.t.min()
    rates = sm[sm.duplicated("src", keep="first")]
    base = rates[(rates.t - t0) <= base_s].pps
    n = len(base); mean = base.mean() if n else 0.0; sigma = base.std(ddof=0) if n else 0.0
    print(f"baseline window {base_s} s, samples n = {n}")
    print(f"mean = sum(x)/n = {mean:.3f} pps")
    print(f"sigma = sqrt(sum((x-mean)^2)/n) = {sigma:.3f} pps")
    print(f"mean + {mult:g}*sigma = {mean + mult * sigma:.3f} pps")
    print(f"T = max(mean + {mult:g}*sigma, floor {floor:g}) =", round(max(mean + mult * sigma, floor), 3), "pps")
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
