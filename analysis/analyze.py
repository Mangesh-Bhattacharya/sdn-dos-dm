#!/usr/bin/env python3
"""Per-run results: detection time, time to confirmed drop, false blocks, client loss.

usage: analyze.py <results_dir>      (writes summary.json and pps.png in that directory)

Definitions (use the same ones in the report):
  attack_t        attack_start.txt (wall clock) minus the controller's start epoch
                  logged in events.csv, so both are on the controller's clock.
  detection time  first drop_sent for an attacker minus attack_t.
  barrier delay   drop_sent to drop_confirmed (barrier reply), in ms.
  false block     drop_sent for a source that was not an attacker in this run (from
                  attackers.json; older runs fall back to the protected list).
  client loss     packet loss reported by each client's ping output.
  port block      spoofed-source defence: port_drop_sent for an ingress port whose
                  Packet-In rate stayed above its threshold. Detection time is measured
                  the same way; it is a false block if no attacker is on that port
                  (switch_port in attackers.json).
  pcap check      from target.pcap (tcpdump on the switch port facing the target,
                  outside the controller): packets from each attacker that reached
                  the target before, and after, its drop rule was confirmed. A working
                  drop rule gives 0 (or only packets already in flight) after.
"""
import json, os, re, shutil, subprocess, sys
import pandas as pd
import yaml


def load_run(d):
    ev = pd.read_csv(os.path.join(d, "events.csv"))
    sm = pd.read_csv(os.path.join(d, "samples.csv"))
    cfg = {}
    p = os.path.join(d, "run_config.yaml")
    if os.path.exists(p):
        cfg = yaml.safe_load(open(p)) or {}
    return ev, sm, cfg


def epoch_of(ev):
    row = ev[ev.event == "controller_start"]
    if len(row):
        m = re.search(r"epoch=([0-9.]+)", str(row.iloc[0].detail))
        if m:
            return float(m.group(1))
    return None


def ping_loss(d):
    out = {}
    for f in sorted(os.listdir(d)):
        m = re.match(r"(h\d+)_ping\.txt$", f)
        if not m:
            continue
        txt = open(os.path.join(d, f)).read()
        l = re.search(r"([0-9.]+)% packet loss", txt)
        r = re.search(r"= ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+) ms", txt)
        out[m.group(1)] = {"loss_pct": float(l.group(1)) if l else None,
                           "rtt_avg_ms": float(r.group(2)) if r else None,
                           "rtt_max_ms": float(r.group(3)) if r else None}
    return out


def pcap_check(d, t_epoch, conf, plan, target):
    """Ground truth from target.pcap; independent of the controller's own logs."""
    pcap = os.path.join(d, "target.pcap")
    if not (os.path.exists(pcap) and shutil.which("tcpdump") and t_epoch is not None):
        return {}
    out = {}
    for ip in plan:
        c = conf[conf.src == ip]
        if not len(c):
            continue
        t_conf = t_epoch + float(c.iloc[0].t)          # wall clock of the barrier reply
        p = subprocess.run(["tcpdump", "-nn", "-tt", "-r", pcap, f"src host {ip} and dst host {target}"],
                           capture_output=True, text=True)
        ts = [float(line.split()[0]) for line in p.stdout.splitlines() if line[:1].isdigit()]
        after = [t for t in ts if t > t_conf]
        # allow 0.5 s for packets already queued in the 10 Mbit/s link when the rule landed
        out[ip] = {"pkts_to_target_before_drop": len(ts) - len(after),
                   "pkts_to_target_after_drop": len(after),
                   "pkts_after_drop_excl_inflight_0.5s": len([t for t in after if t > t_conf + 0.5])}
    return out


def pcap_spoof_check(d, t_epoch, ev, known_ips, target):
    """Spoofed run: packets to the target from addresses that are not lab hosts."""
    pcap = os.path.join(d, "target.pcap")
    pc = ev[ev.event == "port_drop_confirmed"]
    if not (os.path.exists(pcap) and shutil.which("tcpdump") and t_epoch is not None and len(pc)):
        return {}
    t_conf = t_epoch + float(pc.t.min())
    flt = f"dst host {target} and not (" + " or ".join(f"src host {ip}" for ip in known_ips) + ")"
    p = subprocess.run(["tcpdump", "-nn", "-tt", "-r", pcap, flt], capture_output=True, text=True)
    ts = [float(line.split()[0]) for line in p.stdout.splitlines() if line[:1].isdigit()]
    after = [t for t in ts if t > t_conf]
    return {"spoofed_pkts_to_target_before_port_drop": len(ts) - len(after),
            "spoofed_pkts_to_target_after_port_drop": len(after),
            "after_excl_inflight_0.5s": len([t for t in after if t > t_conf + 0.5])}


def plan_of(d):
    pj = os.path.join(d, "attackers.json")
    return json.load(open(pj)).get("attackers", []) if os.path.exists(pj) else []


def summarize(d):
    ev, sm, cfg = load_run(d)
    protected = set(cfg.get("protected", ["10.0.0.1", "10.0.0.4"]))
    plan = {}
    pj = os.path.join(d, "attackers.json")
    has_plan = os.path.exists(pj)        # a scripted run: its attacker list is the ground truth,
    if has_plan:                         # even when it is empty (baseline: every block is false)
        plan = {a["ip"]: a for a in json.load(open(pj))["attackers"]}
    drops = ev[ev.event == "drop_sent"]
    conf = ev[ev.event == "drop_confirmed"]
    thr = sm.threshold.dropna()
    t_epoch = epoch_of(ev)
    att = os.path.join(d, "attack_start.txt")
    attack_t = None
    if t_epoch is not None and os.path.exists(att):
        attack_t = float(open(att).read().strip()) - t_epoch
    method = "attack_start.txt minus controller epoch"
    if attack_t is None and len(drops) and len(thr):
        # Older runs have no controller_start row. Approximate the onset as the first
        # sample of a non-protected source above T. State this in the report if used.
        cand = sm[(sm.pps > float(thr.iloc[-1])) & (~sm.src.isin(protected))]
        if len(cand):
            attack_t = float(cand.t.min())
            method = "APPROXIMATE: first sample above T (no controller_start row)"
    res = {"run": os.path.basename(os.path.normpath(d)), "attack_t_method": method,
           "threshold_pps": float(thr.iloc[-1]) if len(thr) else None,
           "attack_t_s": attack_t, "blocked": {}, "false_blocks": 0, "attackers": list(plan),
           "client_ping": ping_loss(d)}
    for _, r in drops.iterrows():
        entry = {"drop_sent_t_s": float(r.t)}
        if attack_t is not None:
            onset = attack_t + float(plan.get(r.src, {}).get("start_offset_s", 0))
            entry["detection_time_s"] = round(float(r.t) - onset, 2)
        c = conf[conf.src == r.src]
        if len(c):
            m = re.search(r"barrier_ms=([0-9.]+)", str(c.iloc[0].detail))
            if m:
                entry["barrier_ms"] = float(m.group(1))
        res["blocked"][r.src] = entry
        legit = (r.src not in plan) if has_plan else (r.src in protected)
        if legit:
            res["false_blocks"] += 1
    target, spoofed = None, False
    if os.path.exists(pj):
        meta = json.load(open(pj))
        target, spoofed = meta.get("target"), meta.get("spoofed_sources", False)
    # spoofed-source defence: port blocks
    port_of = {f"1:{a['switch_port']}": ip for ip, a in plan.items() if "switch_port" in a}
    res["port_blocks"] = {}
    pconf = ev[ev.event == "port_drop_confirmed"]
    for _, r in ev[ev.event == "port_drop_sent"].iterrows():
        entry = {"drop_sent_t_s": float(r.t), "attacker_on_port": port_of.get(r.src)}
        if attack_t is not None and r.src in port_of:
            onset = attack_t + float(plan[port_of[r.src]].get("start_offset_s", 0))
            entry["detection_time_s"] = round(float(r.t) - onset, 2)
        c = pconf[pconf.src == r.src]
        if len(c):
            m = re.search(r"barrier_ms=([0-9.]+)", str(c.iloc[0].detail))
            if m:
                entry["barrier_ms"] = float(m.group(1))
        res["port_blocks"][r.src] = entry
        if has_plan and r.src not in port_of:
            res["false_blocks"] += 1
    target = target or next(iter(protected), "10.0.0.4")
    res["pcap_check"] = {} if spoofed else pcap_check(d, t_epoch, conf, plan, target)
    if spoofed:
        lab = [f"10.0.0.{i}" for i in range(1, 7)]
        res["pcap_spoof_check"] = pcap_spoof_check(d, t_epoch, ev, lab, target)
    return res, sm, drops


def main():
    d = sys.argv[1]
    res, sm, drops = summarize(d)
    print(f"run: {res['run']}")
    if not res["attackers"] and os.path.exists(os.path.join(d, "attackers.json")):
        print(f"threshold T = {res['threshold_pps']} pps; no attackers in this run (false-positive check)")
    else:
        print(f"threshold T = {res['threshold_pps']} pps; attack started at t = {res['attack_t_s']} s ({res['attack_t_method']})")
    for src, e in res["blocked"].items():
        print(f"{src}: detection {e.get('detection_time_s')} s, barrier {e.get('barrier_ms')} ms")
    for port, e in res.get("port_blocks", {}).items():
        print(f"port {port} (attacker {e.get('attacker_on_port')}): port block, detection "
              f"{e.get('detection_time_s')} s, barrier {e.get('barrier_ms')} ms")
    if not res["blocked"] and not res.get("port_blocks"):
        print("no drop rules installed")
    names = {a.get("name") for a in plan_of(d)}
    for h, p in res["client_ping"].items():
        note = " (this host was an attacker in this run, so it was blocked)" if h in names else ""
        print(f"{h} ping: loss {p['loss_pct']}%, avg rtt {p['rtt_avg_ms']} ms, max {p['rtt_max_ms']} ms{note}")
    print("false blocks (drop rules on hosts that were not attacking):", res["false_blocks"])
    sc = res.get("pcap_spoof_check")
    if sc:
        print(f"pcap spoofed -> target: {sc['spoofed_pkts_to_target_before_port_drop']} pkts before port "
              f"drop, {sc['spoofed_pkts_to_target_after_port_drop']} after "
              f"({sc['after_excl_inflight_0.5s']} excluding 0.5 s in flight)")
    for ip, p in res.get("pcap_check", {}).items():
        print(f"pcap {ip} -> target: {p['pkts_to_target_before_drop']} pkts before drop, "
              f"{p['pkts_to_target_after_drop']} after ({p['pkts_after_drop_excl_inflight_0.5s']} "
              "excluding 0.5 s in flight)")
    json.dump(res, open(os.path.join(d, "summary.json"), "w"), indent=2)
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(8, 4))
        # A spoofed flood creates thousands of one-packet sources; plot the 6 busiest
        # sources by name and fold the rest into one line so the legend stays readable.
        top = sm.groupby("src").pps.max().nlargest(6).index
        for src, g in sm[sm.src.isin(top)].groupby("src"):
            ax.plot(g.t, g.pps, label=src)
        rest = sm[~sm.src.isin(top)]
        if len(rest):
            agg = rest.groupby(rest.t.round()).pps.sum()
            ax.plot(agg.index, agg.values, c="grey", alpha=.6,
                    label=f"{rest.src.nunique()} other sources (sum)")
        if res["threshold_pps"]:
            ax.axhline(res["threshold_pps"], ls="--", c="k", label="threshold T")
        if res["attack_t_s"] is not None and (res["attackers"] or not os.path.exists(os.path.join(d, "attackers.json"))):
            ax.axvline(res["attack_t_s"], c="g", ls=":", label="attack start")
        for _, r in drops.iterrows():
            ax.axvline(r.t, c="r", alpha=.4)
        for e in res.get("port_blocks", {}).values():
            ax.axvline(e["drop_sent_t_s"], c="m", ls="--", alpha=.7, label="port block")
        ax.set_yscale("symlog"); ax.set_ylim(bottom=0); ax.set_xlabel("time (s)"); ax.set_ylabel("packets/s per source")
        ax.legend(fontsize=7)
        fig.savefig(os.path.join(d, "pps.png"), dpi=150, bbox_inches="tight")
        print("plot:", os.path.join(d, "pps.png"))
    except Exception as e:
        print("plot skipped:", e)


if __name__ == "__main__":
    main()
