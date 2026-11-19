"""Scenario runner executed inside Mininet (see run_demo.sh).

Env: SCEN = T01..; BASE_S (default 35); ATK_S (attack seconds, default 40)
Scenarios implemented here:
  baseline  : h1 -> h4 ping + iperf only (T-01 style baseline)
  single    : h2 floods h4 (SYN flood, hping3)
  dual      : h2 and h3 flood h4 (DDoS)
  mixed     : h1 legit iperf during dual flood (collateral damage check)
"""
import os, time

SCEN = os.environ.get("SCEN", "single")
BASE = int(os.environ.get("BASE_S", "35"))
ATK = int(os.environ.get("ATK_S", "40"))
OUT = os.environ.get("OUT", "results")


def run(net):
    h1, h2, h3, h4 = [net.get(n) for n in ("h1", "h2", "h3", "h4")]
    TGT = h4.IP()
    os.makedirs(OUT, exist_ok=True)
    net.pingAll()
    h4.cmd("iperf -s -u -D >/dev/null 2>&1; iperf -s -D >/dev/null 2>&1")
    h4.cmd("python3 -m http.server 80 >/dev/null 2>&1 &")
    # light legitimate traffic from h1 during the baseline window
    h1.cmd(f"ping -i 0.2 -c {int((BASE + ATK + 25) / 0.2)} {TGT} > {OUT}/h1_ping.txt 2>&1 &")
    print(f"[{SCEN}] baseline {BASE}s")
    time.sleep(BASE)
    t_attack = time.time()
    open(f"{OUT}/attack_start.txt", "w").write(str(t_attack))
    attackers = {"single": [h2], "dual": [h2, h3], "mixed": [h2, h3]}.get(SCEN, [])
    for a in attackers:
        a.cmd(f"timeout {ATK} hping3 -S -p 80 --flood {TGT} >/dev/null 2>&1 &")
    if SCEN == "mixed":
        print(h1.cmd(f"iperf -c {TGT} -t {ATK} -i 5"))
    time.sleep(ATK + 3 if SCEN != "mixed" else 3)
    print(f"[{SCEN}] attack window done, recovery 20s")
    time.sleep(20)
    h4.cmd("pkill iperf; pkill -f http.server")
    print(net.get("s1").cmd("ovs-ofctl -O OpenFlow13 dump-flows s1"))
