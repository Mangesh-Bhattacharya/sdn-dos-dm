"""Scenario runner executed inside Mininet (see run_demo.sh).

The attacker, client and target hosts are read from the topology file's role
fields, so the same script runs on topology A (two attackers) and topology B
(three attackers, two clients) without any host name hard-coded here.

Env: SCEN, BASE_S (default 35), ATK_S (default 40), OUT, TOPO
Scenarios:
  baseline  : clients -> target only, no attack (test 3, design T-01)
  single    : first attacker floods the target
  dual      : first two attackers flood the target (design T-04)
  triple    : every attacker in the topology floods at once (test 8, topology B)
  mixed     : dual flood with a client iperf running through it (collateral damage)
"""
import os, sys, time

# This file is exec'd by build_topology.py, so __file__ may be absent; the repo
# root is one level up from this script either way.
_HERE = os.path.dirname(os.path.abspath(globals().get("__file__", "scripts/scenario.py")))
_ROOT = os.path.abspath(os.path.join(_HERE, ".."))
sys.path.insert(0, os.path.join(_ROOT, "topology"))
from build_topology import load, hosts_by_role  # noqa: E402

SCEN = os.environ.get("SCEN", "single")
BASE = int(os.environ.get("BASE_S", "35"))
ATK = int(os.environ.get("ATK_S", "40"))
OUT = os.environ.get("OUT", "results")

# build_topology puts the parsed topology in this namespace; fall back to the
# file so the script can also be run against a network built another way.
CFG = globals().get("TOPOLOGY") or load(
    os.environ.get("TOPO", os.path.join(_ROOT, "topology", "topic7.yaml")))


def run(net):
    attackers = [net.get(n) for n in hosts_by_role(CFG, "attacker")]
    clients = [net.get(n) for n in hosts_by_role(CFG, "client")]
    target = net.get(hosts_by_role(CFG, "target")[0])
    TGT = target.IP()
    os.makedirs(OUT, exist_ok=True)
    print(f"[{SCEN}] profile {CFG['profile']}: attackers "
          f"{[a.name for a in attackers]}, clients {[c.name for c in clients]}, target {target.name}")
    net.pingAll()

    target.cmd("iperf -s -u -D >/dev/null 2>&1; iperf -s -D >/dev/null 2>&1")
    target.cmd("python3 -m http.server 80 >/dev/null 2>&1 &")

    # light legitimate traffic from every client for the whole run
    count = int((BASE + ATK + 25) / 0.2)
    for c in clients:
        c.cmd(f"ping -i 0.2 -c {count} {TGT} > {OUT}/{c.name}_ping.txt 2>&1 &")

    print(f"[{SCEN}] baseline {BASE}s")
    time.sleep(BASE)

    t_attack = time.time()
    open(f"{OUT}/attack_start.txt", "w").write(str(t_attack))
    how_many = {"baseline": 0, "single": 1, "dual": 2, "mixed": 2, "triple": len(attackers)}
    if SCEN not in how_many:
        raise SystemExit(f"unknown scenario {SCEN!r}, expected one of {sorted(how_many)}")
    firing = attackers[:how_many[SCEN]]
    if len(firing) < how_many[SCEN]:
        raise SystemExit(f"scenario {SCEN} needs {how_many[SCEN]} attackers, "
                         f"profile {CFG['profile']} has {len(attackers)}")
    for a in firing:
        print(f"[{SCEN}] {a.name} ({a.IP()}) floods {TGT}")
        a.cmd(f"timeout {ATK} hping3 -S -p 80 --flood {TGT} >/dev/null 2>&1 &")

    if SCEN == "mixed":
        print(clients[0].cmd(f"iperf -c {TGT} -t {ATK} -i 5"))
        time.sleep(3)
    else:
        time.sleep(ATK + 3)

    print(f"[{SCEN}] attack window done, recovery 20s")
    time.sleep(20)
    # ping was started with a count longer than the run, so stop it with SIGINT:
    # that makes ping print its loss and rtt summary, which analyze.py reads.
    for c in clients:
        c.cmd("pkill -INT -f 'ping -i 0.2'")
    time.sleep(1.5)
    target.cmd("pkill iperf; pkill -f http.server")
    print(net.get(CFG["switch"]["name"]).cmd(
        f"ovs-ofctl -O OpenFlow13 dump-flows {CFG['switch']['name']}"))
