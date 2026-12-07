import os, random, shutil, subprocess, sys, time, json

_HERE = os.path.dirname(os.path.abspath(globals().get("__file__", "scripts/scenario.py")))
_ROOT = os.path.abspath(os.path.join(_HERE, ".."))
sys.path.insert(0, os.path.join(_ROOT, "topology"))
from build_topology import load, hosts_by_role  # noqa: E402

SCEN = os.environ.get("SCEN", "single")
BASE = int(os.environ.get("BASE_S", "35"))
ATK = int(os.environ.get("ATK_S", "40"))
OUT = os.environ.get("OUT", "results")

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

    how_many = {"baseline": 0, "single": 1, "dual": 2, "mixed": 2, "triple": len(attackers),
                "spoof": 1}
    spoof = SCEN == "spoof" or os.environ.get("SPOOF", "0") == "1"
    spec = os.environ.get("ATTACKERS", "").strip()
    if SCEN == "custom":
        if not spec or spec == "random":
            raise SystemExit("scenario custom needs ATTACKERS=h3,h2 (a list of host names)")
        how_many["custom"] = len(spec.split(","))
    if SCEN not in how_many:
        raise SystemExit(f"unknown scenario {SCEN!r}, expected one of {sorted(how_many)}")
    n = how_many[SCEN]
    pool = [h for h in net.hosts if h.name != target.name]   # any host except the target
    seed = None
    if n == 0:
        firing = []
    elif spec == "random":
        seed = int(os.environ.get("SEED", int(time.time())))
        firing = random.Random(seed).sample(pool, n)
    elif spec:
        names = [x.strip() for x in spec.split(",")]
        bad = [x for x in names if x not in [h.name for h in pool]]
        if bad or len(set(names)) != len(names) or len(names) != n:
            raise SystemExit(f"ATTACKERS={spec!r} must be {n} distinct hosts from "
                             f"{[h.name for h in pool]} (the target {target.name} cannot attack)")
        firing = [net.get(x) for x in names]
    else:
        firing = attackers[:n]
        if len(firing) < n:
            raise SystemExit(f"scenario {SCEN} needs {n} attackers, "
                             f"profile {CFG['profile']} has {len(attackers)}")
    stagger = float(os.environ.get("STAGGER_S", "0"))
    legit = [c for c in clients if c not in firing]

    # Independent ground truth: capture on the switch port facing the target.
    sw = net.get(CFG["switch"]["name"])
    cap = None
    if shutil.which("tcpdump"):
        port = target.connectionsTo(sw)[0][1].name
        cap = subprocess.Popen(["tcpdump", "-n", "-U", "-i", port, "-s", "96", "-w", f"{OUT}/target.pcap"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)

    t_attack = time.time()
    open(f"{OUT}/attack_start.txt", "w").write(str(t_attack))
    # the switch port each attacker is plugged into, so analysis can check port blocks
    plan = [{"name": a.name, "ip": a.IP(), "start_offset_s": round(i * stagger, 1),
             "switch_port": sw.ports[a.connectionsTo(sw)[0][1]]}
            for i, a in enumerate(firing)]
    json.dump({"scenario": SCEN, "target": TGT, "seed": seed, "stagger_s": stagger,
               "spoofed_sources": spoof, "attackers": plan},
              open(f"{OUT}/attackers.json", "w"), indent=2)
    print(f"[{SCEN}] attackers in order {[p['name'] for p in plan]} seed={seed} stagger={stagger}s")
    for i, a in enumerate(firing):
        if i and stagger:
            time.sleep(stagger)
        rand = " --rand-source" if spoof else ""
        print(f"[{SCEN}] {a.name} ({a.IP()}) floods {TGT}{' with spoofed random sources' if spoof else ''}")
        a.cmd(f"timeout {ATK} hping3 -S -p 80 --flood{rand} {TGT} >/dev/null 2>&1 &")

    if SCEN == "mixed":
        if legit:
            # a light UDP stream (about 35 pps) stays below T; a TCP iperf at 10 Mbit/s is
            # about 900 pps and would be blocked like any other source over T (see limits)
            print(legit[0].cmd(f"iperf -c {TGT} -u -b 400k -t {ATK} -i 5"))
        else:
            print(f"[{SCEN}] no legitimate client left to run iperf")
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
    if cap:
        cap.terminate()
        cap.wait(timeout=5)
    print(net.get(CFG["switch"]["name"]).cmd(
        f"ovs-ofctl -O OpenFlow13 dump-flows {CFG['switch']['name']}"))
