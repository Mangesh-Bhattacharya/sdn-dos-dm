#!/usr/bin/env python3
"""Build a Topic 7 Mininet topology from a YAML file.

  python3 topology/build_topology.py --validate                   (no Mininet needed)
  sudo python3 topology/build_topology.py                          (Mininet CLI, topology A)
  sudo python3 topology/build_topology.py --config topology/topic7_b.yaml
  sudo python3 topology/build_topology.py --script scripts/scenario.py

Two profiles are allowed and nothing else:
  A  the design topology: 4 hosts, h1 client, h2+h3 attackers, h4 target.
  B  the scale-out topology for the three-attacker tests: adds h5 (attacker)
     and h6 (second client). h1..h4 keep the same addresses and roles as A so
     results from the two topologies stay comparable.

The loader refuses any file whose hosts drift from these tables, and the host
addresses are re-checked against Mininet after the network starts.
"""
import argparse, os, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))

# Source of truth: Topic 7 design, topology figure.
DESIGN_HOSTS = {"h1": "10.0.0.1", "h2": "10.0.0.2", "h3": "10.0.0.3", "h4": "10.0.0.4"}
# Topology B adds these two on top of the four above.
PROFILE_B_EXTRA = {"h5": "10.0.0.5", "h6": "10.0.0.6"}

PROFILES = {
    "A": DESIGN_HOSTS,
    "B": {**DESIGN_HOSTS, **PROFILE_B_EXTRA},
}
# Role of every host, per profile. Used by the scenario runner so no script has
# to hard-code which host attacks and which one is the server.
ROLES = {
    "A": {"h1": "client", "h2": "attacker", "h3": "attacker", "h4": "target"},
    "B": {"h1": "client", "h2": "attacker", "h3": "attacker", "h4": "target",
          "h5": "attacker", "h6": "client"},
}


def load(path):
    """Read a topology file and fail loudly if it does not match its profile."""
    with open(path) as f:
        cfg = yaml.safe_load(f)

    profile = str(cfg.get("profile", "A")).upper()
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}, expected one of {sorted(PROFILES)}")
    expected, expected_roles = PROFILES[profile], ROLES[profile]

    names = [h["name"] for h in cfg["hosts"]]
    ips = [h["ip"] for h in cfg["hosts"]]
    if len(set(names)) != len(names) or len(set(ips)) != len(ips):
        raise ValueError("duplicate host name or IP")
    if len(names) != len(expected):
        raise ValueError(f"profile {profile} requires exactly {len(expected)} hosts, got {len(names)}")

    got = {h["name"]: h["ip"].split("/")[0] for h in cfg["hosts"]}
    if got != expected:
        raise ValueError(f"host IPs differ from profile {profile}: {got} != {expected}")
    if any(not h["ip"].endswith("/24") for h in cfg["hosts"]):
        raise ValueError("all hosts must be on 10.0.0.0/24")

    got_roles = {h["name"]: h.get("role") for h in cfg["hosts"]}
    if got_roles != expected_roles:
        raise ValueError(f"host roles differ from profile {profile}: {got_roles} != {expected_roles}")
    if cfg["switch"]["protocols"] != "OpenFlow13":
        raise ValueError("the design requires OpenFlow 1.3")

    cfg["profile"] = profile
    return cfg


def hosts_by_role(cfg, role):
    """['h2', 'h3'] for role 'attacker'. Order follows the file."""
    return [h["name"] for h in cfg["hosts"] if h.get("role") == role]


def build(cfg, datapath=None):
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel("info")
    dp = datapath or cfg["switch"].get("datapath", "kernel")
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink, autoSetMacs=True,
                  waitConnected=False)
    net.addController("c0", controller=RemoteController,
                      ip=os.environ.get("CONTROLLER_IP", cfg["controller"]["ip"]),
                      port=cfg["controller"]["port"])
    s1 = net.addSwitch(cfg["switch"]["name"], protocols=cfg["switch"]["protocols"], datapath=dp)
    for h in cfg["hosts"]:
        host = net.addHost(h["name"], ip=h["ip"])
        net.addLink(host, s1, bw=cfg["links"]["bw_mbps"], delay=cfg["links"]["delay"])
    return net


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.environ.get("TOPO", os.path.join(HERE, "topic7.yaml")))
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--datapath", choices=["kernel", "user"])
    ap.add_argument("--script", help="python file defining run(net) executed instead of the CLI")
    a = ap.parse_args()
    cfg = load(a.config)
    if a.validate:
        print(f"OK: profile {cfg['profile']}, {len(cfg['hosts'])} hosts, 1 switch, "
              f"attackers {hosts_by_role(cfg, 'attacker')}, target {hosts_by_role(cfg, 'target')}, "
              f"links {cfg['links']}")
        return
    net = build(cfg, a.datapath)
    net.start()
    for h in cfg["hosts"]:
        actual = net.get(h["name"]).IP()
        if actual != h["ip"].split("/")[0]:
            net.stop()
            raise SystemExit(f"{h['name']} has {actual}, profile {cfg['profile']} requires {h['ip']}")
    print(f"IP check OK (profile {cfg['profile']}):",
          {h["name"]: net.get(h["name"]).IP() for h in cfg["hosts"]})
    try:
        if a.script:
            ns = {"TOPOLOGY": cfg}
            exec(open(a.script).read(), ns)
            ns["run"](net)
        else:
            from mininet.cli import CLI
            CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    sys.exit(main())
