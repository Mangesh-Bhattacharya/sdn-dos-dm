#!/usr/bin/env python3
"""Build the Topic 7 Mininet topology from topology/topic7.yaml.

  sudo python3 topology/build_topology.py --validate     (no Mininet needed)
  sudo python3 topology/build_topology.py                (CLI)
  sudo python3 topology/build_topology.py --script scripts/scenario.py
"""
import argparse, os, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def load(path):
    with open(path) as f:
        cfg = yaml.safe_load(f)
    names = [h["name"] for h in cfg["hosts"]]
    ips = [h["ip"] for h in cfg["hosts"]]
    if len(set(names)) != len(names) or len(set(ips)) != len(ips):
        raise ValueError("duplicate host name or IP")
    if len(names) != 4:
        raise ValueError("design requires exactly 4 hosts")
    return cfg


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
                      ip=os.environ.get("CONTROLLER_IP", cfg["controller"]["ip"]), port=cfg["controller"]["port"])
    s1 = net.addSwitch(cfg["switch"]["name"], protocols=cfg["switch"]["protocols"], datapath=dp)
    for h in cfg["hosts"]:
        host = net.addHost(h["name"], ip=h["ip"])
        net.addLink(host, s1, bw=cfg["links"]["bw_mbps"], delay=cfg["links"]["delay"])
    return net


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(HERE, "topic7.yaml"))
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--datapath", choices=["kernel", "user"])
    ap.add_argument("--script", help="python file defining run(net) executed instead of the CLI")
    a = ap.parse_args()
    cfg = load(a.config)
    if a.validate:
        print("OK:", len(cfg["hosts"]), "hosts, 1 switch, links", cfg["links"])
        return
    net = build(cfg, a.datapath)
    net.start()
    try:
        if a.script:
            ns = {}
            exec(open(a.script).read(), ns)
            ns["run"](net)
        else:
            from mininet.cli import CLI
            CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    sys.exit(main())
