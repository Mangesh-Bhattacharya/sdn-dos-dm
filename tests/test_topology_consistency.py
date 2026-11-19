"""Fails if host IPs drift from the design (figure: h1..h4 = 10.0.0.1..4 /24)."""
import os, re, sys, yaml
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "topology"))
from build_topology import load, DESIGN_HOSTS


def test_topology_matches_design():
    cfg = load(os.path.join(ROOT, "topology", "topic7.yaml"))
    assert {h["name"]: h["ip"].split("/")[0] for h in cfg["hosts"]} == DESIGN_HOSTS
    assert cfg["links"]["bw_mbps"] == 10 and cfg["switch"]["protocols"] == "OpenFlow13"


def test_protected_hosts_are_client_and_target():
    c = yaml.safe_load(open(os.path.join(ROOT, "config", "dos_guard.yaml")))
    assert c["protected"] == [DESIGN_HOSTS["h1"], DESIGN_HOSTS["h4"]]


def test_no_stray_host_ips_in_code():
    allowed = set(DESIGN_HOSTS.values()) | {"10.0.0.0"}
    for d in ("controller", "scripts", "analysis", "topology"):
        for f in os.listdir(os.path.join(ROOT, d)):
            if f.endswith((".py", ".sh", ".yaml")):
                txt = open(os.path.join(ROOT, d, f)).read()
                for ip in re.findall(r"\b10\.0\.0\.\d+\b", txt):
                    assert ip in allowed, (f, ip)
