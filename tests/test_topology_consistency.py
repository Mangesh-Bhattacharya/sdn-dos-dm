"""Fails if a topology file drifts from the profile it declares.

Profile A is the design figure (h1..h4 = 10.0.0.1..4 /24). Profile B is the
three-attacker scale-out topology, which must keep h1..h4 identical to A so the
two sets of results stay comparable.
"""
import os, re, sys, pytest, yaml
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "topology"))
from build_topology import load, hosts_by_role, DESIGN_HOSTS, PROFILES, ROLES

A = os.path.join(ROOT, "topology", "topic7.yaml")
B = os.path.join(ROOT, "topology", "topic7_b.yaml")


def test_topology_matches_design():
    cfg = load(A)
    assert {h["name"]: h["ip"].split("/")[0] for h in cfg["hosts"]} == DESIGN_HOSTS
    assert cfg["links"]["bw_mbps"] == 10 and cfg["switch"]["protocols"] == "OpenFlow13"
    assert cfg["profile"] == "A"


def test_topology_b_extends_a_without_moving_it():
    cfg = load(B)
    got = {h["name"]: h["ip"].split("/")[0] for h in cfg["hosts"]}
    assert cfg["profile"] == "B"
    # h1..h4 unchanged, so A and B results are comparable
    assert {k: got[k] for k in DESIGN_HOSTS} == DESIGN_HOSTS
    assert got == PROFILES["B"]
    assert cfg["links"]["bw_mbps"] == 10 and cfg["switch"]["protocols"] == "OpenFlow13"


def test_topology_b_has_three_attackers_and_two_clients():
    cfg = load(B)
    assert len(hosts_by_role(cfg, "attacker")) == 3   # workbook test 8
    assert len(hosts_by_role(cfg, "client")) == 2
    assert hosts_by_role(cfg, "target") == ["h4"]


def test_both_topologies_use_the_same_switch_and_target():
    a, b = load(A), load(B)
    assert a["switch"]["name"] == b["switch"]["name"]
    assert hosts_by_role(a, "target") == hosts_by_role(b, "target")


def test_loader_rejects_a_file_that_does_not_match_its_profile(tmp_path):
    cfg = yaml.safe_load(open(A))
    cfg["hosts"][0]["ip"] = "10.0.0.9/24"        # drifted client address
    p = tmp_path / "bad.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ValueError):
        load(str(p))


def test_loader_rejects_an_unknown_profile(tmp_path):
    cfg = yaml.safe_load(open(A))
    cfg["profile"] = "Z"
    p = tmp_path / "bad.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ValueError):
        load(str(p))


def test_protected_hosts_are_clients_and_target():
    a = yaml.safe_load(open(os.path.join(ROOT, "config", "dos_guard.yaml")))
    assert a["protected"] == [DESIGN_HOSTS["h1"], DESIGN_HOSTS["h4"]]
    b = yaml.safe_load(open(os.path.join(ROOT, "config", "dos_guard_b.yaml")))
    # every client and the target in profile B, and no attacker
    expect = sorted(PROFILES["B"][n] for n, r in ROLES["B"].items() if r in ("client", "target"))
    assert sorted(b["protected"]) == expect
    assert not set(b["protected"]) & {PROFILES["B"][n] for n, r in ROLES["B"].items() if r == "attacker"}


def test_configs_agree_on_everything_except_the_protected_list():
    a = yaml.safe_load(open(os.path.join(ROOT, "config", "dos_guard.yaml")))
    b = yaml.safe_load(open(os.path.join(ROOT, "config", "dos_guard_b.yaml")))
    assert {k: v for k, v in a.items() if k != "protected"} == \
           {k: v for k, v in b.items() if k != "protected"}


def test_no_stray_host_ips_in_code():
    allowed = set(PROFILES["B"].values()) | {"10.0.0.0"}
    for d in ("controller", "scripts", "analysis", "topology", "config"):
        for f in os.listdir(os.path.join(ROOT, d)):
            if f.endswith((".py", ".sh", ".yaml")):
                txt = open(os.path.join(ROOT, d, f)).read()
                for ip in re.findall(r"\b10\.0\.0\.\d+\b", txt):
                    assert ip in allowed, (f, ip)
