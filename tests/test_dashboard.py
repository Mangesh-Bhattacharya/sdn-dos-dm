"""The live dashboard must be read only: it may look at the controller, never steer it.

These tests run without Ryu installed: the controller module is loaded against small
stand-ins for the Ryu packages, and fed flow-statistics replies by hand.
"""
import ast
import copy
import importlib.util
import json
import os
import re
import sys
import types

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CTRL = os.path.join(ROOT, "controller")
DASH = os.path.join(CTRL, "dashboard.py")
PAGE = os.path.join(CTRL, "web", "dashboard.html")


# ---------------------------------------------------------------- Ryu stand-ins
class _Any:
    """Any attribute is 0; calling it builds a record of the call (an OpenFlow message)."""
    _xid = 0

    def __getattr__(self, name):
        if name.startswith("OFP") and name[3:4].isupper() and not name.isupper():
            def build(*args, **kwargs):
                _Any._xid += 1
                return types.SimpleNamespace(kind=name, args=args, kwargs=kwargs, xid=_Any._xid)
            return build
        return 0


class _Datapath:
    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = _Any()
        self.ofproto_parser = _Any()
        self.sent = []

    def send_msg(self, msg):
        self.sent.append(msg)


def _ryu_stubs():
    mods = {}

    def mod(name, **attrs):
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        mods[name] = m
        return m

    class RyuApp:
        def __init__(self, *args, **kwargs):
            self.name = type(self).__name__

    mod("ryu")
    mod("ryu.base", app_manager=mod("ryu.base.app_manager", RyuApp=RyuApp))
    ev = mod("ryu.controller.ofp_event")
    ev.__getattr__ = lambda name: name
    mod("ryu.controller", ofp_event=ev, handler=mod(
        "ryu.controller.handler", CONFIG_DISPATCHER="config", MAIN_DISPATCHER="main",
        DEAD_DISPATCHER="dead", set_ev_cls=lambda *a, **k: (lambda f: f)))
    pkt = {n: mod(f"ryu.lib.packet.{n}") for n in ("packet", "ethernet", "ether_types", "ipv4", "arp")}
    mod("ryu.lib", hub=mod("ryu.lib.hub", spawn=lambda *a, **k: None, sleep=lambda s: None),
        packet=mod("ryu.lib.packet", **pkt))
    mod("ryu.ofproto", ofproto_v1_3=mod("ryu.ofproto.ofproto_v1_3", OFP_VERSION=4))
    return mods


@pytest.fixture
def guard(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(f"log_dir: {tmp_path}\nbaseline_s: 5\n")
    monkeypatch.setenv("DOS_GUARD_CONFIG", str(cfg))
    for name, m in _ryu_stubs().items():
        monkeypatch.setitem(sys.modules, name, m)
    monkeypatch.syspath_prepend(CTRL)
    spec = importlib.util.spec_from_file_location("dos_guard_under_test", os.path.join(CTRL, "dos_guard.py"))
    dg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dg)
    g = dg.DosGuard()
    clock = {"t": g.t0}
    g.now = lambda: clock["t"]
    dp = _Datapath()
    g.datapaths[dp.id] = dp

    def poll(counts):
        """One Statistics tick: flow-stats reply with cumulative packets per source."""
        clock["t"] += 1.0
        body = [types.SimpleNamespace(priority=10, match={"in_port": port, "ipv4_src": src},
                                      packet_count=n, duration_sec=1, hard_timeout=0)
                for src, (port, n) in counts.items()]
        body += [types.SimpleNamespace(priority=m.kwargs["priority"], match={"ipv4_src": "10.0.0.3"},
                                       packet_count=5000, duration_sec=2, hard_timeout=60)
                 for m in dp.sent if m.kind == "OFPFlowMod" and m.kwargs.get("priority") == 100]
        g._flow_stats(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dp, body=body)))

    # baseline with two light clients, then h3 floods until it is blocked
    c1 = c3 = 0
    for i in range(14):
        c1 += 20
        c3 += 20 if i < 7 else 20000
        poll({"10.0.0.1": (1, c1), "10.0.0.3": (3, c3)})
    # barrier reply confirms the drop rule
    barrier = [m for m in dp.sent if m.kind == "OFPBarrierRequest"][0]
    g._barrier(types.SimpleNamespace(msg=types.SimpleNamespace(xid=barrier.xid)))
    return g, dp


def _state(g):
    """Everything detection and mitigation depend on, plus the dashboard's own buffers."""
    keep = {k: v for k, v in vars(g).items() if k not in ("log", "monitor_thread", "datapaths", "now")}
    keep["det"] = copy.deepcopy(vars(g.det))
    keep["pdet"] = copy.deepcopy(vars(g.pdet))
    keep["log.recent"] = list(g.log.recent)
    return copy.deepcopy(keep)


# ---------------------------------------------------------------- tests
def test_snapshot_does_not_change_controller_state(guard):
    g, dp = guard
    assert "10.0.0.3" in g.blocked, "fixture should end with h3 blocked"
    before, sent = _state(g), len(dp.sent)
    for _ in range(3):
        g.snapshot()
    assert _state(g) == before
    assert len(dp.sent) == sent, "snapshot() sent an OpenFlow message"


def test_snapshot_is_complete_json(guard):
    g, _ = guard
    s = json.loads(json.dumps(g.snapshot()))
    for key in ("t", "config", "detector", "port_detector", "hosts", "blocked", "drop_rules",
                "rates", "packet_in", "ports", "events", "src_port"):
        assert key in s
    assert s["detector"]["learned"] and s["detector"]["threshold"] >= 200
    assert "10.0.0.3" in s["blocked"]
    assert any(r["priority"] == 100 for r in s["drop_rules"])
    assert {h["src"]: h["blocked"] for h in s["hosts"]} == {"10.0.0.1": False, "10.0.0.3": True}
    kinds = [e["event"] for e in s["events"]]
    assert kinds.index("detected") < kinds.index("drop_sent") < kinds.index("drop_confirmed")
    # the returned data is a copy: changing it leaves the controller untouched
    s2 = g.snapshot()
    s2["blocked"].clear(); s2["detector"]["flagged"].clear()
    assert "10.0.0.3" in g.blocked and "10.0.0.3" in g.det.flagged


def test_dashboard_app_never_talks_to_the_switch():
    tree = ast.parse(open(DASH).read())
    forbidden = {"send_msg", "datapaths", "_add_flow", "_mitigate", "_detect", "_detect_port",
                 "release", "update", "pending_barrier", "blocked", "blocked_ports", "det", "pdet"}
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not used & forbidden, f"dashboard.py touches {used & forbidden}"
    assert not any(isinstance(n, ast.Name) and n.id.startswith("OFP") for n in ast.walk(tree))
    calls_on_guard = {n.func.attr for n in ast.walk(tree)
                      if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                      and isinstance(n.func.value, ast.Name) and n.func.value.id == "guard"}
    assert calls_on_guard == {"snapshot"}
    routes = [d for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) for d in n.decorator_list
              if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "route"]
    assert routes, "no routes found"
    for d in routes:
        methods = [k.value for k in d.keywords if k.arg == "methods"]
        assert methods and [e.value for e in methods[0].elts] == ["GET"]


def test_page_is_offline_and_has_the_six_panels():
    html = open(PAGE).read()
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html), "external resource in page"
    assert not re.search(r"@import|<link\b|<script[^>]+src", html)
    assert not re.search(r"fetch\(\s*[\"']https?:", html)
    for panel in ("pipeline", "topology", "rates", "effect", "tables", "truth"):
        assert f'id="p-{panel}"' in html
