"""dos_guard: SDN DoS detection and mitigation app for the Ryu controller (OpenFlow 1.3).

Modules (per the Topic 7 design, Rev. 2 architecture): Forwarding, Statistics,
Detector, Mitigator, Logger. Statistics are collected on the switch (per-flow
counters) and polled by the controller every poll_interval_s; data packets never
pass through the controller, only the first packet of an unknown flow.

Run:  ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py
      (or sudo ./scripts/run_demo.sh <scenario>, which does this for you)
Config: config/dos_guard.yaml (override path with DOS_GUARD_CONFIG).
The os_ken import below is a development fallback only; the demo runs on Ryu 4.34.
"""
import csv
import os
import time

import yaml

try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
    from ryu.controller.handler import set_ev_cls
    from ryu.lib import hub
    from ryu.lib.packet import packet, ethernet, ether_types, ipv4
    from ryu.ofproto import ofproto_v1_3
except ImportError:  # development fallback only (os-ken, the maintained Ryu fork)
    from os_ken.base import app_manager
    from os_ken.controller import ofp_event
    from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
    from os_ken.controller.handler import set_ev_cls
    from os_ken.lib import hub
    from os_ken.lib.packet import packet, ethernet, ether_types, ipv4
    from os_ken.ofproto import ofproto_v1_3

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detector import Detector  # noqa: E402

DEFAULT_CFG = {
    "poll_interval_s": 1.0,
    "baseline_s": 30,
    "sigma_mult": 3.0,
    "floor_pps": 50,
    "k": 3,
    "drop_hard_timeout_s": 60,
    "prio_drop": 100,
    "prio_fwd": 10,
    "prio_miss": 0,
    "log_dir": "results",
    "protected": ["10.0.0.4"],   # target only (its SYN-ACK and RST replies are not an attack); any other source can be blocked
}


def load_cfg():
    path = os.environ.get(
        "DOS_GUARD_CONFIG",
        os.path.join(os.path.dirname(__file__), "..", "config", "dos_guard.yaml"))
    cfg = dict(DEFAULT_CFG)
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(yaml.safe_load(f) or {})
    return cfg


class Logger:
    """CSV logging: samples.csv (per poll) and events.csv (state changes)."""

    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self._s = open(os.path.join(directory, "samples.csv"), "w", newline="")
        self._e = open(os.path.join(directory, "events.csv"), "w", newline="")
        self.sw = csv.writer(self._s)
        self.ew = csv.writer(self._e)
        self.sw.writerow(["t", "src", "packets", "pps", "threshold"])
        self.ew.writerow(["t", "event", "src", "detail"])

    def sample(self, t, src, pkts, pps, thr):
        self.sw.writerow([f"{t:.3f}", src, pkts, f"{pps:.1f}", "" if thr is None else f"{thr:.1f}"])
        self._s.flush()

    def event(self, t, event, src="", detail=""):
        self.ew.writerow([f"{t:.3f}", event, src, detail])
        self._e.flush()


_Base = getattr(app_manager, "RyuApp", None) or getattr(app_manager, "OSKenApp")


class DosGuard(_Base):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cfg = load_cfg()
        self.mac_to_port = {}
        self.datapaths = {}
        self.det = Detector(self.cfg["baseline_s"], self.cfg["sigma_mult"],
                            self.cfg["floor_pps"], self.cfg["k"],
                            min_dt=0.5 * self.cfg["poll_interval_s"])
        self.log = Logger(self.cfg["log_dir"])
        self.blocked = {}            # src ip -> (t_installed, xid of barrier)
        self.pending_barrier = {}    # xid -> (src, t_flow_mod)
        self._last_rates = {}
        self._prev_pkts = {}
        self.t0 = time.time()
        # Wall-clock anchor so analysis can line controller time up with attack_start.txt
        self.log.event(0.0, "controller_start", detail=f"epoch={self.t0:.3f}")
        self.monitor_thread = hub.spawn(self._monitor)

    def now(self):
        return time.time()

    # ---------------- Forwarding module ----------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _features(self, ev):
        dp = ev.msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        # table-miss: send to controller (priority 0)
        self._add_flow(dp, self.cfg["prio_miss"], p.OFPMatch(),
                       [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        self.log.event(self.now() - self.t0, "switch_connected", detail=f"dpid={dp.id}")

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif dp.id in self.datapaths:
            del self.datapaths[dp.id]

    def _add_flow(self, dp, prio, match, actions, hard_timeout=0, idle_timeout=0, flags=0):
        ofp, p = dp.ofproto, dp.ofproto_parser
        inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        mod = p.OFPFlowMod(datapath=dp, priority=prio, match=match, instructions=inst,
                           hard_timeout=hard_timeout, idle_timeout=idle_timeout, flags=flags)
        dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out)]
        ip = pkt.get_protocol(ipv4.ipv4)
        if out != ofp.OFPP_FLOOD and ip is not None and ip.src not in self.blocked:
            # Per-source forward entry (IPv4 pair) so the Statistics module has per-source counters.
            # Non-IP frames (ARP) are only packet-out, never cached, so IP always reaches this path first.
            match = p.OFPMatch(in_port=in_port, eth_type=0x0800,
                               ipv4_src=ip.src, ipv4_dst=ip.dst)
            self._add_flow(dp, self.cfg["prio_fwd"], match, actions, idle_timeout=30)
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        if ip_blocked(pkt, self.blocked):
            return
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
                                   actions=actions, data=data))

    # ---------------- Statistics module ----------------
    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                p = dp.ofproto_parser
                dp.send_msg(p.OFPFlowStatsRequest(dp))
                dp.send_msg(p.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
            hub.sleep(self.cfg["poll_interval_s"])

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats(self, ev):
        t = self.now()
        counters = {}
        for st in ev.msg.body:
            if st.priority != self.cfg["prio_fwd"] or "ipv4_src" not in st.match:
                continue
            src = st.match["ipv4_src"]
            counters[src] = counters.get(src, 0) + st.packet_count
        # cumulative counters vanish when a flow idles out; Detector ignores resets
        for src, pkts in counters.items():
            prev = self._prev_pkts.get(src, (None, None))
            pps = 0.0
            if prev[0] is not None:
                if t - prev[0] < self.det.min_dt:
                    continue          # queued reply burst, see Detector.update
                if pkts >= prev[1]:
                    pps = (pkts - prev[1]) / (t - prev[0])
            self._prev_pkts[src] = (t, pkts)
            self.log.sample(t - self.t0, src, pkts, pps, self.det.threshold)
        flagged = self.det.update(t, counters)
        for src, pps, thr in flagged:
            self._detect(ev.msg.datapath, src, pps, thr, t)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats(self, ev):
        t = self.now() - self.t0
        for st in ev.msg.body:
            self.log.event(t, "port_stats", detail=f"port={st.port_no} rx={st.rx_packets} tx={st.tx_packets} rxdrop={st.rx_dropped}")

    # ---------------- Detector + Mitigator ----------------
    def _detect(self, dp, src, pps, thr, t):
        self.log.event(t - self.t0, "detected", src, f"pps={pps:.0f} thr={thr:.0f}")
        if src in self.cfg["protected"]:
            self.log.event(t - self.t0, "skip_protected", src)
            self.det.release(src)
            return
        self._mitigate(dp, src, t)

    def _mitigate(self, dp, src, t):
        ofp, p = dp.ofproto, dp.ofproto_parser
        match = p.OFPMatch(eth_type=0x0800, ipv4_src=src)
        # drop = flow-mod with empty instruction list; SEND_FLOW_REM reports expiry
        self._add_flow(dp, self.cfg["prio_drop"], match, [],
                       hard_timeout=self.cfg["drop_hard_timeout_s"],
                       flags=ofp.OFPFF_SEND_FLOW_REM)
        barrier = p.OFPBarrierRequest(dp)
        dp.send_msg(barrier)
        self.pending_barrier[barrier.xid] = (src, t)
        self.blocked[src] = t
        self.log.event(t - self.t0, "drop_sent", src, f"hard_timeout={self.cfg['drop_hard_timeout_s']}")

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier(self, ev):
        info = self.pending_barrier.pop(ev.msg.xid, None)
        if info:
            src, t_sent = info
            t = self.now()
            self.log.event(t - self.t0, "drop_confirmed", src,
                           f"barrier_ms={(t - t_sent) * 1000:.1f}")

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed(self, ev):
        msg = ev.msg
        if msg.priority != self.cfg["prio_drop"] or "ipv4_src" not in msg.match:
            return
        src = msg.match["ipv4_src"]
        self.blocked.pop(src, None)
        self.det.release(src)
        self._prev_pkts.pop(src, None)
        self.log.event(self.now() - self.t0, "drop_expired", src,
                       f"dropped_pkts={msg.packet_count}")


def ip_blocked(pkt, blocked):
    for proto in pkt.protocols:
        src = getattr(proto, "src", None)
        if isinstance(src, str) and src in blocked:
            return True
    return False
