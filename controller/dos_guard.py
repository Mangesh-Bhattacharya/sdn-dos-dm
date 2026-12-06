"""dos_guard: SDN DoS detection and mitigation app for the Ryu controller (OpenFlow 1.3).

Modules (per the Topic 7 design, Rev. 2 architecture): Forwarding, Statistics,
Detector, Mitigator, Logger. Statistics are collected on the switch (per-flow
counters) and polled by the controller every poll_interval_s; data packets never
pass through the controller, only the first packet of an unknown flow.

Spoofed sources: a flood with random source addresses looks like thousands of new
flows, so per-source counters stay tiny. Every new flow costs one Packet-In, so a
second Detector watches the Packet-In rate per ingress switch port; a port above
its threshold for k samples gets a port drop rule. An OpenFlow meter on the
table-miss rule caps Packet-Ins at pin_meter_pps, so the controller itself
cannot be flooded while that happens.

Run:  ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py
      (or sudo ./scripts/run_demo.sh <scenario>, which does this for you)
Config: config/dos_guard.yaml (override path with DOS_GUARD_CONFIG).
The os_ken import below is a development fallback only; the demo runs on Ryu 4.34.
"""
import copy
import csv
import os
import time
from collections import deque

import yaml

try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
    from ryu.controller.handler import set_ev_cls
    from ryu.lib import hub
    from ryu.lib.packet import packet, ethernet, ether_types, ipv4, arp
    from ryu.ofproto import ofproto_v1_3
except ImportError:  # development fallback only (os-ken, the maintained Ryu fork)
    from os_ken.base import app_manager
    from os_ken.controller import ofp_event
    from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
    from os_ken.controller.handler import set_ev_cls
    from os_ken.lib import hub
    from os_ken.lib.packet import packet, ethernet, ether_types, ipv4, arp
    from os_ken.ofproto import ofproto_v1_3

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detector import Detector  # noqa: E402

DEFAULT_CFG = {
    "poll_interval_s": 1.0,
    "baseline_s": 30,
    "sigma_mult": 3.0,
    "floor_pps": 200,            # tuned from measured runs (legit bursts up to 123 pps)
    "k": 3,
    "drop_hard_timeout_s": 60,
    "prio_drop": 100,
    "prio_fwd": 10,
    "prio_miss": 0,
    "log_dir": "results",
    "protected": ["10.0.0.4"],   # target only (its SYN-ACK and RST replies are not an attack); any other source can be blocked
    "prio_port_drop": 110,       # spoofed-source defence: drop everything from one ingress port
    "pin_floor_pps": 100,        # Packet-In rate per port above which a port is suspect
    "pin_meter_pps": 1000,       # OpenFlow meter on table-miss: max Packet-Ins per second to the controller
}

METER_ID = 1
VIEW_HISTORY = 180      # seconds of history kept for the read-only dashboard view
VIEW_TOP_SOURCES = 16   # sources kept per tick in that history (a spoofed flood has thousands)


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
        # in-memory copy of the event log (without the per-second port_stats rows) for snapshot()
        self.recent = deque(maxlen=2000)

    def sample(self, t, src, pkts, pps, thr):
        self.sw.writerow([f"{t:.3f}", src, pkts, f"{pps:.1f}", "" if thr is None else f"{thr:.1f}"])
        self._s.flush()

    # Events also go to the terminal so a live demo shows detection as it happens.
    # port_stats is logged every second and stays in the CSV only.
    _COLOUR = {"detected": "33", "port_detected": "33", "drop_sent": "31", "port_drop_sent": "31",
               "drop_confirmed": "1;31", "port_drop_confirmed": "1;31", "drop_expired": "32",
               "port_drop_expired": "32", "baseline_learned": "36", "of_error": "35"}

    def event(self, t, event, src="", detail=""):
        self.ew.writerow([f"{t:.3f}", event, src, detail])
        self._e.flush()
        if event != "port_stats":
            self.recent.append((round(t, 3), event, src, detail))
            c = self._COLOUR.get(event, "0")
            tty = sys.stdout.isatty()
            line = f"[dos_guard {t:7.2f}s] {event.upper():<20} {src:<12} {detail}"
            print(f"\033[{c}m{line}\033[0m" if tty else line, flush=True)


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
        self.blocked = {}            # src ip -> t_installed
        # spoofed-source defence: Packet-In rate per ingress port
        self.pdet = Detector(self.cfg["baseline_s"], self.cfg["sigma_mult"],
                             self.cfg["pin_floor_pps"], self.cfg["k"],
                             min_dt=0.5 * self.cfg["poll_interval_s"])
        self.pin_count = {}          # "dpid:port" -> cumulative Packet-Ins
        self.protected_ports = set() # ports where a protected address was seen as source
        self.blocked_ports = {}      # "dpid:port" -> t_installed
        self.pending_barrier = {}    # xid -> (src, t_flow_mod)
        self._last_rates = {}
        self._prev_pkts = {}
        self.t0 = time.time()
        # Read-only view for controller/dashboard.py, filled from statistics this app already
        # collects. Nothing below is read by detection or mitigation.
        self._view_rates = deque(maxlen=VIEW_HISTORY)      # (t, {src: pps}) per poll
        self._view_pin = deque(maxlen=VIEW_HISTORY)        # (t, {"dpid:port": Packet-In pps})
        self._view_ports = deque(maxlen=VIEW_HISTORY)      # (t, {"dpid:port": [rx_pps, tx_pps]})
        self._view_src_port = {}                           # src -> "dpid:port" (forward rules)
        self._view_drops = {}                              # dpid -> drop rules read back on the last poll
        self._view_prev_port = {}                          # "dpid:port" -> (t, rx, tx)
        self._view_prev_pin = (None, {})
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
        # Meter: caps Packet-Ins so no flood, spoofed or not, can overload the controller.
        band = p.OFPMeterBandDrop(rate=int(self.cfg["pin_meter_pps"]), burst_size=0)
        dp.send_msg(p.OFPMeterMod(dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_PKTPS,
                                  meter_id=METER_ID, bands=[band]))
        self._install_table_miss(dp, metered=True)
        self.log.event(self.now() - self.t0, "switch_connected", detail=f"dpid={dp.id}")

    def _install_table_miss(self, dp, metered):
        ofp, p = dp.ofproto, dp.ofproto_parser
        inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                        [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])]
        if metered:
            inst.insert(0, p.OFPInstructionMeter(METER_ID, ofp.OFPIT_METER))
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=self.cfg["prio_miss"], match=p.OFPMatch(),
                                 instructions=inst))
        self.log.event(self.now() - self.t0, "table_miss",
                       detail=f"meter={'on, ' + str(self.cfg['pin_meter_pps']) + ' pps' if metered else 'off'}")

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _error(self, ev):
        msg, dp = ev.msg, ev.msg.datapath
        ofp = dp.ofproto
        self.log.event(self.now() - self.t0, "of_error", detail=f"type={msg.type} code={msg.code}")
        if msg.type == ofp.OFPET_METER_MOD_FAILED and msg.code == ofp.OFPMMFC_METER_EXISTS:
            # The controller was restarted while the switch kept running, so meter 1 from
            # the previous run is still there: overwrite it with this run's rate and keep
            # the metered table-miss (falling back to unmetered here would let a flood
            # of Packet-Ins swamp the controller).
            p = dp.ofproto_parser
            band = p.OFPMeterBandDrop(rate=int(self.cfg["pin_meter_pps"]), burst_size=0)
            dp.send_msg(p.OFPMeterMod(dp, command=ofp.OFPMC_MODIFY, flags=ofp.OFPMF_PKTPS,
                                      meter_id=METER_ID, bands=[band]))
            self.log.event(self.now() - self.t0, "meter_reused",
                           detail=f"meter {METER_ID} kept from previous run, rate set to "
                                  f"{self.cfg['pin_meter_pps']} pps")
        elif msg.type == ofp.OFPET_METER_MOD_FAILED or (
                msg.type == ofp.OFPET_BAD_INSTRUCTION and msg.code == ofp.OFPBIC_UNSUP_INST):
            # switch without meter support: keep working, without the Packet-In cap
            self._install_table_miss(dp, metered=False)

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
        key = f"{dp.id}:{in_port}"
        self.pin_count[key] = self.pin_count.get(key, 0) + 1
        if key in self.blocked_ports:
            return                    # queued before the port drop rule landed
        ip = pkt.get_protocol(ipv4.ipv4)
        a = pkt.get_protocol(arp.arp)
        src_ip = ip.src if ip is not None else (a.src_ip if a is not None else None)
        if src_ip in self.cfg["protected"]:
            self.protected_ports.add(key)
        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out)]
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
        dpid = ev.msg.datapath.id
        drops, src_port, tick = [], {}, {}
        for st in ev.msg.body:
            if st.priority in (self.cfg["prio_drop"], self.cfg["prio_port_drop"]):
                drops.append({"priority": st.priority,
                              "match": {k: v for k, v in st.match.items()},
                              "packets": st.packet_count, "duration_s": st.duration_sec,
                              "hard_timeout_s": st.hard_timeout})
            if st.priority != self.cfg["prio_fwd"] or "ipv4_src" not in st.match:
                continue
            if "in_port" in st.match:
                src_port[st.match["ipv4_src"]] = f"{dpid}:{st.match['in_port']}"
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
            tick[src] = pps
        self._view_tick(t, dpid, drops, src_port, tick)
        learned = self.det.baseline_done
        flagged = self.det.update(t, counters)
        if self.det.baseline_done and not learned:
            self.log.event(t - self.t0, "baseline_learned", "",
                           f"threshold T={self.det.threshold:.0f} pps; detection is now active")
        for src, pps, thr in flagged:
            self._detect(ev.msg.datapath, src, pps, thr, t)
        # spoofed-source defence: Packet-In rate per ingress port, sampled on the same tick
        dp = ev.msg.datapath
        pins = {k: v for k, v in self.pin_count.items() if k.startswith(f"{dp.id}:")}
        for key, pps, thr in self.pdet.update(t, pins):
            self._detect_port(dp, key, pps, thr, t)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats(self, ev):
        t = self.now() - self.t0
        rates = {}
        for st in ev.msg.body:
            self.log.event(t, "port_stats", detail=f"port={st.port_no} rx={st.rx_packets} tx={st.tx_packets} rxdrop={st.rx_dropped}")
            if st.port_no > 0xffffff00:
                continue              # LOCAL and other reserved ports
            key = f"{ev.msg.datapath.id}:{st.port_no}"
            prev = self._view_prev_port.get(key)
            if prev and t - prev[0] > 0.2 and st.rx_packets >= prev[1] and st.tx_packets >= prev[2]:
                dt = t - prev[0]
                rates[key] = [round((st.rx_packets - prev[1]) / dt, 1), round((st.tx_packets - prev[2]) / dt, 1)]
            self._view_prev_port[key] = (t, st.rx_packets, st.tx_packets)
        if rates:
            self._view_ports.append((round(t, 2), rates))

    # ---------------- Read-only view (dashboard) ----------------
    def _view_tick(self, t, dpid, drops, src_port, tick):
        """Record what this poll saw, for snapshot(). Called by the Statistics module only."""
        top = sorted(tick.items(), key=lambda kv: -kv[1])[:VIEW_TOP_SOURCES]
        rest = sum(tick.values()) - sum(v for _, v in top)
        rates = {src: round(pps, 1) for src, pps in top}
        if rest > 0:
            rates["other"] = round(rest, 1)
        self._view_rates.append((round(t - self.t0, 2), rates))
        self._view_src_port = src_port
        self._view_drops[dpid] = drops
        prev_t, prev = self._view_prev_pin
        pins = {k: v for k, v in self.pin_count.items() if k.startswith(f"{dpid}:")}
        if prev_t is not None and t - prev_t > 0.2:
            self._view_pin.append((round(t - self.t0, 2),
                                   {k: round((v - prev.get(k, 0)) / (t - prev_t), 1) for k, v in pins.items()}))
        self._view_prev_pin = (t, pins)

    def snapshot(self):
        """Complete controller state as plain JSON-ready data, for controller/dashboard.py.

        Read only: it copies state and never changes it, and it sends nothing to a switch
        (tests/test_dashboard.py checks both).
        """
        now = self.now() - self.t0
        det, pdet, cfg = self.det, self.pdet, self.cfg

        def det_state(d):
            started = d.t0 is not None
            return {"learned": d.baseline_done,
                    "progress": 1.0 if d.baseline_done else (
                        0.0 if not started else min(1.0, (self.now() - d.t0) / d.baseline_s)),
                    "threshold": d.threshold,
                    "mean": getattr(d, "baseline_mean", None),
                    "sigma": getattr(d, "baseline_sigma", None),
                    "baseline_samples": len(d._base),
                    "streak": {k: v for k, v in d._streak.items() if v},
                    "flagged": sorted(d.flagged)}

        latest = self._view_rates[-1][1] if self._view_rates else {}
        per_port = {}
        for src, key in self._view_src_port.items():
            per_port[key] = per_port.get(key, 0) + 1
        # A port carrying many source addresses is a spoofed flood: list its port, not its addresses.
        real = {s for s, key in self._view_src_port.items() if per_port[key] <= 2}
        sources = sorted((real & set(latest)) | set(self.blocked)
                         | {s for s, v in det._streak.items() if v})
        hosts = []
        for src in sources:
            hosts.append({"src": src, "port": self._view_src_port.get(src),
                          "pps": latest.get(src, 0.0), "streak": det._streak.get(src, 0),
                          "flagged": src in det.flagged, "blocked": src in self.blocked,
                          "protected": src in cfg["protected"]})
        return copy.deepcopy({
            "t": round(now, 2),
            "epoch": self.t0,
            "config": {k: cfg[k] for k in ("poll_interval_s", "baseline_s", "sigma_mult", "floor_pps", "k",
                                           "drop_hard_timeout_s", "protected", "pin_floor_pps",
                                           "pin_meter_pps", "log_dir") if k in cfg},
            "switches": sorted(self.datapaths),
            "detector": det_state(det),
            "port_detector": det_state(pdet),
            "hosts": hosts,
            "src_port": {s: k for s, k in self._view_src_port.items() if s in real},
            "sources_per_port": per_port,
            "protected_ports": sorted(self.protected_ports),
            "blocked": {k: round(v - self.t0, 2) for k, v in self.blocked.items()},
            "blocked_ports": {k: round(v - self.t0, 2) for k, v in self.blocked_ports.items()},
            "drop_rules": [r for rules in self._view_drops.values() for r in rules],
            "rates": [{"t": t, "pps": r} for t, r in self._view_rates],
            "packet_in": [{"t": t, "pps": r} for t, r in self._view_pin],
            "ports": [{"t": t, "pps": r} for t, r in self._view_ports],
            "events": [{"t": t, "event": e, "src": s, "detail": d} for t, e, s, d in self.log.recent],
        })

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

    def _detect_port(self, dp, key, pps, thr, t):
        self.log.event(t - self.t0, "port_detected", key, f"packet_in_pps={pps:.0f} thr={thr:.0f}")
        if key in self.protected_ports:
            self.log.event(t - self.t0, "skip_protected_port", key)
            self.pdet.release(key)
            return
        ofp, p = dp.ofproto, dp.ofproto_parser
        port = int(key.split(":")[1])
        self._add_flow(dp, self.cfg["prio_port_drop"], p.OFPMatch(in_port=port), [],
                       hard_timeout=self.cfg["drop_hard_timeout_s"], flags=ofp.OFPFF_SEND_FLOW_REM)
        barrier = p.OFPBarrierRequest(dp)
        dp.send_msg(barrier)
        self.pending_barrier[barrier.xid] = (key, t)
        self.blocked_ports[key] = t
        self.log.event(t - self.t0, "port_drop_sent", key,
                       f"spoofed-source flood suspected; hard_timeout={self.cfg['drop_hard_timeout_s']}")

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier(self, ev):
        info = self.pending_barrier.pop(ev.msg.xid, None)
        if info:
            src, t_sent = info
            t = self.now()
            kind = "port_drop_confirmed" if src in self.blocked_ports else "drop_confirmed"
            self.log.event(t - self.t0, kind, src, f"barrier_ms={(t - t_sent) * 1000:.1f}")

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed(self, ev):
        msg = ev.msg
        if msg.priority == self.cfg["prio_port_drop"] and "in_port" in msg.match:
            key = f"{msg.datapath.id}:{msg.match['in_port']}"
            self.blocked_ports.pop(key, None)
            self.pdet.release(key)
            self.log.event(self.now() - self.t0, "port_drop_expired", key,
                           f"dropped_pkts={msg.packet_count}")
            return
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
