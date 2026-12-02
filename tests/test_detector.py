import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "controller"))
from detector import Detector


def feed(d, t, rates_by_src, state):
    for s, r in rates_by_src.items():
        state[s] = state.get(s, 0) + r
    return d.update(t, dict(state))


def run_baseline(d, state):
    t = 0
    while not d.baseline_done:
        t += 1
        feed(d, t, {"10.0.0.1": 20}, state)
    return t


def test_floor_applies_when_baseline_quiet():
    d = Detector(baseline_s=5, floor_pps=50, k=3)
    run_baseline(d, {})
    assert d.threshold == 50


def test_flag_after_k_consecutive():
    d = Detector(baseline_s=5, floor_pps=50, k=3)
    st = {}
    t = run_baseline(d, st)
    hits = []
    for i in range(1, 6):
        hits += feed(d, t + i, {"10.0.0.1": 20, "10.0.0.2": 500}, st)
    assert [h[0] for h in hits] == ["10.0.0.2"]
    assert "10.0.0.1" not in d.flagged


def test_single_spike_not_flagged():
    d = Detector(baseline_s=5, floor_pps=50, k=3)
    st = {}
    t = run_baseline(d, st)
    seq = [500, 10, 500, 10, 500, 10]
    hits = []
    for i, r in enumerate(seq, 1):
        hits += feed(d, t + i, {"10.0.0.2": r}, st)
    assert hits == []


def test_no_detection_during_baseline():
    d = Detector(baseline_s=30, floor_pps=50, k=3)
    st = {}
    hits = []
    for t in range(1, 20):
        hits += feed(d, t, {"10.0.0.2": 1000}, st)
    assert hits == [] and not d.baseline_done


def test_release_allows_reflag():
    d = Detector(baseline_s=5, floor_pps=50, k=2)
    st = {}
    t = run_baseline(d, st)
    for i in range(1, 4):
        feed(d, t + i, {"10.0.0.2": 500}, st)
    assert "10.0.0.2" in d.flagged
    d.release("10.0.0.2")
    hits = []
    for i in range(4, 9):
        hits += feed(d, t + i, {"10.0.0.2": 500}, st)
    assert hits and hits[0][0] == "10.0.0.2"


def test_counter_reset_ignored():
    d = Detector(baseline_s=5, floor_pps=50, k=2)
    run_baseline(d, {})
    d.update(100, {"10.0.0.2": 1000})
    assert d.update(101, {"10.0.0.2": 5}) == []


def test_burst_of_queued_replies_does_not_inflate_rate():
    """Controller starved for 4 s, then replies arrive 1 ms apart (seen in a real run).
    A legitimate 20 pps host must not be flagged."""
    d = Detector(baseline_s=5, floor_pps=50, k=3)
    st = {}
    t = run_baseline(d, st)
    hits = []
    now = t + 1
    st["10.0.0.5"] = st.get("10.0.0.5", 0) + 20
    hits += d.update(now, dict(st))
    now += 4.0                      # starvation gap
    for _ in range(6):              # backlog processed back to back
        st["10.0.0.5"] += 80        # 80 packets over 4 s = 20 pps
        hits += d.update(now, dict(st))
        now += 0.001
    assert hits == []


import itertools


def _run_flood(order, gap=0):
    """Baseline with light traffic from every host, then the hosts in `order` flood."""
    d = Detector(baseline_s=30, k=3)
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.6"]
    cnt = {h: 0 for h in hosts}
    flagged = []
    for t in range(0, 70):
        for h in hosts:
            cnt[h] += 5
        for i, h in enumerate(order):
            if t >= 35 + i * gap:
                cnt[h] += 2000
        flagged += [s for s, _, _ in d.update(float(t), dict(cnt))]
    return flagged


def test_any_source_is_detected_in_any_order():
    pool = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.6"]
    for n in (1, 2, 3):
        for order in itertools.permutations(pool, n):
            for gap in (0, 5):
                assert sorted(_run_flood(order, gap)) == sorted(order), (order, gap)


# --- spoofed-source defence: the same Detector run on Packet-In counts per ingress port ---

def test_packet_in_rate_flags_spoofing_port_only():
    """A spoofed flood turns every packet into a Packet-In on the attacker's port
    (capped by the meter near 1000/s); ports with normal new-flow rates stay clear."""
    d = Detector(baseline_s=5, floor_pps=100, k=3)
    st, t = {}, 0
    while not d.baseline_done:                  # quiet baseline: a few new flows per second
        t += 1
        feed(d, t, {"1:1": 2, "1:2": 1, "1:3": 1, "1:4": 2}, st)
    hits = []
    for i in range(1, 6):
        hits += feed(d, t + i, {"1:1": 2, "1:2": 830, "1:3": 1, "1:4": 3}, st)
    assert [h[0] for h in hits] == ["1:2"]


def test_unspoofed_flood_does_not_trip_port_detector():
    """A normal flood from one real address needs one flow entry, so its port's
    Packet-In rate stays low even while the per-source detector fires."""
    d = Detector(baseline_s=5, floor_pps=100, k=3)
    st, t = {}, 0
    while not d.baseline_done:
        t += 1
        feed(d, t, {"1:2": 1, "1:3": 1}, st)
    hits = []
    for i in range(1, 10):
        hits += feed(d, t + i, {"1:2": 1, "1:3": 2}, st)
    assert hits == []


def test_legit_burst_below_tuned_floor_not_flagged():
    """Measured: a legitimate UDP iperf at 39 pps bursts to 123 pps for 3 samples
    when it starts and stops. That was blocked at the original 50 pps floor; the
    tuned 200 pps floor lets it through while a 20,000 pps flood is still caught."""
    for floor, expect in ((50, ["10.0.0.1"]), (200, ["10.0.0.3"])):
        d = Detector(baseline_s=5, floor_pps=floor, k=3)
        st, t = {}, 0
        while not d.baseline_done:
            t += 1
            feed(d, t, {"10.0.0.1": 5}, st)
        hits = []
        for i, legit in enumerate([39, 67, 104, 64, 39], 1):
            hits += feed(d, t + i, {"10.0.0.1": legit,
                                    "10.0.0.3": 20000 if floor == 200 else 0}, st)
        assert [h[0] for h in hits] == expect, floor
