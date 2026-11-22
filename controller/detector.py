"""Per-source packet-rate detector (pure Python, no controller dependency).

Design reference: Topic 7 high-level design, Detector module.
Threshold T = max(mean + 3*sigma, floor) learned over a baseline window.
A source is flagged after k consecutive samples above T.
"""
from collections import defaultdict, deque
import math


class Detector:
    def __init__(self, baseline_s=30, sigma_mult=3.0, floor_pps=50.0, k=3, min_dt=0.5):
        self.baseline_s = baseline_s
        self.sigma_mult = sigma_mult
        self.floor_pps = floor_pps
        self.k = k
        self.min_dt = min_dt               # ignore samples closer together than this (s)
        self.t0 = None
        self.threshold = None
        self._base = []                    # aggregate per-source pps samples
        self._last = {}                    # src -> (t, cumulative packets)
        self._streak = defaultdict(int)
        self.flagged = set()

    @property
    def baseline_done(self):
        return self.threshold is not None

    def _finish_baseline(self):
        n = len(self._base)
        if n:
            mean = sum(self._base) / n
            var = sum((x - mean) ** 2 for x in self._base) / n
            sigma = math.sqrt(var)
        else:
            mean = sigma = 0.0
        self.threshold = max(mean + self.sigma_mult * sigma, self.floor_pps)
        self.baseline_mean, self.baseline_sigma = mean, sigma

    def update(self, now, counters):
        """counters: {src_ip: cumulative_packet_count}. Returns list of newly
        flagged (src, pps, threshold) tuples."""
        if self.t0 is None:
            self.t0 = now
        rates = {}
        for src, pkts in counters.items():
            prev = self._last.get(src)
            if prev is None:
                self._last[src] = (now, pkts)
                continue
            dt = now - prev[0]
            # A starved controller processes queued stats replies back to back.
            # Dividing a multi-second packet delta by a millisecond gap gives an
            # absurd rate and a false block, so too-close samples are skipped and
            # the earlier timestamp is kept (the next sample averages over the gap).
            if dt < self.min_dt:
                continue
            self._last[src] = (now, pkts)
            if pkts < prev[1]:
                continue
            rates[src] = (pkts - prev[1]) / dt
        if not self.baseline_done:
            self._base.extend(rates.values())
            if now - self.t0 >= self.baseline_s:
                self._finish_baseline()
            return []
        new = []
        for src, pps in rates.items():
            if src in self.flagged:
                continue
            if pps > self.threshold:
                self._streak[src] += 1
                if self._streak[src] >= self.k:
                    self.flagged.add(src)
                    new.append((src, pps, self.threshold))
            else:
                self._streak[src] = 0
        return new

    def release(self, src):
        """Called when a drop rule expires so the source can be re-evaluated."""
        self.flagged.discard(src)
        self._streak[src] = 0
        self._last.pop(src, None)
