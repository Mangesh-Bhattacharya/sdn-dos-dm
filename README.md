<h1 align="center">SDN-Based DoS/DDoS Attack Detection and Mitigation</h1>

<p align="center">
  <b>Statistical, source-agnostic flood detection and in-switch mitigation with a Ryu OpenFlow 1.3 controller on Mininet</b><br>
  MITS 5200G Advanced Communication Networks &middot; Ontario Tech University
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.9%20(Ryu)%20%2B%203.x%20(tools)-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Ryu" src="https://img.shields.io/badge/Controller-Ryu%204.34-E95420?style=for-the-badge">
  <img alt="OpenFlow" src="https://img.shields.io/badge/OpenFlow-1.3-0A7BBB?style=for-the-badge">
  <img alt="Mininet" src="https://img.shields.io/badge/Emulation-Mininet%20%2B%20Open%20vSwitch-2E7D32?style=for-the-badge">
  <img alt="Tests" src="https://img.shields.io/badge/tests-27%20passing-3FB950?style=for-the-badge&logo=pytest&logoColor=white">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge"></a>
</p>

<p align="center">
  <img src="docs/img/dashboard.png" alt="Live dashboard: two attackers detected and blocked by the Ryu controller" width="900"><br>
  <sub>Live dashboard (Ryu web GUI) during a two-attacker run (<code>ATTACKERS=h3,h2 STAGGER_S=3</code>): h3 and h2 flood
  the target h4, each is detected about 2.9 s after it starts and blocked by a drop rule confirmed with an OpenFlow
  barrier, and h1 keeps normal service.</sub>
</p>

> **Ethics and safety.** Every flood in this repository runs inside an isolated virtual lab (Mininet in one
> VM). No attack traffic leaves the machine. The flood scripts must never be pointed at any other network.

---

## Table of Contents

1. [Abstract](#1-abstract)
2. [Introduction and Motivation](#2-introduction-and-motivation)
3. [Objectives](#3-objectives)
4. [Background and Related Work](#4-background-and-related-work)
5. [System Architecture](#5-system-architecture)
6. [Detection and Mitigation Method](#6-detection-and-mitigation-method)
7. [Network Topology and Lab Environment](#7-network-topology-and-lab-environment)
8. [Installation](#8-installation)
9. [Usage](#9-usage)
10. [Live Dashboard](#10-live-dashboard)
11. [Evaluation and Results](#11-evaluation-and-results)
12. [Design Review: Instructor Feedback and Responses](#12-design-review-instructor-feedback-and-responses)
13. [Limitations and Future Work](#13-limitations-and-future-work)
14. [Repository Structure](#14-repository-structure)
15. [Team and Contributions](#15-team-and-contributions)
16. [Academic Integrity and AI Usage](#16-academic-integrity-and-ai-usage)
17. [References](#17-references)
18. [License](#18-license)

---

## 1. Abstract

Denial-of-service floods exhaust the bandwidth, the server and, in a Software-Defined Network (SDN), the
controller itself. This project builds a complete detect-and-mitigate loop on a Ryu OpenFlow 1.3 controller.
Packet counters are kept **on the switch** (one flow entry per source) and polled every second, so data traffic
never passes through the controller. A detector learns a 30-second baseline, sets a threshold
`T = max(mean + 3σ, 200 pps)`, and flags any source that stays above `T` for `k = 3` consecutive samples. The
mitigator then installs a drop rule for that source, confirms it with an OpenFlow barrier, and lets it expire after
60 s so the source is re-evaluated. A second detector watches the Packet-In rate per ingress port to stop
**spoofed-source** floods, which per-source counters cannot see, and an OpenFlow meter caps Packet-Ins so the
controller cannot be overloaded.

In end-to-end runs on Ryu 4.34 with Mininet and Open vSwitch, attackers were detected in about **2.8 to 3.9 s**
from the start of the flood, source drop rules were confirmed in **under 15 ms**, and there were **0 false blocks** of
legitimate hosts. The attacker set and order are run-time inputs: the controller has no list of attackers and
treats every source identically, protecting only the target.

## 2. Introduction and Motivation

SDN separates the control plane (a logically central controller) from the data plane (switches that follow flow
rules). This gives a single point that sees every new flow and can reprogram every switch, which makes it a
natural place to detect and stop floods. It also creates a new weakness: every unknown flow costs a
**Packet-In** message to the controller, so a flood with random spoofed source addresses can saturate the
control channel and the controller CPU, not only the victim.

Signature-based tools and appliances in front of a server do not use this global view, and machine-learning
detectors need labelled training data and are hard to explain in a live review. This project takes a deliberately
simple, explainable statistical approach and focuses on the engineering details that decide whether it works in
practice: where the statistics are collected, how fast and how reliably the block is installed, how false
positives are kept at zero, and how the controller protects itself.

## 3. Objectives

1. Detect volumetric DoS/DDoS floods (TCP SYN flood by default; ICMP and UDP work the same way) against a
   target host within a few seconds of onset.
2. Mitigate inside the switch, without routing attack traffic through the controller, and **confirm** that the
   rule is installed (OpenFlow barrier) rather than assuming it.
3. Keep legitimate traffic unaffected: **0 false blocks** across the test matrix.
4. Make detection **source-agnostic**: any host can be the attacker, in any order, chosen at run time.
5. Defend against **spoofed-source** floods and protect the controller itself from Packet-In exhaustion.
6. Produce reproducible evidence: CSV logs, packet captures, graphs and unit tests for every run.
7. Make the whole loop visible live, for review and demonstration (terminal output and a web dashboard).

## 4. Background and Related Work

- **OpenFlow and SDN.** OpenFlow [1] lets a controller install match-action rules in switches and read their
  per-flow counters. Version 1.3 [2] adds meters and multipart statistics, both used here. Kreutz et al. [3]
  survey SDN and identify the controller and the control channel as attack surfaces.
- **Flow-statistics detection.** Braga et al. [4] showed that periodically polling OpenFlow flow statistics is a
  lightweight basis for DDoS detection (they used self-organising maps on the extracted features). This project
  keeps the same collection model but uses a threshold learned from a baseline, which needs no training data
  and gives an explainable decision for every block.
- **Controller-targeted attacks.** Mousavi and St-Hilaire [5] detect DDoS against the controller from the
  entropy of destination addresses in new flows. Here, the same concern (every spoofed packet becomes a
  Packet-In) is handled by measuring the Packet-In rate per ingress port and capping it with an OpenFlow meter.
- **Emulation.** Mininet [6] runs a realistic OpenFlow network of hosts and Open vSwitch switches inside one
  machine, which is what makes isolated, repeatable attack experiments possible. Ryu [7] is the controller
  framework the course requires.

## 5. System Architecture

<p align="center"><img src="docs/img/controller_architecture.png" alt="Controller architecture (Rev. 2)" width="820"></p>

The figure is the Rev. 2 architecture, revised after the instructor's feedback on the design; the repository
follows it exactly (editable copy: `docs/img/controller_architecture.svg`).

**Control plane:** one Ryu application, [`controller/dos_guard.py`](controller/dos_guard.py), with five modules.

| Module | Responsibility | Code |
|---|---|---|
| Forwarding | Learning switch; one flow per source and destination pair, so every source has its own packet counter | `_features`, `_packet_in` |
| Statistics | Flow-stats and port-stats request every 1 s; counter differences converted to packets per second (PPS) per source | `_monitor`, `_flow_stats` |
| Detector | Baseline learning, threshold `T`, `k`-in-a-row rule; pure Python, no controller dependency, unit tested | [`controller/detector.py`](controller/detector.py) |
| Mitigator | Drop rule for the flagged source, barrier request to confirm, expiry and re-evaluation | `_mitigate`, `_barrier`, `_flow_removed` |
| Logger | `samples.csv` (every poll) and `events.csv` (state changes); colour-coded events on the terminal | `Logger` |

**Data plane:** Open vSwitch `s1` with four flow priorities.

| Priority | Rule | Purpose |
|---|---|---|
| 110 | `in_port=P → drop` (hard timeout 60 s) | Spoofed-source defence: block a whole ingress port |
| 100 | `ip, nw_src=X → drop` (hard timeout 60 s) | Block one attacking source |
| 10 | `in_port, ip, nw_src, nw_dst → output` (idle timeout 30 s) | Forwarding with per-source counters |
| 0 | table-miss `→ controller`, through meter 1 (1000 Packet-In/s) | First packet of each new flow, rate-limited |

**Messages:** Packet-In, flow-stats reply, port-stats reply, barrier reply and Flow-Removed from the switch;
Flow-Mod, Meter-Mod, stats requests and barrier requests from the controller.

## 6. Detection and Mitigation Method

<p align="center"><img src="docs/img/detection_state_machine.png" alt="Detection state machine" width="720"></p>

| State | Behaviour |
|---|---|
| **LEARN** | First 30 s: per-source PPS samples are collected; no blocking. |
| **MONITOR** | Flow statistics polled every second; PPS per source computed from counter differences. |
| **SUSPECT** | PPS above `T` for `k = 3` samples in a row; any sample below `T` resets the counter. |
| **BLOCK** | Drop rule for that source (priority 100, hard timeout 60 s), barrier request, event logged. On expiry the source returns to MONITOR. |

**Threshold.** `T = max(mean + 3σ, floor)`. The design started with a 50 pps floor. Measured runs showed a
legitimate iperf client bursting to 123 pps at start and stop (blocked as a false positive at 50 pps), while floods
run at about 20,000 pps, so the floor was raised to **200 pps**. Detection time did not change.

**Robustness.** Flow-stats replies queued behind a busy controller arrive back to back; dividing a large counter
delta by a millisecond gap gives an absurd rate and a false block. Samples closer together than half a poll
interval are therefore skipped (`min_dt`, covered by a regression test).

**Protected address.** Only the target (`10.0.0.4`) is excluded, because its own SYN-ACK and RST replies to a
flood look like an attack. Every other host, including the client, can be detected and blocked.

**Spoofed-source defence.** With `hping3 --rand-source` every packet has a new source address, so per-source
counters stay near zero, but every packet becomes a new flow and costs one Packet-In. A second detector applies
the same `k`-in-a-row rule to the **Packet-In rate per ingress port** (floor 100/s). A flagged port gets a port drop
rule (priority 110, 60 s), confirmed by barrier. Meanwhile, an OpenFlow meter on the table-miss rule caps
Packet-Ins at 1000/s so the controller stays responsive. The target's port is never blocked.

**Parameters** ([`config/dos_guard.yaml`](config/dos_guard.yaml); topology B uses `config/dos_guard_b.yaml`):

| Parameter | Value | Meaning |
|---|---|---|
| `poll_interval_s` | 1.0 | Flow and port statistics polling period |
| `baseline_s` | 30 | Learning window before detection starts |
| `sigma_mult` | 3.0 | `T = mean + 3σ` |
| `floor_pps` | 200 | Minimum threshold (tuned from measured runs) |
| `k` | 3 | Consecutive samples above `T` before blocking |
| `drop_hard_timeout_s` | 60 | Lifetime of a drop rule before re-evaluation |
| `pin_floor_pps` | 100 | Packet-In rate per port above which a port is suspect |
| `pin_meter_pps` | 1000 | Meter cap on Packet-Ins to the controller |
| `protected` | `["10.0.0.4"]` | The target only |

## 7. Network Topology and Lab Environment

<p align="center"><img src="docs/img/topology.png" alt="Topology A" width="620"></p>

- One Open vSwitch switch, `s1`, speaking OpenFlow 1.3 to a remote Ryu controller on TCP 6653.
- Hosts on `10.0.0.0/24`, all on `s1`, links limited to 10 Mbit/s with 1 ms delay.

| Host | IP | Default role (topology A) |
|---|---|---|
| h1 | 10.0.0.1 | Legitimate client |
| h2 | 10.0.0.2 | Attacker |
| h3 | 10.0.0.3 | Attacker |
| h4 | 10.0.0.4 | Target server (protected) |
| h5 | 10.0.0.5 | Attacker 3 (topology B only) |
| h6 | 10.0.0.6 | Second client (topology B only) |

These roles are only what the stock scenarios use. **The attacking source is a run-time input, not a property of a
host**: `ATTACKERS=h1`, `ATTACKERS=h3,h2` or `ATTACKERS=random` makes any host the attacker.

- **Topology A** ([`topology/topic7.yaml`](topology/topic7.yaml)) is the design topology and the live-demo topology.
- **Topology B** ([`topology/topic7_b.yaml`](topology/topic7_b.yaml)) is the scale-out case for three attackers. It
  keeps h1 to h4 unchanged, so results on A and B are directly comparable.
- `build_topology.py` rejects any host IP or role that differs from the declared profile and re-checks every host
  after Mininet starts.

**Lab environment.**

| Component | Version / detail |
|---|---|
| VM-A `sdn-lab` (primary) | Ubuntu 26.04 LTS on VMware Workstation (22.04 and 24.04 also work); 4 vCPU, 8 GB RAM recommended |
| VM-B `ryu-ctl` (optional) | Controller-only VM on a host-only network |
| VM-C (fallback) | Ubuntu 22.04 LTS copy of the same lab |
| Controller | Ryu 4.34 on a private CPython 3.9 in `/opt/ryu-env` (see below) |
| Emulation | Mininet, Open vSwitch (kernel or userspace datapath) |
| Traffic | hping3 (floods), iperf and ping (legitimate traffic) |
| Capture and analysis | tcpdump, Wireshark, pandas, matplotlib |
| Testing | pytest |

**Why a private Python for Ryu.** Ryu is unmaintained and its last release (4.34) does not run on Python 3.10 or
newer, which every current Ubuntu ships. `setup_lab.py` installs CPython 3.9 with `uv`, builds Ryu 4.34 with
eventlet 0.30.2 and setuptools below 58 in `/opt/ryu-env`, and links `/usr/local/bin/ryu-manager`. The system
Python is not changed. os-ken (`setup_lab.py --no-ryu`, `scripts/osken_manager.py`) is kept only as a development
fallback, and `run_demo.sh` warns if it is used.

## 8. Installation

On a fresh Ubuntu VM (internet needed once, 5 to 10 minutes):

```bash
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git && cd sdn-dos-dm
sudo python3 scripts/setup_lab.py          # installs Ryu 4.34, Mininet, OVS, hping3, iperf, tcpdump; prints a version table
sudo python3 scripts/setup_lab.py --check  # every row must say ok
ryu-manager --version                      # ryu-manager 4.34
python3 -m pytest -q tests                 # 27 passed (23 core + 4 dashboard)
```

Step-by-step VM build (VMware, snapshots, troubleshooting): [`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md).
Vagrant provisioning is in [`vm/`](vm/).

## 9. Usage

### 9.1 Scripted scenarios (one command each)

`run_demo.sh` starts the controller, builds the topology, runs the scenario, captures a pcap on the target's port
and runs the analysis. Results go to `results/<timestamp>_<profile>_<scenario>/`.

```bash
sudo ./scripts/run_demo.sh baseline                 # no attack: false-positive check
sudo ./scripts/run_demo.sh single                   # one attacker
sudo ./scripts/run_demo.sh dual                     # two attackers
sudo ./scripts/run_demo.sh mixed                    # two attackers plus a legitimate iperf stream
sudo ./scripts/run_demo.sh triple                   # three attackers, selects topology B
sudo ATTACKERS=h3,h2 STAGGER_S=3 ./scripts/run_demo.sh custom   # any hosts, any order, staggered
sudo ATTACKERS=random SEED=7 ./scripts/run_demo.sh dual         # attackers drawn at random
sudo ATTACKERS=h3 ./scripts/run_demo.sh spoof       # spoofed random sources: port block
sudo SPOOF=1 ./scripts/run_demo.sh single           # any scenario with spoofed sources (SPOOF=1)
sudo GUI=1 ./scripts/run_demo.sh dual               # any scenario with the live dashboard
```

Syntax: `run_demo.sh <scenario> [kernel|user] [A|B]`. Use `user` if the Open vSwitch kernel module is missing;
the third argument forces a topology profile.

### 9.2 Interactive (live demonstration)

```bash
sudo ./scripts/cleanup.sh
sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py     # Terminal 1: wait for BASELINE_LEARNED
sudo python3 topology/build_topology.py                                 # Terminal 2: mininet> prompt
sudo ./scripts/show_flows.sh                                            # Terminal 3: live flow table
```

```text
mininet> pingall
mininet> h3 hping3 -S -p 80 --flood 10.0.0.4 &                 # DETECTED ... DROP_CONFIRMED in about 3 s
mininet> h1 ping -c 3 10.0.0.4                                 # 0% loss: the client is unaffected
mininet> h3 ping -c 3 10.0.0.4                                 # 100% loss: the attacker is cut off
mininet> h2 hping3 -S -p 80 --flood --rand-source 10.0.0.4 &   # spoofed: PORT_DETECTED, PORT_DROP_CONFIRMED
```

The demo-day checklist and command cheat sheet is [`docs/DEMO_DAY.md`](docs/DEMO_DAY.md); the end-to-end order
of work (VMs, evidence runs, screenshots, report mapping) is [`docs/RUN_BOOK.md`](docs/RUN_BOOK.md).

## 10. Live Dashboard

[`controller/dashboard.py`](controller/dashboard.py) is a second Ryu application that runs in the same
`ryu-manager` as `dos_guard.py` and serves a live page on Ryu's built-in web server:

```bash
sudo ryu-manager --ofp-tcp-listen-port 6653 --wsapi-host 127.0.0.1 controller/dos_guard.py controller/dashboard.py
# open http://127.0.0.1:8080/ in the VM's browser
```

| Panel | What it shows |
|---|---|
| Pipeline | **Attack** (who floods, at what rate) &rarr; **Detection** (learning progress, samples above `T` out of `k`, detection time) &rarr; **Mitigation** (each drop rule with its switch-side packet count, barrier time and expiry) |
| Topology | Controller, switch and hosts; per-host rate; blocked links marked |
| Rates | Forwarded PPS per source against `T`, with block and release markers |
| Effect on the target | Traffic arriving at `s1` vs traffic delivered to the target, and the Packet-In rate against the meter cap |
| Tables | Detector state per host, drop rules read back from the switch, controller event log |
| Ground truth | For scripted runs, the planned attackers (`attackers.json`) next to the ones detected |

The dashboard is **read only**: it calls `DosGuard.snapshot()` and sends nothing to the switch, so it cannot change
detection or mitigation (enforced by `tests/test_dashboard.py`). It has no external libraries and works offline.
Ryu was chosen over Mininet's MiniEdit for this because MiniEdit only knows the topology, while the detector state,
thresholds and drop rules live in the controller. Use `--wsapi-host 0.0.0.0` only on a host-only network.

## 11. Evaluation and Results

### 11.1 Method

- **Metrics:** detection time (flood start to `DETECTED`), mitigation confirmation time (barrier round trip),
  false blocks (drop rules on hosts that were not attacking), legitimate-client loss and RTT, and attacker packets
  reaching the target after the block.
- **Ground truth** is independent of the controller: `scenario.py` records the attack start and the attackers
  (`attack_start.txt`, `attackers.json`) and captures `target.pcap` on the switch port facing the target.
- **Analysis:** [`analysis/analyze.py`](analysis/analyze.py) (pandas, matplotlib) computes the metrics and draws
  `pps.png` for every run; [`analysis/report_numbers.py`](analysis/report_numbers.py) aggregates repeats.
  Capture and plotting are kept outside the control loop so they can never delay a block.

### 11.2 Test matrix

| Test | Scenario | Expectation |
|---|---|---|
| T-01 | `baseline` | No blocks; threshold learned |
| T-02 | `single` | Attacker detected and blocked; client unaffected |
| T-04 | `dual` / `custom` | Both attackers blocked, in any order |
| Mixed | `mixed` | Attackers blocked; legitimate iperf stream below `T` is not |
| Scale | `triple` (topology B) | Three attackers blocked, staggered or simultaneous |
| Spoof | `spoof` | Ingress port blocked; controller protected by the meter |
| Unit | `pytest tests` | Detector, analysis, topology consistency, dashboard safety |

### 11.3 Measured results

Verified on Ryu 4.34, Mininet 2.3.0, and Open vSwitch 3.7.1 (kernel datapath, 10 Mbit/s / 1 ms TCLinks, 30 s baseline)
on the isolated Ubuntu 26.04.1 LTS VM (`sdn-lab`), completing all seven validation scenarios (baseline, single x2,
dual simultaneous and staggered, Topology B triple, and randomized IP spoofing). For example, the December 5
spoofing escalation run (`20261205_184652_A_single`, the `single` scenario with `SPOOF=1`) blocked 3,866 randomized-source SYN packets in **3.19 s**
(70.6 ms barrier confirmation) with **0** spoofed packets post-block and **0.0%** legitimate client loss (4.769 ms avg RTT).

| Run | Attackers (order) | Detection time | Barrier confirmation | False blocks | Other observations |
|---|---|---|---|---|---|
| custom, 3 s stagger | h3, h2 | 2.86 s, 3.86 s | 3.3 ms, 1.4 ms | 0 | h1 ping loss 0.4%, avg RTT 2.4 ms; 3 attacker packets per source reached h4 after the block, outside 0.5 s in flight |
| dual | h3, h1 | about 2.8 s | under 10 ms | 0 | Drop rules expired and released after 60 s |
| dual | random, `SEED=7` | 2.8 s, 5.8 s | under 10 ms | 0 | 2 to 3 attacker packets at h4 after the drop, outside 0.5 s in flight |
| triple, topology B, 4 s stagger | h2, h3, h5 | detected at 43.1, 46.1 and 50.1 s (controller time), one per stagger step | 4.7 to 10.2 ms | 0 | About 23,000 pps per attacker still arriving at `s1`, all dropped in the switch |
| spoof, before the defence | h2, random sources | not detected | n/a | 0 | 11,559 junk flows; client loss 47% |
| spoof, with the defence | h2 or h3, random sources | port blocked in 3.15 to 3.56 s | 53 to 80 ms | 0 | 3 flows; client loss 0%; 0 spoofed packets reached h4 after the block |

### 11.4 Discussion

- Detection time is dominated by `k × poll interval` (3 s) plus the time for the flood to fill one polling interval;
  lowering `k` speeds detection at the cost of more false positives on bursty clients.
- The 200 pps floor separates legitimate traffic (at most 123 pps in bursts) from floods (about 20,000 pps per
  attacker at 10 Mbit/s) by two orders of magnitude, which is why no false blocks occurred.
- The barrier makes the mitigation time a measured value, not an assumption; it stayed in the low milliseconds
  for source blocks and stayed below 80 ms even under a spoofed flood.
- The Packet-In meter is what keeps the controller responsive under a spoofed flood; without the port-level
  detector the flood is invisible to per-source counters.

## 12. Design Review: Instructor Feedback and Responses

| Comment | Response, as built | Where in the code |
|---|---|---|
| Where are statistics collected? Is all traffic sent to the controller? | On the switch. Each forward rule (priority 10, one per source and destination pair) keeps its own counter; the controller polls counters every second, never packets. Only the first packet of an unknown flow reaches the controller, and an OpenFlow meter caps those at 1000/s. | `_features`, `_packet_in`, `_monitor`, `_flow_stats`, `_detect_port` in `controller/dos_guard.py` |
| How are tcpdump, Wireshark, pandas and matplotlib integrated? | Deliberately outside the control loop. `scenario.py` writes `target.pcap` (opened in Wireshark as ground truth); `run_demo.sh` runs `analysis/analyze.py` after every run for detection time, false blocks and `pps.png`. | `scripts/scenario.py`, `scripts/run_demo.sh`, `analysis/analyze.py` |
| The attack source must not be fixed; mitigation must not be fixed per source | Attacker set and order are run-time inputs (`ATTACKERS`, `SEED`, `STAGGER_S`). The detector treats every source the same; the drop rule is built from whichever address it flags. Only the target is excluded. | `config/dos_guard.yaml` (`protected`), `scripts/scenario.py`, `tests/test_detector.py` |
| AI usage not captured | Every AI use is recorded, one row per use. | [`docs/AI_USAGE_LOG.md`](docs/AI_USAGE_LOG.md) |

Compliance with the course instructions is tracked in [`docs/INSTRUCTIONS_COMPLIANCE.md`](docs/INSTRUCTIONS_COMPLIANCE.md).

## 13. Limitations and Future Work

**Known limitations (stated up front):**

1. The spoofed-source defence blocks a whole ingress port. If an attacker shared a port with legitimate hosts
   (behind a downstream switch), they would be blocked too. In this topology every host has its own port.
2. Detection is source-agnostic, so a legitimate host that stays above `T` (for example a 10 Mbit/s TCP iperf, about
   900 pps) is blocked like any other source.
3. Detection is volumetric. Low-rate attacks (for example Slowloris) and application-layer floods below `T` are out
   of scope.
4. A single switch and a single controller are evaluated; the controller is a single point of failure.

**Future work:** per-flow rate limiting (meters) instead of outright drops for borderline sources; multi-switch
topologies with mitigation pushed to the edge switch nearest the attacker; entropy or machine-learning features as
a second opinion on borderline cases; and evaluation on hardware OpenFlow switches.

## 14. Repository Structure

```
sdn-dos-dm/
├── controller/
│   ├── dos_guard.py        Ryu app: forwarding, statistics, detector, mitigator, logger
│   ├── detector.py         Baseline and threshold logic (pure Python, unit tested)
│   ├── dashboard.py        Optional live web GUI (second Ryu app, read only)
│   └── web/dashboard.html  Dashboard page (no external dependencies)
├── config/                 dos_guard.yaml (topology A), dos_guard_b.yaml (topology B)
├── topology/               topic7.yaml (A), topic7_b.yaml (B), build_topology.py
├── scripts/                setup_lab.py, run_demo.sh, scenario.py, show_flows.sh, cleanup.sh,
│                           package.sh, osken_manager.py (development fallback only)
├── analysis/               analyze.py, report_numbers.py
├── tests/                  detector, analysis, topology consistency, dashboard safety
├── vm/                     Vagrantfile, provisioning scripts, Ryu installer
├── docs/                   setup guide, run book, demo-day sheet, compliance, AI usage log, figures
└── results/                one folder per run (CSV logs, pcap, plots); not committed
```

## 15. Team and Contributions

| Member | GitHub | Email | Role |
|---|---|---|---|
| Majak Aguer | `majakmayolyuotaguer-ui` | [majakmayolyuot.aguer@ontariotechu.net] | Topology and Environment Lead: Mininet topology, VM build, Open vSwitch configuration, repository setup |
| Vignesh Ganesan | `Jeeva-22` | [vignesh.ganesan@ontariotechu.net] | Monitoring and Baseline Lead: forwarding module, flow-statistics collector, baseline, CSV logger |
| Mangesh Bhattacharya | `Mangesh-Bhattacharya` | mangesh.bhattacharya@ontariotechu.net | Detection and Mitigation Lead: detector, drop-rule installer, barrier, unblock logic |
| Ali Aldhalimi | `Fristali` | ali.aldhalimi@ontariotechu.net| Testing, Measurement and Integration Lead: traffic and flood scripts, test matrix, analysis, demo script |

In practice, all implementation, VM builds, testing, evidence collection and documentation in this repository were
carried out by Mangesh Bhattacharya, across every role above. The commit history reflects this.

**Project status.** Complete: design document (Rev. 2), all five controller modules, dual-tier spoofed-source
defence, Profile A/B topology loader, automated scenario runner, offline analysis pipeline, VM provisioning and
setup guide, read-only live dashboard, 27/27 passing unit tests (23 core + 4 dashboard), and full seven-scenario verification on the Ubuntu 26.04.1 LTS kernel-OVS
VM (Ryu 4.34, Section 11.3).

## 16. Academic Integrity and AI Usage

Every use of an AI tool is recorded in [`docs/AI_USAGE_LOG.md`](docs/AI_USAGE_LOG.md), one row per use, with the
prompt, what was kept and how it was checked. AI is not used in the live demo or the question period; any editorial, scaffolding, or
debugging assistance used in preparing individual reports is disclosed directly within each report.

## 17. References

1. N. McKeown, T. Anderson, H. Balakrishnan, G. Parulkar, L. Peterson, J. Rexford, S. Shenker and J. Turner,
   "OpenFlow: Enabling innovation in campus networks," *ACM SIGCOMM Computer Communication Review*, vol. 38,
   no. 2, pp. 69–74, 2008.
2. Open Networking Foundation, *OpenFlow Switch Specification*, Version 1.3.
3. D. Kreutz, F. M. V. Ramos, P. E. Veríssimo, C. E. Rothenberg, S. Azodolmolky and S. Uhlig, "Software-defined
   networking: A comprehensive survey," *Proceedings of the IEEE*, vol. 103, no. 1, pp. 14–76, 2015.
4. R. Braga, E. Mota and A. Passito, "Lightweight DDoS flooding attack detection using NOX/OpenFlow," in *Proc.
   IEEE 35th Conference on Local Computer Networks (LCN)*, 2010, pp. 408–415.
5. S. M. Mousavi and M. St-Hilaire, "Early detection of DDoS attacks against SDN controllers," in *Proc.
   International Conference on Computing, Networking and Communications (ICNC)*, 2015, pp. 77–81.
6. B. Lantz, B. Heller and N. McKeown, "A network in a laptop: Rapid prototyping for software-defined networks,"
   in *Proc. 9th ACM SIGCOMM Workshop on Hot Topics in Networks (HotNets)*, 2010.
7. Ryu SDN Framework Community, *Ryu SDN Framework*, version 4.34. https://github.com/faucetsdn/ryu

## 18. License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Mangesh Bhattacharya.
