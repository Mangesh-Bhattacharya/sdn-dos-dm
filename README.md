# sdn-dos-dm

SDN-based DoS/DDoS detection and mitigation. MITS 5200G Advanced Communication Networks, Ontario Tech University, Team 7, Topic 7.
Team: Majak Aguer, Vignesh Ganesan, Mangesh Bhattacharya, Ali Aldhalimi.

Use only in an isolated lab. The flood scripts must never target any other network.

## Topology

![Topology](docs/img/topology.png)

- One Open vSwitch switch, s1, speaking OpenFlow 1.3 to a remote Ryu controller (TCP 6653).
- Four hosts on 10.0.0.0/24, all connected to s1, links limited to 10 Mbit/s:

| Host | IP | Role |
|---|---|---|
| h1 | 10.0.0.1 | Client in the default scenarios |
| h2 | 10.0.0.2 | Attacker in the default scenarios |
| h3 | 10.0.0.3 | Attacker in the default scenarios |
| h4 | 10.0.0.4 | Target server |

These roles are only what the stock scenarios do by default. **The attacking source is a run-time
input, not a property of a host**: `ATTACKERS=h1`, `ATTACKERS=h3,h2` or `ATTACKERS=random` makes
any host the attacker, and the controller treats every source identically. Only the target is
protected from blocking.

- Defined in `topology/topic7.yaml` (profile A). `build_topology.py` rejects any host IP or role that differs from the profile it declares, and re-checks every host after Mininet starts.
- **Topology B** (`topology/topic7_b.yaml`) is the scale-out case for the three-attacker tests: it keeps h1 to h4 exactly as above and adds h5 `10.0.0.5` (attacker 3) and h6 `10.0.0.6` (second legitimate client), so a run on B is directly comparable with the same run on A. Its controller parameters are in `config/dos_guard_b.yaml`. Both configs protect the target only.
- The whole experiment runs inside the VM. No attack traffic leaves the machine.

## Architecture

![Controller architecture](docs/img/controller_architecture.png)

The figure is the Rev. 2 architecture, revised after the instructor's feedback on the design. The repository follows it exactly. An editable copy is in `docs/img/controller_architecture.svg`.

- Control plane: one **Ryu** application, `controller/dos_guard.py` (Ryu 4.34, started with `ryu-manager`), with five modules:
  - Forwarding: learning switch, one flow per source and destination pair so every source has its own packet counter.
  - Statistics: sends a flow-stats request every 1 s and converts counter differences to packets per second (PPS) per source.
  - Detector: learns a 30 s baseline, then flags a source whose PPS stays above the threshold T for k samples in a row. `controller/detector.py` holds this logic with no controller dependency, so it can be unit tested.
  - Mitigator: installs a drop rule for the attacker, sends a barrier request to confirm it, and lets the rule expire so the source is re-evaluated.
  - Logger: writes `samples.csv` (every poll) and `events.csv` (detected, drop sent, drop confirmed, drop expired, port stats).
- Spoofed-source defence: a second detector watches the Packet-In rate per ingress switch port (random spoofed sources make every packet a new flow, so each costs a Packet-In). A port above 100 Packet-Ins per second for k samples gets a port drop rule (priority 110, 60 s), confirmed by barrier. An OpenFlow meter on the table-miss rule caps Packet-Ins at 1000 per second, so the controller cannot be flooded meanwhile. The target's port is never blocked.
- Data plane: Open vSwitch s1 with four flow priorities: 110 port drop, 100 source drop, 10 forward, 0 send to controller (metered).
- Messages: Packet-In, Flow-Mod and flow-stats reply from the switch; flow-stats request, drop Flow-Mod and barrier from the controller.

### Detection logic

![Detection state machine](docs/img/detection_state_machine.png)

- LEARN: 30 s baseline, no blocking.
- MONITOR: poll flow stats, compute PPS per source.
- SUSPECT: PPS above T for k = 3 samples in a row, otherwise the counter resets.
- BLOCK: drop rule for that source address (priority 100, hard timeout 60 s), barrier, log. When the timeout expires the source is evaluated again.
- Threshold: T = max(mean + 3 sigma, 200 pps). The design started the floor at 50 pps; measured runs showed a legitimate iperf client bursting to 123 pps at start and stop (blocked as a false positive at 50), while floods run at about 20,000 pps, so the floor was raised to 200. Detection time is unchanged. Parameters live in `config/dos_guard.yaml`.
- Only the target h4 is excluded (its own SYN-ACK replies would look like an attack). Any other host can be the attacker, in any order, and any host can be blocked. Set the attackers at run time with `ATTACKERS=h3,h2` or `ATTACKERS=random SEED=7`.

### Answers to the instructor's design feedback, as built

| Comment | Answer | Where in the code |
|---|---|---|
| Where are statistics collected? Is all traffic sent to the controller? | On the switch. Each forward rule (priority 10, one per source and destination pair) keeps its own packet counter. The controller sends a flow-stats request every second and receives counters, not packets. Only the first packet of an unknown flow is sent to the controller (table-miss, priority 0); the flood itself is forwarded or dropped inside the switch. An OpenFlow meter on the table-miss rule caps Packet-Ins at 1000 per second, so even a spoofed flood (every packet a new flow) cannot overload the controller, and a second detector blocks the port it comes from. | `_features`, `_packet_in`, `_monitor`, `_flow_stats`, `_detect_port` in `controller/dos_guard.py` |
| How are tcpdump, Wireshark, pandas and matplotlib integrated? | They are deliberately outside the control loop, so a slow capture or plot can never delay a block. `scenario.py` starts tcpdump on the target's switch port and writes `target.pcap` (opened in Wireshark as ground truth). `run_demo.sh` calls `analysis/analyze.py` (pandas, matplotlib) after every run to compute detection time, false blocks and `pps.png` from `samples.csv`, `events.csv` and the pcap. | `scripts/scenario.py`, `scripts/run_demo.sh`, `analysis/analyze.py` |
| The attack source must not be fixed; mitigation must not be fixed per source | The attacker set and order are run-time inputs (`ATTACKERS=h3,h1`, `ATTACKERS=random SEED=7`, `STAGGER_S`). The detector treats every source the same and the drop rule is built from whichever IP it flags. Only the target h4 is excluded. | `config/dos_guard.yaml` (`protected`), `scripts/scenario.py`, `tests/test_detector.py` |
| AI usage not captured | Every AI use is in `docs/AI_USAGE_LOG.md`, one row per use. | `docs/AI_USAGE_LOG.md` |

Known limits, stated up front: (1) the spoofed-source defence blocks a whole ingress port, so if an attacker shared a port with legitimate hosts (a downstream switch) they would be blocked too; in this topology every host has its own port. (2) A legitimate host that stays above T is blocked like any other source, because detection is source-agnostic. Both are discussed in `docs/RUN_BOOK.md`.

### Lab environment

- VM-A sdn-lab: Ubuntu 26.04 LTS (22.04 and 24.04 also work) with Mininet, Open vSwitch, Ryu 4.34, hping3, iperf and tcpdump. Default is everything on this one VM. Build it with `sudo python3 scripts/setup_lab.py`.
- VM-B ryu-ctl: optional controller-only VM on a host-only network.
- VM-C fallback: Ubuntu 22.04 LTS, a spare copy of the same lab in case VM-A breaks.
- **Controller runtime: Ryu 4.34.** Ryu is unmaintained and its last release (4.34) does not run on Python 3.10 or newer, which every current Ubuntu ships. `setup_lab.py` therefore installs a private CPython 3.9 with `uv` (in `/opt/uv-python`), builds Ryu 4.34 with eventlet 0.30.2 and setuptools below 58 in `/opt/ryu-env`, and links `/usr/local/bin/ryu-manager`. The system Python is not changed. This works the same on 22.04, 24.04 and 26.04. `run_demo.sh` always uses `ryu-manager`. os-ken (`setup_lab.py --no-ryu`, `scripts/osken_manager.py`) is kept only as a development fallback and `run_demo.sh` warns if it is used.
- VMware Workstation on each member's computer. Snapshots: clean-install, baseline-working, demo-ready.

## Tools used and who owns them

| Tool | Used for |
|---|---|
| Ubuntu 26.04 VM on VMware Workstation (22.04 fallback VM) | Reproducible lab every member builds and tests in |
| Mininet, Open vSwitch (ovs-ofctl) | Topology, switch s1, flow table inspection |
| Ryu 4.34 (Python 3.9 in `/opt/ryu-env`) | Controller application (detection, mitigation, barrier confirmation, forwarding, statistics, logging) |
| hping3 | Flood traffic from the attacker host(s) (own lab only) |
| iperf, ping | Legitimate traffic and throughput, delay and loss measurement |
| tcpdump, Wireshark | Packet capture and counter checks |
| pandas, matplotlib | Analysis and graphs (`analysis/analyze.py`, `analysis/report_numbers.py`) |
| pytest | Unit and consistency tests |
| Git and GitHub | Shared repository and version control |
| Spreadsheet tracker | Tasks, tests, risks, measurements, AI Usage Log |

## Team roles

Roles as assigned in the design document:

- Majak Aguer, Topology and Environment Lead: Mininet topology, VM build, Open vSwitch configuration, repository setup.
- Vignesh Ganesan, Monitoring and Baseline Lead: forwarding module, flow-statistics collector, baseline, CSV logger.
- Mangesh Bhattacharya, Detection and Mitigation Lead: detector, drop-rule installer, barrier, unblock logic.
- Ali Aldhalimi, Testing, Measurement and Integration Lead: traffic and flood scripts, test matrix, analysis, demo script.

In practice, all implementation, VM builds, testing, evidence collection and documentation in this repository were carried out by Mangesh Bhattacharya, across every role above. The commit history reflects this.

## Progress as a team

- Done: design document, tracker, repository, first implementation of all five controller modules, topology loader, scenario runner, analysis script, VM provisioning and setup guide.
- Verified so far: unit tests, and an end-to-end run on **Ryu 4.34** in a Linux container (userspace Open vSwitch, attackers `h3,h1` in that order): both attackers detected in about 2.8 s, drop rules confirmed by barrier in under 10 ms, 0 false blocks, drop rules expired and released after 60 s. Not yet verified on the team VMs.
- Revision 2 (after instructor feedback on the design): no host is exempt except the target, the attacker set and order are run-time inputs, a pcap is captured per run, and the design document answers each comment. See `docs/INSTRUCTIONS_COMPLIANCE.md`.
- Fixed: flow-stats replies queued behind a busy controller no longer inflate the per-source rate (`min_dt` guard, regression test).
- Compliance with the course instructions is tracked in `docs/INSTRUCTIONS_COMPLIANCE.md`.
- Next: each member builds the lab from `docs/SETUP_GUIDE.md`, runs the scenarios, and records versions and results in the tracker.
- Planned: baseline runs and threshold tuning, five repeats of the key tests, results tables and graphs, demo rehearsals, final package.
- Every use of an AI tool is recorded in the AI Usage Log. AI is not used in the live demo, the Q and A or the individual reports.

## Repository layout

```
controller/   dos_guard.py (Ryu app), detector.py (pure Python)
config/       dos_guard.yaml (topology A), dos_guard_b.yaml (topology B)
topology/     topic7.yaml (profile A), topic7_b.yaml (profile B), build_topology.py
scripts/      setup_lab.py, run_demo.sh, osken_manager.py (dev fallback only), cleanup.sh, show_flows.sh, scenario.py, package.sh
analysis/     analyze.py, report_numbers.py
tests/        test_detector.py, test_analysis.py, test_topology_consistency.py
vm/           Vagrantfile, provision scripts
docs/         SETUP_GUIDE.md, INSTRUCTIONS_COMPLIANCE.md, AI_USAGE_LOG.md, img/
```

## Quick start

`docs/DEMO_DAY.md` is the demo-day checklist and command cheat sheet (every command tested on Ryu). `docs/RUN_BOOK.md` is the end-to-end order of work: VMs, evidence runs, screenshots, report mapping and demo day. See `docs/SETUP_GUIDE.md` for the step-by-step VM setup. On a fresh Ubuntu 26.04 VM:

```
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git && cd sdn-dos-dm
sudo python3 scripts/setup_lab.py          # installs and verifies the lab, prints the version table
python3 -m pytest -q tests                 # expect all tests to pass
sudo ./scripts/run_demo.sh dual            # baseline | single | dual | mixed | triple
sudo ./scripts/run_demo.sh triple          # three attackers, selects topology B automatically
sudo ATTACKERS=h3,h2 ./scripts/run_demo.sh custom   # any hosts, any order
sudo ATTACKERS=h3 ./scripts/run_demo.sh spoof       # spoofed random sources: port block
```

`run_demo.sh <scenario> [kernel|user] [A|B]` — the third argument forces a topology profile.
