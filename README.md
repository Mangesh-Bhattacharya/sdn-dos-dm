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

- Control plane: one controller application, `controller/dos_guard.py`, with five modules. It runs on os-ken (Ubuntu 24.04 and newer) or Ryu (22.04 and older) without code changes.
  - Forwarding: learning switch, one flow per source and destination pair so every source has its own packet counter.
  - Statistics: sends a flow-stats request every 1 s and converts counter differences to packets per second (PPS) per source.
  - Detector: learns a 30 s baseline, then flags a source whose PPS stays above the threshold T for k samples in a row. `controller/detector.py` holds this logic with no controller dependency, so it can be unit tested.
  - Mitigator: installs a drop rule for the attacker, sends a barrier request to confirm it, and lets the rule expire so the source is re-evaluated.
  - Logger: writes `samples.csv` (every poll) and `events.csv` (detected, drop sent, drop confirmed, drop expired, port stats).
- Data plane: Open vSwitch s1 with three flow priorities: 100 drop, 10 forward, 0 send to controller.
- Messages: Packet-In, Flow-Mod and flow-stats reply from the switch; flow-stats request, drop Flow-Mod and barrier from the controller.

### Detection logic

![Detection state machine](docs/img/detection_state_machine.png)

- LEARN: 30 s baseline, no blocking.
- MONITOR: poll flow stats, compute PPS per source.
- SUSPECT: PPS above T for k = 3 samples in a row, otherwise the counter resets.
- BLOCK: drop rule for that source address (priority 100, hard timeout 60 s), barrier, log. When the timeout expires the source is evaluated again.
- Threshold: T = max(mean + 3 sigma, 50 pps). These are starting values to tune from measured baselines. Parameters live in `config/dos_guard.yaml`.
- Only the target h4 is excluded (its own SYN-ACK replies would look like an attack). Any other host can be the attacker, in any order, and any host can be blocked. Set the attackers at run time with `ATTACKERS=h3,h2` or `ATTACKERS=random SEED=7`.
- Statistics are collected on the switch (per-flow counters) and polled by the controller once per second. Only the first packet of an unknown flow reaches the controller, not the traffic.
- tcpdump, Wireshark, pandas and matplotlib sit outside the controller: tcpdump records `target.pcap` as independent ground truth, pandas and matplotlib analyse the logs after each run.

### Lab environment

- VM-A sdn-lab: Ubuntu 26.04 LTS with Mininet, Open vSwitch, os-ken, hping3, iperf and tcpdump. Default is everything on this one VM. Build it with `sudo python3 scripts/setup_lab.py`.
- VM-B ryu-ctl: optional controller-only VM on a host-only network.
- VM-C fallback: Ubuntu 22.04 LTS, used only to reproduce the exact Ryu 4.34 runtime named in the design document.
- **Controller runtime.** The design proposed Ryu. Ryu is unmaintained and does not build on Python 3.12 or newer, and Ubuntu 26.04 ships only Python 3.14, so the lab runs on **os-ken**, the maintained OpenStack fork already named as the design's fallback (tracker risk 1). `controller/dos_guard.py` imports either library, so no controller code changed. os-ken 4.x is a library only and ships no manager binary, so `scripts/osken_manager.py` is the launcher that replaces `ryu-manager`; `run_demo.sh` selects it automatically.
- VMware Workstation on each member's computer. Snapshots: clean-install, baseline-working, demo-ready.

## Tools used and who owns them

| Tool | Used for | Built and run by |
|---|---|---|
| Ubuntu 26.04 VM on VMware Workstation (22.04 fallback VM) | Reproducible lab every member builds and tests in | Mangesh |
| Mininet, Open vSwitch (ovs-ofctl) | Topology, switch s1, flow table inspection | Mangesh |
| os-ken (Ryu on 22.04 and older), Python 3 | Controller application (detection, mitigation, barrier confirmation, forwarding, statistics, logging) | Mangesh |
| hping3 | Flood traffic from the attacker host(s) (own lab only) | Mangesh |
| iperf, ping | Legitimate traffic and throughput, delay and loss measurement | Mangesh |
| tcpdump, Wireshark | Packet capture and counter checks | Mangesh |
| pandas, matplotlib | Analysis and graphs (`analysis/analyze.py`, `analysis/report_numbers.py`) | Mangesh |
| pytest | Unit and consistency tests | Mangesh |
| Git and GitHub | Shared repository and version control | Mangesh |
| Spreadsheet tracker | Tasks, tests, risks, measurements, AI Usage Log | Mangesh |

## Team roles

Roles as assigned in the design document:

- Majak Aguer, Topology and Environment Lead: Mininet topology, VM build, Open vSwitch configuration, repository setup.
- Vignesh Ganesan, Monitoring and Baseline Lead: forwarding module, flow-statistics collector, baseline, CSV logger.
- Mangesh Bhattacharya, Detection and Mitigation Lead: detector, drop-rule installer, barrier, unblock logic.
- Ali Aldhalimi, Testing, Measurement and Integration Lead: traffic and flood scripts, test matrix, analysis, demo script.

In practice, all implementation, VM builds, testing, evidence collection and documentation in this repository were carried out by Mangesh Bhattacharya, across every role above. The commit history reflects this.

## Progress as a team

- Done: design document, tracker, repository, first implementation of all five controller modules, topology loader, scenario runner, analysis script, VM provisioning and setup guide.
- Verified so far: detector unit tests and an end to end smoke run in a Linux container (userspace OVS). Not yet verified on the team VMs.
- Revision 2 (after instructor feedback on the design): no host is exempt except the target, the attacker set and order are run-time inputs, a pcap is captured per run, and the design document answers each comment. See `docs/INSTRUCTIONS_COMPLIANCE.md`.
- Fixed: flow-stats replies queued behind a busy controller no longer inflate the per-source rate (`min_dt` guard, regression test).
- Compliance with the course instructions is tracked in `docs/INSTRUCTIONS_COMPLIANCE.md`.
- Next: each member builds the lab from `docs/SETUP_GUIDE.md`, runs the scenarios, and records versions and results in the tracker.
- Planned: baseline runs and threshold tuning, five repeats of the key tests, results tables and graphs, demo rehearsals, final package.
- Every use of an AI tool is recorded in the AI Usage Log. AI is not used in the live demo, the Q and A or the individual reports.

## Repository layout

```
controller/   dos_guard.py (Ryu or os-ken app), detector.py (pure Python)
config/       dos_guard.yaml (topology A), dos_guard_b.yaml (topology B)
topology/     topic7.yaml (profile A), topic7_b.yaml (profile B), build_topology.py
scripts/      setup_lab.py, osken_manager.py, run_demo.sh, cleanup.sh, show_flows.sh, scenario.py, package.sh
analysis/     analyze.py, report_numbers.py
tests/        test_detector.py, test_analysis.py, test_topology_consistency.py
vm/           Vagrantfile, provision scripts
docs/         SETUP_GUIDE.md, INSTRUCTIONS_COMPLIANCE.md, AI_USAGE_LOG.md, img/
```

## Quick start

`docs/REPORT_GUIDE_MANGESH.md` maps evidence to the individual report. `docs/RUN_BOOK.md` is the end-to-end order of work: VMs, evidence runs, screenshots, report mapping and demo day. See `docs/SETUP_GUIDE.md` for the step-by-step VM setup. On a fresh Ubuntu 26.04 VM:

```
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git && cd sdn-dos-dm
sudo python3 scripts/setup_lab.py          # installs and verifies the lab, prints the version table
python3 -m pytest -q tests                 # expect all tests to pass
sudo ./scripts/run_demo.sh dual            # baseline | single | dual | mixed | triple
sudo ./scripts/run_demo.sh triple          # three attackers, selects topology B automatically
sudo ATTACKERS=h3,h2 ./scripts/run_demo.sh custom   # any hosts, any order
```

`run_demo.sh <scenario> [kernel|user] [A|B]` — the third argument forces a topology profile.
