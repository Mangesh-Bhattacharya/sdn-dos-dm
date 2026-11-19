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
| h1 | 10.0.0.1 | Legitimate client |
| h2 | 10.0.0.2 | Attack host A |
| h3 | 10.0.0.3 | Attack host B |
| h4 | 10.0.0.4 | Target server |

- Defined in `topology/topic7.yaml`. `build_topology.py` rejects any host IP that differs from this table and re-checks every host after Mininet starts.
- The whole experiment runs inside the VM. No attack traffic leaves the machine.

## Architecture

![Controller architecture](docs/img/controller_architecture.png)

- Control plane: one Ryu application, `controller/dos_guard.py`, with five modules.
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
- BLOCK: drop rule from the source to h4 (priority 100, hard timeout 60 s), barrier, log. When the timeout expires the source is evaluated again.
- Threshold: T = max(mean + 3 sigma, 50 pps). These are starting values to tune from measured baselines. Parameters live in `config/dos_guard.yaml`.
- h1 and h4 are protected and never blocked.

### Lab environment

- VM-A sdn-lab: Ubuntu 22.04 LTS with Mininet, Open vSwitch, Ryu, hping3, iperf and tcpdump. Default is everything on this one VM.
- VM-B ryu-ctl: optional controller-only VM on a host-only network.
- VM-C fallback: Ubuntu 20.04 LTS, used only if Ryu fails. os-ken is the fallback controller library; the code runs on either.
- VirtualBox or VMware on each member's computer. Snapshots: clean-install, baseline-working, demo-ready.

## Tools used and who owns them

| Tool | Used for | Owner (per the design document) |
|---|---|---|
| Ubuntu 22.04 VM, VirtualBox or VMware | Reproducible lab every member builds and tests in | Majak |
| Mininet, Open vSwitch (ovs-ofctl) | Topology, switch s1, flow table inspection | Majak |
| Ryu (os-ken fallback), Python 3 | Controller application | Vignesh (forwarding, statistics, baseline, logger), Mangesh (detector, mitigator) |
| hping3 | Flood traffic from h2 and h3 (own lab only) | Ali |
| iperf, ping | Legitimate traffic and throughput, delay and loss measurement | Ali |
| tcpdump, Wireshark | Packet capture and counter checks | Ali |
| pandas, matplotlib | Analysis and graphs (`analysis/analyze.py`) | Ali |
| pytest | Unit and consistency tests | Mangesh |
| Git and GitHub | Shared repository and version control | Everyone |
| Spreadsheet tracker | Tasks, tests, risks, measurements, AI Usage Log | Ali |

## Team roles

- Majak Aguer, Topology and Environment Lead: Mininet topology, VM build, Open vSwitch configuration, repository setup.
- Vignesh Ganesan, Monitoring and Baseline Lead: forwarding module, flow-statistics collector, baseline, CSV logger.
- Mangesh Bhattacharya, Detection and Mitigation Lead: detector, drop-rule installer, barrier, unblock logic.
- Ali Aldhalimi, Testing, Measurement and Integration Lead: traffic and flood scripts, test matrix, analysis, demo script.

## Progress as a team

- Done: design document, tracker, repository, first implementation of all five controller modules, topology loader, scenario runner, analysis script, VM provisioning and setup guide.
- Verified so far: detector unit tests and an end to end smoke run in a Linux container (userspace OVS). Not yet verified on the team VMs.
- Next: each member builds the lab from `docs/SETUP_GUIDE.md`, runs the scenarios, and records versions and results in the tracker.
- Planned: baseline runs and threshold tuning, five repeats of the key tests, results tables and graphs, demo rehearsals, final package.
- Every use of an AI tool is recorded in the AI Usage Log. AI is not used in the live demo, the Q and A or the individual reports.

## Repository layout

```
controller/   dos_guard.py (Ryu or os-ken app), detector.py (pure Python)
config/       dos_guard.yaml
topology/     topic7.yaml, build_topology.py
scripts/      run_demo.sh, cleanup.sh, show_flows.sh, scenario.py
analysis/     analyze.py
tests/        test_detector.py, test_topology_consistency.py
vm/           Vagrantfile, provision scripts
docs/         SETUP_GUIDE.md, img/
```

## Quick start

See `docs/SETUP_GUIDE.md` for the step-by-step VM setup. Then:

```
sudo ./scripts/run_demo.sh dual      # scenarios: baseline, single, dual, mixed
python3 -m pytest -q tests
```
