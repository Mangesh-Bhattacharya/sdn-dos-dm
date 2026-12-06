# Final Project Instructions: compliance map

Each requirement in the course document "MITS 5200G Final Project Instructions" is mapped to where it is met in this repository. Status values are Done, Partial or Open. Nothing is marked Done without a file or a result behind it.

| # | Requirement | Where it is met | Status |
|---|---|---|---|
| 1 | Teams of four, equal participation | Roles in README; per-member tasks in the tracker | Partial: roles were assigned, but contribution was not equal (see README, Team roles); the commit history shows who did the work |
| 2 | Simulate a networking function in an SDN emulation environment | Topic 7: DoS detection and mitigation, Mininet + Open vSwitch + external controller | Done |
| 3 | Topic from the advertised list, design proposal submitted | Design document (Team7_Topic7_High_Level_Design) | Done |
| 4 | Mininet preferred; feasibility and versions checked | `scripts/setup_lab.py` prints the version table; Mininet 2.3.0, OVS 3.7.1, OpenFlow 1.3 | Done |
| 5 | External controller, written in a language suited to it | `controller/dos_guard.py`, a Ryu 4.34 application in Python, started with `ryu-manager` | Done |
| 6 | Run-time environment that shows the objective in action | `scripts/run_demo.sh` scenarios baseline, single, dual, mixed, triple, custom | Done on Ryu 4.34 on the Ubuntu 26.04.1 LTS VM, kernel OVS (README Section 11.3) |
| 7 | Traffic generation with iperf or Linux tools | iperf, ping, hping3 in `scripts/scenario.py` | Done |
| 8 | Group deliverable 1: design document with topologies, controller, external applications, test plan | `docs/Team7_Topic7_High_Level_Design_Rev2.docx` (Revision 2); topology files `topology/*.yaml` | Done. Revision 1 scored 4/10: see the feedback table below |
| 9 | Group deliverable 2: topology files and script code, without the Mininet VM | This repository (no VM image committed) | Done |
| 10 | Group deliverable 3: PowerPoint for presentation day | Team task, not in this repository | Open |
| 11 | AI Usage Log as a separate file | `docs/AI_USAGE_LOG.md` (and the AI Log sheet in the tracker) | Partial: each member must complete their own entries |
| 12 | Individual report sections a to e | Written personally by each member; no AI prose | Open (member task) |
| 13 | Individual reports not copied from design document or slides | Member task; similarity checked by the instructor | Open (member task) |
| 14 | Live demo and Q and A without AI | Rehearse from the `demo-ready` VM snapshot | Open |
| 15 | Code written by the team, not copied | Detector, mitigator, analysis and tests are team code; libraries (Mininet, OVS, Ryu) are the platform | Done |

## Known divergences from the design document

Disclose these to the instructor rather than letting them surface in Q and A.

1. Resolved. The controller runs on Ryu 4.34 as the design names, on every VM. Because Ryu fails on Python 3.10 and newer, `setup_lab.py` builds it on a private Python 3.9 in `/opt/ryu-env`. An earlier revision ran on os-ken; that is now a development fallback only and `run_demo.sh` warns if it is used.
2. A second topology B (six hosts, three attackers) was added to test the triple-source case. Topology A is unchanged and remains the primary demo.
3. The tracker lists 35 tasks and the design document lists 42. The tracker is the working list; the design document counts sub-steps.

## Evidence checklist per member

- Version table from `results/lab_versions.txt`
- `analyze.py` output and `pps.png` for each scenario, five repeats for the key runs
- Screenshots listed in the evidence section of `docs/SETUP_GUIDE.md`
- Own AI Usage Log entries with prompt, how the output was used and how it was verified

## Instructor feedback on the design (Attempt 1, 22 November 2026, 4/10)

| # | Comment | What was wrong | Change made | Where |
|---|---|---|---|---|
| 1 | Identifiers such as R-05, R-10, T33 indicate AI use not captured in the AI statement | True: the tracker was AI-drafted and the statement said only "Entry 1" | Full disclosure in the AI statement and in the log; every member logs their own use | design Section 12, `docs/AI_USAGE_LOG.md`, AI Log sheet |
| 2 | How are tcpdump, Wireshark, pandas, matplotlib integrated into the controller? | They were listed with no role | Stated plainly: outside the control loop. tcpdump is started by `scenario.py` and writes `target.pcap`; `analyze.py` runs at the end of `run_demo.sh`, reads the pcap to count attacker packets that reached the target after the drop was confirmed, and plots `pps.png` | design Section 4, Rev. 2 architecture figure, `scripts/scenario.py`, `analysis/analyze.py` |
| 3 | Where are statistics collected? Is all traffic sent to the controller? | Not stated | Switch keeps per-flow counters, controller polls them; only table-miss first packets reach the controller. Spoofed random sources are a stated limit | design Section 3.1 |
| 4 | Attack source must not be fixed; mitigation must not be fixed per source | Real defect: h1 was on the `protected` list and the scenario always fired h2 then h3 | `protected` is the target only; `ATTACKERS`, `random` and `STAGGER_S` select the sources; unit test over every order; `attackers.json` drives the false-block count | `controller/dos_guard.py`, `config/*.yaml`, `scripts/scenario.py`, `analysis/analyze.py`, `tests/` |

Known limit created by comment 4: a legitimate host above the threshold T is blocked like any other source. The floor of T was raised from 50 to 200 pps after the mixed run measured a legitimate UDP iperf bursting to 123 pps; with it the mixed, spoof and dual runs have 0 false blocks.

Beyond the feedback: spoofed-source floods (`hping3 --rand-source`) are detected by Packet-In rate per ingress port and blocked by a port drop rule, and an OpenFlow meter caps Packet-Ins at 1000 per second (`scenario spoof`).
