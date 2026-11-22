# Final Project Instructions: compliance map

Each requirement in the course document "MITS 5200G Final Project Instructions" is mapped to where it is met in this repository. Status values are Done, Partial or Open. Nothing is marked Done without a file or a result behind it.

| # | Requirement | Where it is met | Status |
|---|---|---|---|
| 1 | Teams of four, equal participation | Roles in README; per-member tasks in the tracker | Done |
| 2 | Simulate a networking function in an SDN emulation environment | Topic 7: DoS detection and mitigation, Mininet + Open vSwitch + external controller | Done |
| 3 | Topic from the advertised list, design proposal submitted | Design document (Team7_Topic7_High_Level_Design) | Done |
| 4 | Mininet preferred; feasibility and versions checked | `scripts/setup_lab.py` prints the version table; Mininet 2.3.0, OVS 3.7.1, OpenFlow 1.3 | Done |
| 5 | External controller, written in a language suited to it | `controller/dos_guard.py` (Python, os-ken or Ryu) | Done |
| 6 | Run-time environment that shows the objective in action | `scripts/run_demo.sh` scenarios baseline, single, dual, mixed, triple | Done on container, VM runs pending |
| 7 | Traffic generation with iperf or Linux tools | iperf, ping, hping3 in `scripts/scenario.py` | Done |
| 8 | Group deliverable 1: design document with topologies, controller, external applications, test plan | Design document; topology files `topology/*.yaml` | Done, divergence note below |
| 9 | Group deliverable 2: topology files and script code, without the Mininet VM | This repository (no VM image committed) | Done |
| 10 | Group deliverable 3: PowerPoint for presentation day | Team task, not in this repository | Open |
| 11 | AI Usage Log as a separate file | `docs/AI_USAGE_LOG.md` (and the AI Log sheet in the tracker) | Partial: each member must complete their own entries |
| 12 | Individual report sections a to e | Written personally by each member; no AI prose | Open (member task) |
| 13 | Individual reports not copied from design document or slides | Member task; similarity checked by the instructor | Open (member task) |
| 14 | Live demo and Q and A without AI | Rehearse from the `demo-ready` VM snapshot | Open |
| 15 | Code written by the team, not copied | Detector, mitigator, analysis and tests are team code; libraries (Mininet, OVS, os-ken) are the platform | Done |

## Known divergences from the design document

Disclose these to the instructor rather than letting them surface in Q and A.

1. The design document names Ryu on an Ubuntu 22.04 era VM. The team VMs run Ubuntu 26.04 with Python 3.12 or newer, where Ryu does not build, so the controller runs on os-ken (the maintained fork with the same application API). `scripts/osken_manager.py` is the launcher. Ubuntu 22.04 with Ryu 4.34 is kept as the fallback VM (VM-C in the setup guide).
2. A second topology B (six hosts, three attackers) was added to test the triple-source case. Topology A is unchanged and remains the primary demo.
3. The tracker lists 35 tasks and the design document lists 42. The tracker is the working list; the design document counts sub-steps.

## Evidence checklist per member

- Version table from `results/lab_versions.txt`
- `analyze.py` output and `pps.png` for each scenario, five repeats for the key runs
- Screenshots listed in the evidence section of `docs/SETUP_GUIDE.md`
- Own AI Usage Log entries with prompt, how the output was used and how it was verified
