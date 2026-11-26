# Interim Report Section: Implementation and Lab Environment
 
Member: Mangesh Bhattacharya. Team 7, MITS 5200G. Topic 7: SDN-based DoS/DDoS detection and mitigation.
Status date: 25 Nov 2026. Updated after the instructor feedback of 22 Nov 2026 and Revision 2 of the design document.
 
> Course rule: the final individual report must be in your own words and must not use AI tools. This file is a factual working draft of what was built, with evidence placeholders. Rewrite it yourself before submitting anything, and log the AI assistance in the AI Usage Log (entries 2 and 3).
 
## 1. Scope of my work
 
Detection and Mitigation Lead as named in the design document: the dos_guard Ryu application (Forwarding, Statistics, Detector, Mitigator, Logger), the Mininet topology, the lab VMs and the one-command demo runner.
 
## 2. Lab environment
 
| Item | Choice | Reason |
|---|---|---|
| VM-A sdn-lab | Ubuntu 26.04.1 LTS, Mininet 2.3.0, Open vSwitch 3.7.1, os-ken 4.1.1, hping3, iperf, tcpdump | Emulation and controller on one VM. Ryu does not build on Python 3.14, so the controller runs on os-ken via `scripts/osken_manager.py` |
| VM-B ryu-ctl | Ubuntu 26.04 LTS, os-ken | Optional controller-only VM on the host-only network |
| VM-C fallback | Ubuntu 22.04 LTS, Ryu 4.34 | Reproduces the runtime the design document originally named |
| Network | Host-only adapter, no bridged NIC | Keeps flood traffic inside the lab |
 
Provisioning: `vm/Vagrantfile`, `vm/provision_vm_a.sh`, `vm/provision_vm_b.sh`; manual steps in `docs/SETUP_GUIDE.md`.
Evidence: `results/lab_versions.txt` (written by `scripts/setup_lab.py`) plus the VM snapshot names. [TO ADD: paste the table and the snapshot screenshot]
 
## 3. Implementation summary
 
- Topology: s1, h1 10.0.0.1, h2 10.0.0.2, h3 10.0.0.3, h4 10.0.0.4 (target), all /24. The roles in the stock scenarios are a default only: the attacking source is a run-time input (`ATTACKERS`), so any host can attack and the controller treats all sources identically. Topology B adds h5 and h6 for the three-attacker case; the loader rejects any other address and re-checks each host after start, 10 Mbit/s links, OpenFlow 1.3, remote controller.
- Forwarding: MAC learning with per-source IPv4 forward flows (priority 10, idle timeout 30 s) and a table-miss rule to the controller (priority 0). ARP is only packet-out, so IP traffic always creates a per-source flow with its own counters.
- Statistics: flow stats and port stats polled every 1 s. Packets per second per source come from counter differences between polls.
- Detector: threshold T = max(mean + 3 sigma, 50 pps) learned over a 30 s baseline. A source is flagged after k = 3 consecutive samples above T. Only the target (h4) is protected, because its own replies would otherwise look like an attack. Every other host, including h1, can be detected and blocked.
- Mitigator: drop rule at priority 100 (flow-mod with an empty instruction list), hard timeout 60 s, OFPFF_SEND_FLOW_REM, followed by a barrier request to confirm installation. Expiry releases the source for re-evaluation.
- Logger: `samples.csv` (per poll, per source) and `events.csv` (detected, drop_sent, drop_confirmed, drop_expired, port_stats).
## 4. What has been verified so far (honest status)
 
| Check | Where | Result |
|---|---|---|
| Detector unit tests | Linux container | 6 of 6 pass |
| Topology file validation | Linux container | Pass |
| End to end dual-attacker run | Linux container, userspace OVS, os-ken, 10 s baseline, 15 s attack | Both sources detected and dropped about 2 s after onset; barrier confirmation 2.2 ms; drop rules visible in `ovs-ofctl dump-flows` |
| VM-A built and verified | Ubuntu 26.04.1 VM, 25 Nov 2026 | `setup_lab.py --check`: 14 of 14 checks pass, `Lab ready.` |
| Same run on team VMs | Not done | [TO DO] |
 
Limits of the container run: userspace datapath, link shaping unavailable (tc qdisc missing), a shortened 10 s baseline. These numbers must not be reported as results. All figures in the final report must come from runs on the team VMs with the 30 s baseline.
 
## 5. Results and analysis (to fill from the VM runs)
 
| Scenario | Command | Detection time | Time to drop confirmed | False blocks | Client recovery |
|---|---|---|---|---|---|
| Baseline | `run_demo.sh baseline` | n/a | n/a | [ ] | [ ] |
| Single attacker | `run_demo.sh single` | [ ] | [ ] | [ ] | [ ] |
| Two attackers | `run_demo.sh dual` | [ ] | [ ] | [ ] | [ ] |
| Mixed (iperf from h1) | `run_demo.sh mixed` | [ ] | [ ] | [ ] | [ ] |
 
Attach: `pps.png`, `events.csv` excerpt, flow table screenshot, Wireshark capture on s1-eth4. Repeat each key run 5 times and report mean and spread.
 
## 6. Known limitations to state honestly
 
- Per-source packet rate cannot separate a spoofed-source flood from many real sources (test 14).
- The hard timeout removes the rule even if the attack continues; the attacker is re-detected after about k seconds.
- Detection granularity is bounded by the 1 s polling interval.
- Throughput, delay and loss measurement scripts are not automated yet.
- A legitimate host that exceeds the threshold T is blocked like any other source, because detection is deliberately source-agnostic. The `mixed` scenario therefore uses a light UDP stream (about 35 pps) rather than a TCP iperf (about 900 pps).
## 7. Reflection prompts (answer in your own words)
 
1. Which parameter (floor, k, timeout) most changed false blocks, and why?
2. What did the barrier reply tell you that the flow-mod alone did not?
3. What would you change for a spoofed-source attack?
 
