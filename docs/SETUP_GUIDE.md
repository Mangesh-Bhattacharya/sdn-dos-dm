# Topic 7 Setup Guide: SDN DoS/DDoS Detection and Mitigation

Team 7, MITS 5200G. Follows the high-level design (1 switch, 4 hosts, remote Ryu controller, OpenFlow 1.3).
Use this lab only on your own isolated VMs. Never point the flood scripts at any other network.

## 0. Architecture to build

| Node | Role | OS | Address |
|---|---|---|---|
| VM-A | Mininet, OVS, hping3, iperf, tcpdump | Ubuntu 22.04 | 192.168.56.10 (host-only) |
| VM-B | Ryu controller (dos_guard.py) | Ubuntu 22.04 | 192.168.56.11 (host-only) |
| VM-C | Fallback lab, Ubuntu 20.04 (Mininet 2.3.0, Python 3.8) | Ubuntu 20.04 | 192.168.56.12 |

Inside Mininet: s1 with h1 10.0.0.1 (legit client), h2 10.0.0.2 and h3 10.0.0.3 (attackers), h4 10.0.0.4 (target). Links 10 Mbit/s. The simplest path is a single VM (VM-A) running controller and Mininet on 127.0.0.1. Use two VMs when you want to match the design figure.

## 1. Option 1: Vagrant (fastest)

1. Install VirtualBox and Vagrant on the host.
2. `git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git && cd sdn-dos-dm/vm`
3. `vagrant up vm-b vm-a` (10 to 15 minutes the first time). Fallback VM: `vagrant up vm-c`.
4. Take snapshots: `vagrant snapshot save vm-a clean-install` and the same for vm-b.

## 2. Option 2: Manual install (no Vagrant)

VM-A and VM-C:
1. Install Ubuntu Server 22.04 (VM-C: 20.04), 4 GB RAM, 2 vCPU, add a second NIC as host-only.
2. `sudo apt update && sudo apt install -y mininet openvswitch-switch hping3 iperf iperf3 tcpdump tshark python3-pip python3-yaml python3-pandas python3-matplotlib git`
3. `sudo systemctl enable --now openvswitch-switch`
4. Verify: `mn --version` and `sudo mn --test pingall` (expect 0% dropped).

VM-B:
1. `sudo apt install -y python3-venv python3-dev build-essential git`
2. `sudo python3 -m venv /opt/ryu-env && sudo /opt/ryu-env/bin/pip install "setuptools<58" wheel "eventlet==0.30.2" ryu==4.34 pyyaml pytest`
3. `sudo ln -sf /opt/ryu-env/bin/ryu-manager /usr/local/bin/ryu-manager`
4. If Ryu fails on your Python, use `pip install os-ken==3.1.1 eventlet` and run `osken-manager` instead. The code supports both.

## 3. Get the code on each VM

`git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git && cd sdn-dos-dm`

## 4. Verify before attacking

1. Unit tests (VM-B): `python3 -m pytest -q tests` (expect 6 passed).
2. Topology file check (VM-A): `python3 topology/build_topology.py --validate`.
3. Connectivity (two-VM case): from VM-A, `ping -c2 192.168.56.11`; on VM-B, `ss -ltn | grep 6653` after the controller starts.

## 5. Run the demo

Single VM:
`sudo ./scripts/run_demo.sh single` (scenarios: baseline, single, dual, mixed). Add `user` as the second argument only if the OVS kernel module is missing.

Two VMs:
1. VM-B: `ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py`
2. VM-A: `sudo CONTROLLER_IP=192.168.56.11 SCEN=dual python3 topology/build_topology.py --script scripts/scenario.py`
3. Second terminal on VM-A: `./scripts/show_flows.sh` to watch priority 100 drop rules appear.

Expected behaviour: baseline 30 s (T = max(mean + 3 sigma, 50 pps)); attack starts; after k = 3 consecutive samples above T the controller installs a drop rule for each attacker (priority 100, empty instruction list, hard timeout 60 s), sends a barrier request, and logs `drop_confirmed`. h1 and h4 are protected and never blocked.

## 6. Collect results

Output goes to `results/<timestamp>_<scenario>/`: `samples.csv`, `events.csv`, `controller.log`, `pps.png`. `analysis/analyze.py` prints detection time, barrier delay and false positives. Capture a Wireshark/tcpdump trace on s1-eth4 (`sudo tcpdump -i s1-eth4 -w results/target.pcap`) for the report evidence.

## 7. Test plan mapping

| Test | How |
|---|---|
| T-01 baseline | `run_demo.sh baseline` |
| Single attacker | `run_demo.sh single` |
| DDoS two attackers | `run_demo.sh dual` |
| Collateral damage | `run_demo.sh mixed` (h1 iperf during flood) |
| Rule expiry and re-detection | rerun attack after 60 s, watch `drop_expired` |
| Port stats | `port_stats` rows in events.csv |

Tests T-06 to T-11 that need other parameters (different floor, k, timeout) are run by editing `config/dos_guard.yaml` and recording the values used.

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Generic Netlink family 'ovs_datapath' does not exist` | OVS kernel module absent | `--datapath user` |
| Switch never connects | Wrong controller IP or port 6653 blocked | `CONTROLLER_IP=...`, `sudo ufw allow 6653/tcp` |
| `RTNETLINK ... Specified qdisc kind is unknown` | tc modules missing, links unshaped | install `linux-modules-extra-$(uname -r)` |
| Ryu import errors | eventlet or setuptools mismatch | pin versions in section 2 or use os-ken |
| Stale state | previous run | `sudo ./scripts/cleanup.sh` |

## 9. Defence notes (security considerations)

- Risk: attack tools running on a bridged network. Mitigation: host-only adapter, no bridged NIC during tests.
- Detection: per-source pps over a learned baseline (NIST SP 800-61 detection phase; MITRE ATT&CK T1498 Network Denial of Service).
- Recovery: hard timeout removes the drop rule; `cleanup.sh` resets the lab; restore the `clean-install` snapshot if the VM is damaged.
- Logging: every detection, drop, barrier confirmation and expiry is written to events.csv.
