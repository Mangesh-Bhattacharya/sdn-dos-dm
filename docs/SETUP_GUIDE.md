# Topic 7 Lab Setup Guide

Team 7, MITS 5200G, Ontario Tech University.
Project: SDN-based denial of service detection and mitigation. Repository: <https://github.com/Mangesh-Bhattacharya/sdn-dos-dm>

**Every member builds this VM themselves.** The demo, the test runs and the evidence for your
individual report all come out of it. Budget about 45 minutes the first time, most of it waiting
on downloads.

> **Lab safety.** Everything runs inside the VM on 10.0.0.0/24. `hping3` is a flood tool: never
> point it at an address outside the Mininet topology, never run the VM on a bridged adapter
> during a test, and never run these scripts on campus or home networks. Use NAT or host-only.

---

## 1. What you are building

| | Topology A (the design) | Topology B (scale-out) |
|---|---|---|
| File | `topology/topic7.yaml` | `topology/topic7_b.yaml` |
| Switch | s1, Open vSwitch, OpenFlow 1.3 | same |
| Hosts | 4 | 6 |
| Client | h1 `10.0.0.1` | h1 `10.0.0.1`, h6 `10.0.0.6` |
| Attacker | h2 `10.0.0.2`, h3 `10.0.0.3` | h2, h3, **h5 `10.0.0.5`** |
| Target | h4 `10.0.0.4` | h4 `10.0.0.4` |
| Links | 10 Mbit/s, 1 ms | same |
| Controller config | `config/dos_guard.yaml` | `config/dos_guard_b.yaml` |
| Covers | design tests T-01 to T-11, workbook tests 1-7, 9-14 | workbook tests 8 and 23 (three attackers) |

h1 to h4 keep the same addresses and roles in both topologies on purpose, so a result measured
on A can be compared directly with the same run on B. `build_topology.py` refuses to start any
topology file whose hosts or roles drift from these tables, and re-checks every address against
Mininet after the network comes up.

### Virtual machines

| VM | Name | Build it? | OS | Size | Purpose |
|---|---|---|---|---|---|
| VM-A | `sdn-lab` | **Yes, everyone** | Ubuntu 26.04 LTS | 2 vCPU, 4 GB RAM, 30 GB | Mininet + Open vSwitch + controller. The whole demo runs here. |
| VM-B | `ryu-ctl` | Optional | Ubuntu 26.04 LTS | 1 vCPU, 2 GB RAM, 20 GB | Controller on a separate host, for the two-VM variant. |
| VM-C | `fallback` | Only if asked | Ubuntu 22.04 LTS | 2 vCPU, 4 GB RAM, 30 GB | Reproduces the exact Ryu 4.34 runtime named in the design document. |

Take a VirtualBox or VMware snapshot at each of these points: **clean-install**, **baseline-working**,
**demo-ready**. If a demo rehearsal breaks the VM, roll back instead of debugging under pressure.

---

## 2. A note on the controller runtime: read this before you install

The design document names **Ryu**. Ryu is no longer maintained, and it does not build or run on
Python 3.12 or newer. **Ubuntu 26.04 ships Python 3.14 and nothing older in its archive**, so Ryu
cannot be installed there at all — not with a pinned `eventlet`, not in a virtualenv.

The replacement is **os-ken**, the OpenStack fork of Ryu. It is actively maintained, packaged in
Ubuntu as `python3-os-ken`, and the API this project uses is identical. `controller/dos_guard.py`
imports whichever is present, so **no controller code changes** — only the command you type:

| Release | Runtime | Command |
|---|---|---|
| Ubuntu 24.04 / 25.10 / **26.04** | os-ken (apt) | `python3 scripts/osken_manager.py` |
| Ubuntu 22.04 and older | Ryu 4.34 in a venv, pinned `eventlet==0.30.2` | `ryu-manager` |

One wrinkle worth knowing, because it will come up in the demo Q&A: os-ken 4.x is packaged for
OpenStack Neutron as a **library only**. It ships no `osken-manager` binary, no `os_ken.cmd`
module and no console-script entry point, so unlike Ryu there is nothing on PATH to start an
application with. `scripts/osken_manager.py` in this repo is that missing launcher — it registers
the same command-line options `ryu-manager` did and hands the app list to
`os_ken.base.app_manager`. `run_demo.sh` picks it automatically, so you rarely type it directly.

This closes risk R-01 in the tracker ("Ryu may not install or run on a newer Python"), and it is
one of the things to be ready to explain in the demo: the design proposed Ryu, testing showed Ryu
cannot run on the current LTS, and the documented fallback — os-ken, already in the design — was
used instead.

---

## 3. Build VM-A

### Option 1: Vagrant (fastest, do this if you already have Vagrant)

On your laptop, not inside a VM:

```bash
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git
cd sdn-dos-dm/vm
vagrant up vm-a                     # 10-15 min on first run
vagrant snapshot save vm-a clean-install
vagrant ssh vm-a
cd /home/vagrant/sdn-dos-dm
```

Optional extras: `vagrant up vm-b` (controller-only VM), `vagrant up vm-c` (Ryu fallback VM).

### Option 2: Manual install

1. Download the **Ubuntu Server 26.04 LTS** ISO.
2. New VM in VirtualBox or VMware: 2 vCPU, 4 GB RAM, 30 GB disk, **NAT or host-only networking —
   not bridged**. Install Ubuntu Server with OpenSSH enabled; no desktop needed.
3. Snapshot it now as **clean-install**.
4. Inside the VM:

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git
cd sdn-dos-dm
sudo python3 scripts/setup_lab.py
```

`setup_lab.py` installs Mininet, Open vSwitch, os-ken, hping3, iperf, tcpdump and the analysis
libraries, enables the Open vSwitch service, then runs eleven checks and prints a version table.
Re-run it any time with `--check` to verify without installing:

```bash
python3 scripts/setup_lab.py --check
```

The run ends with `Lab ready.` or a list of failed checks pointing at section 8 below.

5. **Paste the printed version table into the Software sheet of the tracker** (workbook tasks 2
   and 3 ask for the exact versions, and everyone's must match). It is also saved to
   `results/lab_versions.txt`.
6. Snapshot as **baseline-working**.

---

## 4. First run: prove the lab works before attacking anything

```bash
cd ~/sdn-dos-dm
python3 -m pytest -q tests                                  # expect 15 passed
python3 topology/build_topology.py --validate                               # topology A
python3 topology/build_topology.py --validate --config topology/topic7_b.yaml   # topology B
sudo python3 topology/build_topology.py                     # Mininet CLI, topology A
```

At the Mininet prompt:

```
mininet> pingall          # expect 0% dropped  (workbook test 1)
mininet> exit
```

`pingall` only passes once the controller is running, because the switch has no flows of its own.
If it fails, run the full demo below, which starts the controller for you, or start
`python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py` in a second
terminal first.

Then clean up: `sudo ./scripts/cleanup.sh`

---

## 5. Run the scenarios

One command brings up the controller, the topology and the traffic, then cleans up after itself:

```bash
sudo ./scripts/run_demo.sh <scenario> [kernel|user] [A|B]
```

| Scenario | Topology | What happens | Maps to |
|---|---|---|---|
| `baseline` | A | Clients only, no attack. Learns the baseline and the threshold. | design T-01, workbook test 3 |
| `single` | A | h2 floods h4. | workbook tests 4, 5, 6 |
| `dual` | A | h2 and h3 flood h4 together. | design T-04 |
| `mixed` | A | `dual` flood with an h1 iperf running through it. | design T-05, workbook test 6 |
| `triple` | **B** | h2, h3 and h5 flood at once; h1 and h6 must stay unblocked. | **workbook tests 8, 23** |

`triple` selects topology B automatically. To run any other scenario on topology B, pass the
profile: `sudo ./scripts/run_demo.sh dual kernel B`.

**What you should see.** 30 s learning window, in which the controller records packets per second
for every source and sets `T = max(mean + 3*sigma, 50)`. Then the flood starts. After `k = 3`
consecutive samples above T, the controller installs a drop rule matching that source to h4 at
priority 100 with an empty action list and a 60 s hard timeout, sends an OpenFlow barrier request,
and logs `drop_confirmed` when the switch acknowledges it. Clients and the target are in the
`protected` list and are never blocked. When the timeout expires the source is evaluated again.

Watch the flow table live from a second terminal:

```bash
./scripts/show_flows.sh
```

A priority-100 rule with `actions=drop` matching only the attacker's address is the evidence for
workbook test 12.

### Optional two-VM variant (VM-B)

```bash
# on VM-B
python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py
# on VM-A
sudo CONTROLLER_IP=192.168.56.11 SCEN=dual TOPO=topology/topic7.yaml \
     python3 topology/build_topology.py --script scripts/scenario.py
```

---

## 6. Collect the evidence for your individual report

Each run writes `results/<timestamp>_<profile>_<scenario>/`:

| File | Contents |
|---|---|
| `samples.csv` | every poll: timestamp, source, PPS, threshold, state |
| `events.csv` | `detected`, `drop_sent`, `drop_confirmed`, `drop_expired`, `port_stats` |
| `controller.log` | controller stdout |
| `run_config.yaml` | the exact parameters that run used — this is why runs are reproducible |
| `run_info.txt` | profile, topology file, config file, controller binary |
| `h*_ping.txt` | per-client ping output, for loss during the attack window |

Then:

```bash
python3 analysis/analyze.py results/<the run directory>
```

which prints detection time, barrier delay and false positives. Put detection times into the
**Measurements** sheet and Pass/Fail into the **Tests** sheet of the tracker.

For packet-level evidence, capture the target's switch port during a run:

```bash
sudo tcpdump -i s1-eth4 -w results/target.pcap
```

Repeat the key runs five times (workbook test 11) and report the mean and spread, not one run.

---

## 7. Changing parameters for the boundary tests

Tests T-06 to T-11 need different parameters. Edit `config/dos_guard.yaml` (or
`config/dos_guard_b.yaml` for topology B) and record the values you used — the run copies them
into `run_config.yaml` automatically, so the evidence travels with the result.

| Key | Meaning | Default |
|---|---|---|
| `poll_interval_s` | how often flow and port stats are polled | 1.0 |
| `baseline_s` | learning window before detection starts | 30 |
| `sigma_mult`, `floor_pps` | `T = max(mean + sigma_mult*sigma, floor_pps)` | 3.0, 50 |
| `k` | consecutive samples above T before blocking | 3 |
| `drop_hard_timeout_s` | how long a drop rule lives before re-evaluation | 60 |
| `protected` | addresses that are never blocked | clients and target |

Detection time cannot be shorter than about `k * poll_interval_s`. That is the prediction to state
before the run and then check against the measurement — objective O3 in the design document.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `osken-manager: command not found` | **Expected.** os-ken 4.x ships no manager binary | Use `python3 scripts/osken_manager.py`, or just `run_demo.sh`, which selects it for you |
| `ModuleNotFoundError: No module named 'os_ken'` | controller library not installed | `sudo apt install python3-os-ken`, or re-run `sudo python3 scripts/setup_lab.py` |
| `pip install ryu` fails on Ubuntu 26.04 | Ryu does not support Python 3.12+ | Use os-ken. See section 2. This is expected, not a broken VM. |
| `Generic Netlink family 'ovs_datapath' does not exist` | OVS kernel module absent | Run with the userspace datapath: `sudo ./scripts/run_demo.sh single user` |
| `pingall` shows 100% dropped | Controller not running, so the switch has no flows | Start the controller, or use `run_demo.sh`, which starts it for you |
| Switch never connects to the controller | Wrong IP, or port 6653 blocked | Check `CONTROLLER_IP`; `ss -ltn \| grep 6653`; `sudo ufw allow 6653/tcp` |
| `RTNETLINK ... Specified qdisc kind is unknown` | tc scheduler modules missing, links unshaped | `sudo apt install linux-modules-extra-$(uname -r)` then reboot |
| A legitimate client gets blocked | Threshold too low for your VM's baseline | Raise `floor_pps` or `k`, re-run the baseline, record what you changed (risk R-03 / workbook risk 5) |
| Nothing is ever blocked | Flood rate below the threshold, or baseline learned during the flood | Check `samples.csv` for PPS versus T; make sure the attack starts after the 30 s window |
| Leftover interfaces, "file exists" errors | Previous run not cleaned up | `sudo ./scripts/cleanup.sh`, or `sudo mn -c` |
| VM is wedged before a rehearsal | — | Roll back to the **demo-ready** snapshot |

---

## 9. Security considerations

- **Containment.** Host-only or NAT adapter, never bridged, while flood scripts run. All traffic
  stays on 10.0.0.0/24 inside the VM.
- **Detection.** Per-source packets-per-second against a learned baseline. This maps to the
  detection phase of NIST SP 800-61 and to MITRE ATT&CK T1498, Network Denial of Service.
- **Mitigation by our own code only.** The drop rules are OpenFlow flow entries installed by
  `controller/dos_guard.py`. No host firewall, no `iptables`, no built-in Open vSwitch feature —
  this is a requirement of the Topic 7 brief, and `ovs-ofctl dump-flows` is how you show it.
- **Known limits to state in the report, not hide.** Spoofed source addresses defeat per-source
  blocking (workbook test 14). An attack that stays below the threshold is not detected. The
  controller itself is not defended, which is out of scope by the design.
- **Recovery.** The hard timeout removes a drop rule automatically; `cleanup.sh` resets the lab;
  the **clean-install** snapshot restores the VM.
- **Audit trail.** Every detection, drop, barrier confirmation and expiry is timestamped in
  `events.csv`, and every run keeps the exact configuration that produced it.

---

## 10. Checklist before you say you are done

- [ ] `python3 scripts/setup_lab.py --check` ends with `Lab ready.`
- [ ] Version table pasted into the Software sheet of the tracker
- [ ] `python3 -m pytest -q tests` passes
- [ ] `pingall` shows 0% dropped on both topologies
- [ ] `baseline`, `single`, `dual`, `mixed` and `triple` all run end to end
- [ ] A priority-100 drop rule matching only an attacker seen in `ovs-ofctl dump-flows`
- [ ] Detection times recorded in the Measurements sheet, Pass/Fail in the Tests sheet
- [ ] Snapshots taken: clean-install, baseline-working, demo-ready
- [ ] Any AI tool use logged in the AI Usage Log sheet at the time you used it
