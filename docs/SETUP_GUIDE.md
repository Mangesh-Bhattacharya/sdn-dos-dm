# Topic 7 Lab Setup Guide

Team 7, MITS 5200G, Ontario Tech University.
Project: SDN-based denial of service detection and mitigation. Repository: <https://github.com/Mangesh-Bhattacharya/sdn-dos-dm>

`docs/RUN_BOOK.md` is the order of work this guide fits into: VMs, evidence runs, screenshots, report mapping and demo day.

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

Take a VMware snapshot at each of these points: **clean-install**, **baseline-working**,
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

This closes risk 1 in the tracker ("Ryu may not install or run on a newer Python"), and it is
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

### Option 2: VMware Workstation, step by step (what the team uses)

Tested with VMware Workstation 17 on Windows. VMware Player and Fusion use the same screens.
Do **VM-A first**. It is the only VM you need for the demo.

#### VM-A `sdn-lab` (everyone builds this)

1. **Get the ISO.** Download Ubuntu 26.04 LTS (desktop or server) from ubuntu.com.
2. **New VM.** VMware: File, New Virtual Machine, choose *Custom (advanced)*, Next.
3. Hardware compatibility: the current Workstation version. *Installer disc image file (iso)*: browse to the ISO.
4. Guest operating system: *Linux*, version *Ubuntu 64-bit*.
5. Name: `sdn-lab`. Pick a folder on a drive with at least 40 GB free.
6. Processors: **2** processors, 1 core each. Memory: **4096 MB**.
7. Network type: **NAT**. Do not choose *Bridged*: the flood tool must never reach your real network.
8. I/O controller and disk type: leave the defaults. Disk: create a new virtual disk, **30 GB**, store as a single file. Finish.
9. Power on and install Ubuntu. Computer name `sdn-lab`. Tick *install third-party software* if offered.
10. After the first reboot, update and add VMware's guest tools (clipboard, screen resize):

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y open-vm-tools open-vm-tools-desktop git
sudo reboot
```

11. **Snapshot now:** VM menu, Snapshot, Take Snapshot, name it `clean-install`.
12. Get the code and build the lab:

```bash
mkdir -p ~/Documents && cd ~/Documents
git clone https://github.com/Mangesh-Bhattacharya/sdn-dos-dm.git
cd sdn-dos-dm
sudo python3 scripts/setup_lab.py
```

13. The script installs Mininet, Open vSwitch, os-ken, hping3, iperf, tcpdump and the analysis
    libraries, then runs checks and ends with `Lab ready.` Re-check any time without installing:
    `python3 scripts/setup_lab.py --check`. It also writes `results/lab_versions.txt`.
    A `warn` about `linux-modules-extra` is fine if the `tc htb available` check below it says `ok`.
14. Copy the version table into the **Software** sheet of the tracker.
15. Verify: `python3 -m pytest -q tests` (all pass), then `sudo ./scripts/run_demo.sh baseline`.
16. **Snapshot:** `baseline-working`. After a clean rehearsal of every scenario, **Snapshot:** `demo-ready`.

Take snapshots with the VM idle. Never snapshot during a flood.

#### VM-B `ryu-ctl` (optional, controller on its own VM)

Only needed to show the two-host variant of the architecture figure. The demo works without it.

1. Repeat steps 2 to 11 of VM-A with name `ryu-ctl`, **1** processor, **2048 MB**, **20 GB**.
2. Add a host-only network to **both** VM-A and VM-B. In VMware: Edit, Virtual Network Editor,
   keep `VMnet1` (Host-only), subnet `192.168.56.0`, mask `255.255.255.0`, DHCP off.
   Then for each VM: VM, Settings, Add, Network Adapter, *Host-only*.
3. Give each VM a fixed host-only address. Find the new interface name with `ip -br link` (often
   `ens37`), then create `/etc/netplan/60-lab.yaml`:

```yaml
network:
  version: 2
  ethernets:
    ens37:            # use the name you found
      addresses: [192.168.56.11/24]     # VM-A uses 192.168.56.10/24
```

   `sudo chmod 600 /etc/netplan/60-lab.yaml && sudo netplan apply`, then `ping 192.168.56.10` from VM-B.
4. On VM-B: clone the repo and run `sudo python3 scripts/setup_lab.py`.
5. Run it: on VM-B `python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py`,
   on VM-A `sudo CONTROLLER_IP=192.168.56.11 SCEN=dual python3 topology/build_topology.py --script scripts/scenario.py`.
   If the switch never connects, `sudo ufw allow 6653/tcp` on VM-B.

These 192.168.56.x addresses are lab convenience only. The experiment hosts stay h1 to h4 on 10.0.0.0/24.
If your host-only network (VMnet1) uses another subnet, for example 192.168.32.0/24, the 192.168.56.x static addresses still work between VM-A and VM-B, because both adapters sit on the same virtual switch. Only your Windows host cannot reach them, and the project does not need that. The interface names on 26.04 are usually `ens33` (NAT) and `ens34` (host-only); check with `ip -br a` before writing the netplan file.

#### VM-C `fallback` (only if asked, reproduces the design's Ryu runtime)

Same VMware steps as VM-A with the **Ubuntu 22.04 LTS** ISO, name `fallback`. `setup_lab.py` detects
the release and installs Ryu 4.34 in `/opt/ryu-env`. Run the demo exactly as on VM-A.

---

---

## 4. First run: prove the lab works before attacking anything

```bash
cd ~/sdn-dos-dm
python3 -m pytest -q tests                                  # expect all tests to pass (17 at the time of writing)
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
| `custom` | A or B | Exactly the hosts you name in `ATTACKERS`, in that order. | design T-02 to T-04, T-12 |

`triple` selects topology B automatically. To run any other scenario on topology B, pass the
profile: `sudo ./scripts/run_demo.sh dual kernel B`.

### The attacking source is a run-time input

Only the target (h4) is fixed. Any other host can be the attacker, in any order, and the
controller treats every source the same way. The instructor can name the source on the day:

```bash
sudo ATTACKERS=h3 ./scripts/run_demo.sh custom kernel A              # one host, h3
sudo ATTACKERS=h3,h2 STAGGER_S=6 ./scripts/run_demo.sh custom kernel A   # h3 first, h2 six seconds later
sudo ATTACKERS=h1 ./scripts/run_demo.sh custom kernel A              # even the "client" host
sudo ATTACKERS=random SEED=7 ./scripts/run_demo.sh dual kernel B     # two random hosts, seed is logged
```

Each run writes `attackers.json` (who attacked, in what order, with what delay) and `target.pcap`
(tcpdump on the switch port facing h4, started by the scenario script). `analyze.py` uses
`attackers.json` to compute per-source detection time and to count a block of any non-attacking
host as a false block.

**What you should see.** 30 s learning window, in which the controller records packets per second
for every source and sets `T = max(mean + 3*sigma, 50)`. Then the flood starts. After `k = 3`
consecutive samples above T, the controller installs a drop rule matching that source address at
priority 100 with an empty action list and a 60 s hard timeout, sends an OpenFlow barrier request,
and logs `drop_confirmed` when the switch acknowledges it. Only the target is in the `protected`
list (its own SYN-ACK replies would otherwise look like an attack); every other host can be
blocked. When the timeout expires the source is evaluated again.

Watch the flow table live from a second terminal:

```bash
./scripts/show_flows.sh
```

A priority-100 rule with `actions=drop` matching only the attacker's address is the evidence for
workbook test 12.

A legitimate host that sends above T is blocked like any other source (a TCP iperf at 10 Mbit/s is
about 900 packets per second). The `mixed` scenario therefore uses a light UDP iperf (about 35
packets per second). State this limit if asked.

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

`analyze.py` also writes `summary.json` and `pps.png` into the run directory. Detection time is
the first `drop_sent` minus the attack start, both on the controller's clock (`attack_start.txt`
minus the `controller_start` epoch logged in `events.csv`). Runs made before that row existed get
an approximate onset, and the output says so.

The calculations for the report come from two commands:

```bash
python3 analysis/report_numbers.py threshold results/<baseline run>      # mean, sigma, T
python3 analysis/report_numbers.py repeats results/*_A_single            # n, mean, sd, 95% CI over repeats
```

**Evidence folder.** Keep your own copy outside the repository so nothing is committed by accident:

```bash
mkdir -p ~/Documents/team7-evidence/{A_baseline,A_single,A_dual,A_mixed,B_triple,screenshots,captures}
cp -r results/<run directory> ~/Documents/team7-evidence/<A_single|A_dual|...>/
cp results/lab_versions.txt ~/Documents/team7-evidence/
```

**Screenshots to take** (name them so you can find them when writing the report):

| File name | When |
|---|---|
| `setup_check_ok.png` | end of `setup_lab.py --check` |
| `pingall_0pct.png` | `pingall` showing 0% dropped |
| `target_pcap.png` | Wireshark open on `target.pcap`: packets per second at h4 before and after the drop rule |
| `flows_before_attack.png` | `show_flows.sh` before the flood: priority 10 and 0 rules only |
| `flows_after_drop.png` | after detection: `priority=100 ... nw_src=<attacker> actions=drop` |
| `events_csv.png` | `events.csv` with `detected`, `drop_sent`, `drop_confirmed` |
| `analyze_output.png` | `analyze.py` output for the run |
| `pps_plot.png` | `pps.png` for the run |
| `wireshark_target.png` | the capture of `s1-eth4` before and after the drop |
| `snapshots.png` | VMware snapshot manager showing the three snapshots |

Start the packet capture before the attack and stop it with Ctrl+C afterwards. `s1-eth4` only
exists while Mininet is running.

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
| `protected` | addresses that are never blocked | the target only |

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
| A legitimate client gets blocked | Threshold too low for your VM's baseline | Raise `floor_pps` or `k`, re-run the baseline, record what you changed (workbook risk 5) |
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
