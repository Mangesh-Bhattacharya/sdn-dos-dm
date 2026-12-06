# Team 7 demo day: checklist and command cheat sheet

**Slot:** Wednesday 9 December 2026, 1:50 PM, room SIR4150 (Team 7, Denial of Service Attacks).
**Project:** SDN-Based Denial of Service Attack Detection and Mitigation (Ryu + Mininet).
**Repo on the demo machine:** `~/github/sdn-dos-dm` (Ubuntu under Windows Terminal; the kernel datapath works there, as the 5 Dec runs show).

Every command below was run on Ryu 4.34 with Mininet and Open vSwitch before it was written
here. All commands run inside the Ubuntu VM, from the repository folder:

```bash
cd ~/github/sdn-dos-dm
```

---

## 0. The run sheet (format from the instructor's announcement)

The slot is about 35 minutes: a 5-minute presentation (2 slides at most), a 15-minute **live**
demo, then 10 to 15 minutes of questions in which the instructor may ask **any** member to change
a demo parameter. A recorded video instead of the live demo loses the whole demo mark (15%).
If something fails live, keep going and explain what broke and why (section 9).

| Time | What | Who drives |
|---|---|---|
| 1:35 PM at the latest (15 min before 1:50) | In SIR4150; laptop on the projector; Terminals 1, 2 and 3 running (section 4) so the 30 s baseline is learned. A member attending online is already connected | Lead |
| 0:00 to 2:30 | Slide 1, how it works | Speaker A |
| 2:30 to 5:00 | Slide 2, what it did on our VM | Speaker B |
| 5:00 to 20:00 | Live demo, section 5 (timed steps) | Lead at the keyboard, Speaker C narrates |
| 20:00 to 35:00 | Questions and live changes: sections 6, 8 and 10. Whoever is asked types | Everyone |

Every member must be able to do sections 5, 6 and 8.4 alone: rehearse with each person at the
keyboard in turn.

---

## 1. Machines

| What | How many | Notes |
|---|---|---|
| Laptop running VMware with **VM-A `sdn-lab`** | **1 (required)** | Everything runs inside this one VM: controller, switch, four hosts. Give the VM 4 vCPU and 8 GB RAM if the laptop allows (minimum 2 vCPU, 4 GB). |
| Backup laptop with a copy of VM-A | 1 (strongly recommended) | Same VM, exported as an OVA, already set up and tested. Use it only if the main laptop fails. |
| VM-B `ryu-ctl` (controller on a second VM) | 0 | Not used in the demo: it adds a network link that can fail live. Mention it as an option only. |
| HDMI or USB-C display adapter, charger | 1 each | Test them on the room projector if you can. |

No internet is needed during the demo. Ryu, Mininet and all tools are installed in the VM beforehand.

---

## 2. Team roles (the instructor may call on anyone, so everyone rehearses every part)

| Person | Leads | Also able to do |
|---|---|---|
| Mangesh (lead, most experienced) | Setup and first test (instructor's request); architecture slides | Everything |
| Teammate 2 | Problem and topology slides; Terminal 2 (Mininet) commands | Launch any attack |
| Teammate 3 | Detection and mitigation slides; reading Terminal 1 (controller output) aloud | Change a parameter live (section 6) |
| Teammate 4 | Results, limitations and Q&A lead; flow table (Terminal 3) | Unblock a host, show logs |

Fill in names when the team confirms. Each person must be able to do sections 4, 5 and 6 without help.

---

## 3. Checklists

### 3.1 Before 9 December (in order)

- [ ] Confirm slot (1:50 PM, SIR4150) and roles with all four members, in writing.
- [ ] On VM-A, get the latest code and install Ryu (needs internet, takes 5 to 10 minutes):
  ```bash
  cd ~/github/sdn-dos-dm
  git pull
  sudo python3 scripts/setup_lab.py          # installs Ryu 4.34, Mininet, OVS, hping3, tcpdump
  sudo python3 scripts/setup_lab.py --check  # every row must say ok
  ryu-manager --version                      # must print: ryu-manager 4.34
  ```
- [ ] Run the unit tests: `python3 -m pytest -q tests` (27 passed).
- [ ] Run every scripted scenario once (section 7) and keep the `results/` folders as evidence.
- [ ] Rehearsal 1: the full slot (section 0) with all four members and a timer: 5 min slides, 15 min demo, 10 min of questions where someone else picks what to change.
- [ ] Rehearsal 2: the instructor's surprises. Someone else picks the attacker, the flood type and
      a parameter to change; whoever is called on runs it from this sheet.
- [ ] Rehearse one failure: kill the controller mid-demo and explain what happens (section 9).
- [ ] Take a VMware snapshot of the working VM ("demo-ready"). Export an OVA to the backup laptop.
- [ ] Slides finished and exported to PDF on two devices and a USB stick.
- [ ] Print this sheet (two copies).

### 3.2 Morning of 9 December

- [ ] Laptop charged, VM boots, `ryu-manager --version` and `sudo mn --version` work.
- [ ] `sudo ./scripts/cleanup.sh` (removes anything left over).
- [ ] Do one quick live run (section 5, steps 1 to 4), then clean up again.
- [ ] Set terminal font large (Ctrl + Shift + plus, three times) so the back row can read it.

### 3.3 In the room (arrive 1:30 PM, 20 minutes before the slot)

- [ ] Connect to the projector, mirror the display, open the slides.
- [ ] Open three terminals in the VM, all in `~/github/sdn-dos-dm`, and run `sudo -v` once.
- [ ] Start Terminal 1 and Terminal 2 (section 5, step 1) **before** you are called, so the
      30-second baseline is already learned when the demo begins.

---

## 4. Setup commands (Terminal 1, 2, 3)

```bash
# Every terminal
cd ~/github/sdn-dos-dm
sudo ./scripts/cleanup.sh                     # clean start (only once, in Terminal 1)

# Terminal 1: the Ryu controller (start this first)
sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py

# Terminal 2: the Mininet topology (h1, h2, h3, h4 on switch s1, 10 Mbit/s links)
sudo python3 topology/build_topology.py
#   if it says the openvswitch kernel module is missing:
sudo python3 topology/build_topology.py --datapath user

# Terminal 3: live flow table of the switch, refreshed every second
sudo ./scripts/show_flows.sh
```

Terminal 1 prints every controller event in colour as it happens:

| Line | Meaning |
|---|---|
| `SWITCH_CONNECTED dpid=1` | s1 connected over OpenFlow 1.3 |
| `TABLE_MISS meter=on, 1000 pps` | table-miss rule installed, Packet-Ins capped at 1000/s |
| `BASELINE_LEARNED threshold T=200 pps` | 30 s of normal traffic learned; detection now on |
| `DETECTED 10.0.0.3 pps=22527 thr=200` | a source stayed above T for k = 3 samples |
| `DROP_SENT` / `DROP_CONFIRMED barrier_ms=3.2` | drop rule sent, and confirmed by the switch |
| `DETECTED 10.0.0.4` then `SKIP_PROTECTED` | the target's own replies; never blocked, by design |
| `PORT_DETECTED 1:2 packet_in_pps=968` | spoofed flood on switch port 2 |
| `PORT_DROP_CONFIRMED` | that port is blocked (priority 110) |
| `DROP_EXPIRED dropped_pkts=420348` | block released after 60 s; source watched again |

---

## 5. The 15-minute live demo (use this on 9 December)

Type these at the `mininet>` prompt in Terminal 2. Terminals were started before the slot, so
`BASELINE_LEARNED` is already in Terminal 1. Times are from the start of the demo.

```text
# 1. (0:00 to 1:30) Show the network
nodes
net
pingall                                   # 0% dropped: everyone reaches everyone

# 2. (1:30 to 2:00) Normal traffic to the target, before the attack
h1 ping -c 5 10.0.0.4                     # 0% loss

# 3. (2:00 to 4:00) Attack: ask the instructor to pick ANY host except h4
h3 hping3 -S -p 80 --flood 10.0.0.4 &     # TCP SYN flood from h3
#    Terminal 1 within about 3 s: DETECTED 10.0.0.3 ... DROP_CONFIRMED
#    Terminal 3: priority=100,ip,nw_src=10.0.0.3 actions=drop, n_packets climbing

# 4. (4:00 to 5:30) Mitigation works: legitimate client fine, attacker cut off
h1 ping -c 5 10.0.0.4                     # 0% loss
h3 ping -c 3 10.0.0.4                     # 100% loss: h3 is blocked

# 5. (5:30 to 7:30) A second attacker, different order and flood type
h2 hping3 --udp -p 53 --flood 10.0.0.4 &  # UDP flood, also blocked
h1 hping3 --icmp --flood 10.0.0.4 &       # ICMP flood: even the "client" can attack

# 6. (7:30 to 9:30) Spoofed random source addresses (the hard case)
h2 hping3 -S -p 80 --flood --rand-source 10.0.0.4 &
#    Terminal 1: PORT_DETECTED 1:2 ... PORT_DROP_CONFIRMED
#    Terminal 3: priority=110,in_port=2 actions=drop

# 7. (9:30 to 10:00) Stop the attacks
h1 pkill hping3
h2 pkill hping3
h3 pkill hping3
#    after 60 s Terminal 1 shows DROP_EXPIRED and traffic from that host flows again

# 8. (10:00 to 11:00) Unblock a host by hand, then show it is reachable again
sh ovs-ofctl -O OpenFlow13 --strict del-flows s1 "priority=100,ip,nw_src=10.0.0.3"
h3 ping -c 3 10.0.0.4

# 9. (11:00 to 13:30) Change a parameter live (Terminal 1, section 6), then attack again
#    Terminal 1: Ctrl + C, then
#      sed -i 's/^k: .*/k: 5/; s/^baseline_s: .*/baseline_s: 10/' config/dos_guard.yaml
#      sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py
#    wait for BASELINE_LEARNED (10 s), then from a host that is not blocked:
h1 hping3 -S -p 80 --flood 10.0.0.4 &     # DETECTED now needs 5 samples: about 5 s instead of 3
h1 pkill hping3

# 10. (13:30 to 15:00) Evidence outside the control loop
h4 tcpdump -n -i h4-eth0 -c 5             # packets reaching the target right now
sh grep -v port_stats results/events.csv | tail -15
exit
```

Afterwards: `git checkout config/dos_guard.yaml` to restore the defaults.

Then stop Terminal 1 (Ctrl + C) and Terminal 3 (Ctrl + C), and run `sudo ./scripts/cleanup.sh`.

Note: once a host is blocked, it cannot reach h4 for 60 seconds. Pick the next attacker from
hosts that are not blocked, or unblock by hand (section 8.4).

---

## 5A. Short version (only if the demo has to be cut down)

Start before the slot, so detection is already active when you begin:

```bash
cd ~/github/sdn-dos-dm && sudo ./scripts/cleanup.sh
sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py   # Terminal 1: wait for BASELINE_LEARNED
sudo python3 topology/build_topology.py                                 # Terminal 2
sudo ./scripts/show_flows.sh                                            # Terminal 3
```

Then, at the `mininet>` prompt:

```text
# 1. (30 s) the network works
pingall

# 2. (1 min) the panel picks ANY host except h4; it floods the target
h3 hping3 -S -p 80 --flood 10.0.0.4 &
#    point at Terminal 1: DETECTED ... DROP_CONFIRMED (about 3 s)
#    point at Terminal 3: priority=100 ... nw_src=10.0.0.3 actions=drop, n_packets climbing

# 3. (1 min) the client is fine, the attacker is cut off
h1 ping -c 3 10.0.0.4          # 0% loss
h3 ping -c 3 10.0.0.4          # 100% loss

# 4. (1.5 min) spoofed random sources from a host that is not blocked
h2 hping3 -S -p 80 --flood --rand-source 10.0.0.4 &
#    Terminal 1: PORT_DETECTED 1:2 ... PORT_DROP_CONFIRMED;  Terminal 3: priority=110,in_port=2 actions=drop

# 5. (30 s) stop
h2 pkill hping3
h3 pkill hping3
```

If asked to change a setting live, keep the new baseline short so it fits the slot (Terminal 1:
Ctrl + C, then):

```bash
sed -i 's/^k: .*/k: 5/; s/^baseline_s: .*/baseline_s: 10/' config/dos_guard.yaml
sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py   # BASELINE_LEARNED after 10 s, then attack again
git checkout config/dos_guard.yaml                                    # afterwards: back to the defaults
```

Pick a host for the next attack that is not already blocked (a block lasts 60 s).

## 6. "Change a parameter and show the result" (live)

Parameters live in `config/dos_guard.yaml`. Change one, restart only the controller
(Terminal 1); Mininet keeps running and the switch reconnects by itself within a second.
Detection resumes after the new baseline.

```bash
# Terminal 1: Ctrl + C to stop the controller, then one of these:
sed -i 's/^k: .*/k: 5/' config/dos_guard.yaml                           # 5 samples above T before blocking (slower, fewer false alarms)
sed -i 's/^floor_pps: .*/floor_pps: 500/' config/dos_guard.yaml          # raise the minimum threshold
sed -i 's/^sigma_mult: .*/sigma_mult: 2.0/' config/dos_guard.yaml        # more sensitive threshold
sed -i 's/^drop_hard_timeout_s: .*/drop_hard_timeout_s: 15/' config/dos_guard.yaml   # block for 15 s instead of 60
sed -i 's/^baseline_s: .*/baseline_s: 15/' config/dos_guard.yaml         # learn for 15 s instead of 30
sed -i 's/^poll_interval_s: .*/poll_interval_s: 0.5/' config/dos_guard.yaml          # poll twice per second
sed -i 's/^pin_meter_pps: .*/pin_meter_pps: 500/' config/dos_guard.yaml  # tighter cap on Packet-Ins

grep -E '^(k|floor_pps|sigma_mult|drop_hard_timeout_s|baseline_s|poll_interval_s|pin_meter_pps):' config/dos_guard.yaml   # show the values

sudo ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py   # restart; watch BASELINE_LEARNED, then attack again

git checkout config/dos_guard.yaml     # put every value back to the defaults afterwards
```

Rehearsed: with `k: 5` and `drop_hard_timeout_s: 15`, detection took 5 samples and the block
lifted exactly 15 s after it was confirmed.

To protect another host (never blocked, like the target), edit the `protected:` line:
`nano config/dos_guard.yaml` → `protected: ["10.0.0.4", "10.0.0.1"]`.

---

## 7. Scripted scenarios (evidence, and the backup if typing live goes wrong)

Each run takes about 2 minutes, starts and stops everything itself, and prints the results
(detection time, barrier time, false blocks, client ping loss, pcap check).

```bash
sudo ./scripts/run_demo.sh baseline                         # no attack: must show 0 blocks
sudo ./scripts/run_demo.sh single                           # one attacker (h2)
sudo ./scripts/run_demo.sh dual                             # h2 and h3 together
sudo ./scripts/run_demo.sh mixed                            # 2 attackers + legitimate iperf client
sudo ./scripts/run_demo.sh spoof                            # spoofed random sources: port block
sudo ./scripts/run_demo.sh triple                           # topology B: 6 hosts, 3 attackers
sudo ATTACKERS=h3,h1 STAGGER_S=5 ./scripts/run_demo.sh custom   # any hosts, any order, 5 s apart
sudo ATTACKERS=random ./scripts/run_demo.sh dual            # attackers picked at random
sudo ATTACKERS=random SEED=7 ./scripts/run_demo.sh dual     # same random pick every time
sudo ATTACKERS=h1 ./scripts/run_demo.sh spoof               # spoof from a chosen host
sudo SPOOF=1 ./scripts/run_demo.sh dual                     # spoofing on any scenario
sudo ./scripts/run_demo.sh single user                      # if the OVS kernel module is missing

ls -t results/ | head -3                                    # newest run folders
python3 analysis/analyze.py results/<run-folder>            # re-print a run's results
xdg-open results/<run-folder>/pps.png                       # the packets-per-second graph
```

Results measured so far (Ryu 4.34): detection 2.8 to 5.8 s, drop confirmed in under 10 ms
(port blocks under 115 ms), 0 false blocks in every run, spoofed flood blocked with client loss 0%.

---

## 8. Commands the panel is likely to ask for

### 8.1 "Show me the topology / that it is OpenFlow 1.3 / that Ryu is the controller"
```text
mininet> net
mininet> dump
mininet> links
mininet> sh ovs-vsctl show                    # controller tcp:127.0.0.1:6653, is_connected: true
mininet> sh ovs-vsctl get bridge s1 protocols # ["OpenFlow13"]
```
```bash
ryu-manager --version                          # ryu-manager 4.34
ps aux | grep [r]yu-manager
```

### 8.2 "Where are the statistics collected?" (on the switch, not the controller)
```text
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1     # per-flow n_packets / n_bytes counters
mininet> sh ovs-ofctl -O OpenFlow13 dump-ports s1     # per-port counters
mininet> sh ovs-ofctl -O OpenFlow13 dump-meters s1    # meter=1 pktps rate=1000
mininet> sh ovs-ofctl -O OpenFlow13 meter-stats s1    # Packet-Ins that passed the meter
```
The controller asks for these counters once per second; the flood itself never goes to the controller.

### 8.3 "Show the flow rules that block the attacker"
```text
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -E 'priority=(100|110)'
```
- `priority=110,in_port=N actions=drop`: spoofed flood, whole port blocked
- `priority=100,ip,nw_src=10.0.0.X actions=drop`: one source blocked
- `priority=10`: normal forwarding (one per source/destination pair)
- `priority=0`: table-miss → controller (metered)

### 8.4 "Unblock that host now"
```text
mininet> sh ovs-ofctl -O OpenFlow13 --strict del-flows s1 "priority=100,ip,nw_src=10.0.0.3"
mininet> sh ovs-ofctl -O OpenFlow13 --strict del-flows s1 "priority=110,in_port=2"
mininet> h3 ping -c 3 10.0.0.4                         # traffic flows again
```
If the host is still flooding, the controller detects it again within about 3 s.

### 8.5 "Show the packets / use tcpdump or Wireshark"
```text
mininet> h4 tcpdump -n -i h4-eth0 -c 10       # 10 packets arriving at the target
mininet> h4 tshark -i h4-eth0 -c 10           # same, with Wireshark's engine
```
```bash
ls results/<run-folder>/target.pcap           # full capture from a scripted run
tshark -r results/<run-folder>/target.pcap -c 20
wireshark results/<run-folder>/target.pcap &  # if the Wireshark GUI is installed
```

### 8.6 "Show the logs / the numbers behind the graph"
```bash
grep -v port_stats results/events.csv                       # live session events (time, event, source, detail)
tail -f results/samples.csv                                 # pps per source, every second
python3 analysis/analyze.py results/<run-folder>            # scripted run summary
```
In live mode (section 5) the controller writes to `results/events.csv` and `results/samples.csv`;
each scripted run has its own folder.

### 8.7 "Show the code that detects / blocks"
```bash
grep -n "def " controller/dos_guard.py         # every handler
grep -n "def update" -A30 controller/detector.py   # threshold T = max(mean + 3 sigma, floor), k in a row
grep -n "def _detect\b" -A20 controller/dos_guard.py   # drop rule + barrier
grep -n "def _detect_port" -A20 controller/dos_guard.py  # spoofed-source port block
cat config/dos_guard.yaml                     # every parameter
```

### 8.8 "Run your tests"
```bash
python3 -m pytest -q tests                    # 27 passed
python3 topology/build_topology.py --validate # checks the topology file against the design
```

### 8.8a "Can we see it graphically?" (optional live dashboard, read only)
```bash
# Terminal 1, instead of the plain controller command (same detection, plus a web page):
sudo ryu-manager --ofp-tcp-listen-port 6653 --wsapi-host 127.0.0.1 controller/dos_guard.py controller/dashboard.py
# open http://127.0.0.1:8080/ in the VM's browser
# scripted:  sudo GUI=1 ./scripts/run_demo.sh dual
```
The page only calls `DosGuard.snapshot()`; it sends nothing to the switch (`tests/test_dashboard.py`).

### 8.9 "Use a different traffic type / rate"
```text
mininet> h4 iperf -s -u &                                      # UDP server on the target
mininet> h1 iperf -c 10.0.0.4 -u -b 400k -t 20                 # legitimate UDP, about 35 pps: not blocked
mininet> h2 hping3 -S -p 80 -i u1000 10.0.0.4 &                # about 920 pps: above T, blocked in 3 s
mininet> h2 hping3 -S -p 80 -i u100000 10.0.0.4 &              # 10 pps: below T, not blocked
```

---

## 9. Troubleshooting (and what to say if it breaks)

| Symptom | Fix |
|---|---|
| Mininet: `Unable to contact the remote controller` | Start Terminal 1 first, then Terminal 2 |
| `Exception: Error creating interface pair` or `RTNETLINK answers: File exists` | `exit` Mininet, `sudo ./scripts/cleanup.sh`, start again |
| Controller: `Address already in use` (port 6653) | `sudo ./scripts/cleanup.sh`, start again |
| No `DETECTED` line after an attack | Wait for `BASELINE_LEARNED` (30 s after switch connects); check the attack command has `--flood` |
| `ryu-manager: command not found` | `sudo python3 scripts/setup_lab.py` (needs internet; do it before demo day) |
| Openvswitch kernel module error | add `--datapath user` (Mininet) or `user` (run_demo.sh) |
| The whole VM is broken | Restore the "demo-ready" snapshot, or switch to the backup laptop |

**If the controller dies during the demo:** the switch is in `secure` fail mode
(`sh ovs-vsctl get-fail-mode s1`). Rules already installed, including drop rules, keep working
until they time out (forwarding rules after 30 s idle, drop rules after 60 s); nothing new can be
set up until the controller is back. Restart Terminal 1; the switch reconnects by itself.
This is the controller being a single point of failure; production answers are controller
clusters (ONOS, OpenDaylight) or a standby controller.

**If anything fails live** (the instructor's rule): keep going. Say what you built, what you
tried, where it broke and what you think caused it, then show the scripted run's results from
`results/` and the graphs as evidence. That still earns partial credit. Do not play a recorded
video in place of the live demo.

---

## 10. Likely questions and short answers

| Question | Answer |
|---|---|
| Why SDN for this? | The controller sees traffic counters for the whole network and can install a drop rule in milliseconds, without touching the hosts. |
| Where are statistics collected? | In the switch: every forwarding rule counts its own packets. The controller polls the counters every second. Only the first packet of a new flow goes to the controller, capped by a 1000/s meter. |
| How is the threshold chosen? | 30 s baseline, then T = max(mean + 3 sigma, 200 pps). The floor started at 50 pps; a legitimate iperf burst to 123 pps was blocked, so it was raised to 200. Floods run at about 20,000 pps. |
| Why k = 3? | One sample above T can be a burst; three in a row (3 s) is sustained. Shown live by changing k. |
| Is the attacker fixed? | No. Any host except the target, any order, chosen at run time (live or `ATTACKERS=random`). |
| Why is the target never blocked? | Its SYN-ACK replies to a flood look like a flood. Blocking it would complete the attack for the attacker. |
| What about spoofed source addresses? | Each spoofed packet is a new flow and costs a Packet-In. A second detector watches Packet-In rate per switch port and blocks the port. The meter keeps the controller responsive meanwhile. |
| What if the attacker shares a port with good hosts? | The port block would hit them too. Stated limit; a downstream switch with per-port blocking there would fix it. |
| How fast is it? | Detection 2.8 to 5.8 s (bounded by k samples at 1 s), drop confirmed in under 10 ms. |
| False positives? | 0 in every recorded run after tuning. A legitimate host above T would be blocked; that is the trade-off of a source-agnostic rule. |
| Does it scale? | One switch here. Per-flow rules grow with source/destination pairs; at scale you would aggregate rules (per source or per subnet) and use flow sampling (sFlow) instead of polling. |
| What does tcpdump / pandas / matplotlib do? | Outside the control loop: tcpdump records ground truth at the target's port; pandas checks that attack packets stop after the block; matplotlib draws the graph. |
| Why not machine learning? | A statistical threshold is explainable, needs no training data, and reacts in seconds. ML (e.g. on flow features) is future work. |
| Why Ryu on Python 3.9? | Ryu is unmaintained and fails on Python 3.10+; setup_lab.py builds it on a private Python 3.9 without touching the system Python. |
| How did you use AI? | Every use is logged in `docs/AI_USAGE_LOG.md` with the prompt and how the output was verified. |
