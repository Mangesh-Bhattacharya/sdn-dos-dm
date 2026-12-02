# Topic 7 Run Book: VMs, evidence runs, report and demo

Team 7, MITS 5200G, Ontario Tech University.
Topic 7: SDN-based denial of service detection and mitigation.
Repository: <https://github.com/Mangesh-Bhattacharya/sdn-dos-dm>

This is the spine that connects the four things that get marked: **the VMs**, **the evidence
runs**, **your individual report**, and **the live demo**. `docs/SETUP_GUIDE.md` has the detail
for each VM; this document is the order to do things in and what each step is for.

> **The one rule that overrides everything here.** The course instructions say the individual
> report and the live Q and A must be your own work, without AI. This run book tells you which
> evidence belongs in which section and what each section has to establish. It does not contain
> report prose, and you must not generate any. Everything below produces *your own measurements*
> for you to write up yourself.

---

## Part 0. What is being submitted, and what is still open

| # | Deliverable | Type | Owner | Status |
|---|---|---|---|---|
| 1 | High-level design document, Revision 2 | Group | Team | Submitted. Revision 1 scored 4 of 10; see the feedback table in `docs/INSTRUCTIONS_COMPLIANCE.md` |
| 2 | Topology files and script code, no VM image | Group | Mangesh | In this repository. Tag `v1.0-demo` at code freeze |
| 3 | Presentation slides | Group | Team | **Not started.** Nobody owns this yet |
| 4 | Individual report, sections a to e | Individual | Each member | Each member writes their own, no AI |
| 5 | AI Usage Log | Individual rows | Each member | `docs/AI_USAGE_LOG.md` has one row; everyone else's are missing |
| 6 | Live demo and Q and A | Group | Team | Rehearse from the `demo-ready` snapshot |

Before you spend an evening on anything else, settle these three. They cost marks and none of
them is a technical problem:

1. **Nobody owns the slides.** Assign them today.
2. **The AI Usage Log is nearly empty.** The instructor already deducted for an incomplete AI
   statement once. Every member writes their own rows, with the verbatim prompt, what they kept,
   and how they checked it. This is the cheapest mark on the list and the one already proven to
   be costly when missing.
3. **Ask whether Revision 2 is re-marked.** The 4 of 10 may be banked. If a resubmission cannot
   change it, the effort belongs in the report and the demo instead.

---

## Part 1. The VMs

Full build steps are in `docs/SETUP_GUIDE.md` sections 3 and 4. What matters at the team level:

| VM | Who builds it | Why |
|---|---|---|
| **VM-A `sdn-lab`** | **All four members** | Every member must be able to run the demo alone. If only one person can, one illness ends the demo, and "equal participation" is a marked requirement |
| VM-B `ryu-ctl` | One member, optional | Shows the controller on a separate host. Nice for the architecture section, not required |
| VM-C `fallback` | Only if asked | Spare Ubuntu 22.04 copy of the lab, same Ryu 4.34 runtime |

Each VM-A build ends with:

```bash
sudo python3 scripts/setup_lab.py          # install and verify
python3 scripts/setup_lab.py --check       # must end: Lab ready.
```

**Snapshots are not optional.** Take all three, on every member's VM:

| Snapshot | When | What it saves you from |
|---|---|---|
| `clean-install` | After OS install, before any package | A corrupted toolchain |
| `baseline-working` | After `Lab ready.` | A broken lab the night before the demo |
| `demo-ready` | After the evidence runs pass | A failed rehearsal with no way back |

**Compare version tables across the team.** Everyone runs `setup_lab.py`, which writes
`results/lab_versions.txt`. If two members have different Mininet or OVS versions, their detection
times are not comparable and the Measurements sheet becomes meaningless. Agree on one set of
versions and have whoever differs rebuild.

---

## Part 2. The evidence session

Budget about two hours. Do it in one sitting so every run shares the same machine state — mixing
runs from different evenings adds variance you will have to explain.

### Before you start

```bash
cd ~/Documents/sdn-dos-dm
git pull
python3 scripts/setup_lab.py --check      # must say Lab ready.
mkdir -p ~/Documents/team7-evidence/{A_baseline,A_single,A_dual,A_mixed,B_triple,custom,screenshots,captures}
cp results/lab_versions.txt ~/Documents/team7-evidence/
```

Close everything else on the VM. A browser or an update running in the background changes your
baseline and widens your spread.

### Step 1: baseline, no attack

```bash
sudo ./scripts/run_demo.sh baseline
```

This establishes the threshold the rest of the project depends on. What must be true:

- `pingall` shows 0% dropped
- **Nothing is blocked.** A block here is a false positive against normal traffic and must be
  fixed before you continue, by raising `floor_pps` or `k` in `config/dos_guard.yaml`
- `analyze.py` reports the learned mean, sigma and T

```bash
python3 analysis/report_numbers.py threshold results/<the baseline run>
```

Write the mean, sigma and T down. Every later claim about detection rests on these three numbers.

### Step 2: single attacker, with the flow table watched live

Two terminals.

```bash
# terminal 1
sudo ./scripts/run_demo.sh single
# terminal 2, from about 30 seconds in
cd ~/Documents/sdn-dos-dm && ./scripts/show_flows.sh
```

In terminal 2 you are watching for a `priority=100 ... nw_src=10.0.0.2 actions=drop` rule to
appear. **Screenshot the flow table immediately before and immediately after it appears.** That
pair of images is the single strongest piece of evidence in the project: it shows mitigation came
from your controller installing an OpenFlow rule, not from a firewall or an Open vSwitch feature.

### Step 3: the instructor's own choice of attacker

This is the one that answers the feedback that cost marks in Revision 1. The attack source is a
run-time input, and any host can be the attacker:

```bash
sudo ATTACKERS=h3 ./scripts/run_demo.sh custom kernel A
sudo ATTACKERS=h1 ./scripts/run_demo.sh custom kernel A          # the "client" host attacks
sudo ATTACKERS=h3,h2 STAGGER_S=6 ./scripts/run_demo.sh custom kernel A
sudo ATTACKERS=random SEED=7 ./scripts/run_demo.sh dual kernel B
```

Run at least the `h1` case and keep it. Being able to say "name any host and it will be detected,
here is the run where the client attacked" is what closes instructor comment 4. Each run writes
`attackers.json` recording who attacked and in what order, so the evidence is self-describing.

### Step 4: the rest of the matrix

```bash
sudo ./scripts/run_demo.sh dual
sudo ./scripts/run_demo.sh mixed
sudo ./scripts/run_demo.sh triple        # topology B, three attackers
```

`mixed` is where you show a legitimate flow surviving. Note the honest limit out loud in your
report: the legitimate stream is a light UDP iperf of about 35 packets per second, because a TCP
iperf at 10 Mbit/s is roughly 900 packets per second and would be blocked like any other source.
That is a property of rate-based detection, not a bug, and saying so first is better than being
asked.

### Step 5: repeats, because one run is not a measurement

```bash
for i in 1 2 3 4 5; do sudo ./scripts/run_demo.sh single; done
python3 analysis/report_numbers.py repeats results/*_A_single
```

That gives n, mean, standard deviation and a 95% confidence interval. Report the interval, not a
single number. Do the same for `dual` if time allows.

### Step 6: file the evidence

```bash
cp -r results/<each run> ~/Documents/team7-evidence/<matching folder>/
```

Keep it outside the repository so nothing large or personal is committed by accident.

---

## Part 3. Screenshots

Take these as you go, not afterwards — `s1-eth4` and the flow table only exist while Mininet is
running. Name them exactly like this so they are easy to reference from the report.

| File name | Step | What it proves |
|---|---|---|
| `setup_check_ok.png` | Part 1 | The lab is built and verified, with versions |
| `snapshots.png` | Part 1 | The three VMware snapshots exist |
| `pingall_0pct.png` | Step 1 | Topology and forwarding work before any attack |
| `baseline_threshold.png` | Step 1 | `report_numbers.py threshold` output: mean, sigma, T |
| `flows_before_attack.png` | Step 2 | Only priority 10 and 0 rules present |
| `flows_after_drop.png` | Step 2 | `priority=100 ... actions=drop` for the attacker alone |
| `events_csv.png` | Step 2 | `detected`, `drop_sent`, `drop_confirmed` with timestamps |
| `analyze_output.png` | Step 2 | Detection time, barrier delay, false blocks |
| `pps_plot.png` | Step 2 | `pps.png`: the rate spike and the drop |
| `attackers_json.png` | Step 3 | The run recorded who attacked, chosen at run time |
| `custom_h1_attack.png` | Step 3 | The "client" host detected and blocked — closes comment 4 |
| `wireshark_target.png` | Step 2 or 4 | `target.pcap` in Wireshark: traffic at h4 before and after the rule |
| `mixed_client_survives.png` | Step 4 | Legitimate UDP flow continues through the attack |
| `triple_topology_b.png` | Step 4 | Three attackers blocked, both clients unblocked |
| `repeats_ci.png` | Step 5 | `report_numbers.py repeats`: n, mean, sd, CI |

Crop to the terminal. Make sure the command and the timestamps are legible — an unreadable
screenshot is worth nothing in a report.

One detail to handle: your VM prompt reads `team-8@sdn-lab` and you are Team 7. Either crop the
prompt out of every screenshot or mention it once in the report so a marker is not left wondering.

---

## Part 4. Mapping evidence to your individual report

Sections a to e are defined in the course's Final Project Instructions. Open that document and use
its wording, not a paraphrase. What follows is which evidence answers which kind of question, so
you are never writing from memory.

**You write every word of this yourself.** No AI, including for rewording. The material below is
your own measurements and your own build; the writing has to be yours.

| If the section asks about | Use this evidence | From |
|---|---|---|
| What the system is and why | Topology figure, architecture figure, Revision 2 design | `docs/img/`, design document |
| The environment you built | Version table, snapshot screenshot, VM specs | `results/lab_versions.txt`, `setup_check_ok.png` |
| What you personally implemented | Your own component, named in the roles list | `README.md` team roles; your code |
| How detection works | Threshold formula with your real mean, sigma and T | `baseline_threshold.png`, `samples.csv` |
| How mitigation works | Flow-mod, barrier confirmation, hard timeout | `flows_after_drop.png`, `events_csv.png` |
| Results | Detection time with a confidence interval, not one run | `repeats_ci.png`, `analyze_output.png` |
| That it works on any source | The `h1` attack run and `attackers.json` | `custom_h1_attack.png`, `attackers_json.png` |
| Limitations | Spoofed sources, the sub-threshold attack, polling granularity, the legitimate-high-rate case | Section 6 of your interim draft |
| Reflection | Your own answers | Nobody else's |

Three things that separate a strong report from an average one, all of which you already have the
evidence for:

1. **State a prediction, then test it.** Detection cannot be faster than roughly `k x
   poll_interval` — about 3 seconds. Say that before showing the measurement, then show whether
   it held. That is engineering, not description.
2. **Report spread, not a single number.** "2.1 s" invites "how do you know?". "2.1 s, 95% CI
   1.9 to 2.4 over five runs" does not.
3. **Name the limits before you are asked.** The spoofed-source gap and the high-rate legitimate
   host are real and known. A report that volunteers them reads as competent; one that hides them
   reads as untested, and the Q and A will find them anyway.

Individual reports are written by each member personally, without AI, from their own runs and
screenshots. `docs/INTERIM_REPORT_MANGESH.md` is a factual working draft of what was built, for checking
details against. It is not report prose and must not be submitted or lightly reworded.

---

## Part 5. Demo day

### Before

- Boot from the `demo-ready` snapshot. Never demo from a VM you were editing that morning
- Run the full matrix once, start to finish, the day before
- Have `A_single` results already on disk, so a live failure still has something to show
- Close everything else on the VM
- Agree who drives and who narrates

### The sequence, about ten minutes

| Order | Command | What you are showing |
|---|---|---|
| 1 | `python3 scripts/setup_lab.py --check` | The environment, with versions |
| 2 | `sudo ./scripts/run_demo.sh baseline` | Normal traffic, nothing blocked, threshold learned |
| 3 | `sudo ./scripts/run_demo.sh single` + `show_flows.sh` | Detection and the drop rule appearing live |
| 4 | `sudo ATTACKERS=<their choice> ./scripts/run_demo.sh custom` | Any source, chosen by the instructor |
| 5 | `python3 analysis/analyze.py results/<run>` | The measurement |

Step 4 is the one that earns the marks Revision 1 lost. Invite the instructor to pick the host.

### Questions to have answers ready for

Each member must explain their own component, one design choice, and one alternative the team
rejected. Beyond that, expect these, which come straight from the known divergences:

- *Which controller, and how does it run on Ubuntu 26.04?* Ryu 4.34 with `ryu-manager`. Ryu is
  unmaintained and fails on Python 3.10+, so `setup_lab.py` builds it on a private Python 3.9 in
  `/opt/ryu-env` (eventlet 0.30.2, setuptools below 58) without touching the system Python.
- *Is all traffic sent to the controller?* No. The switch holds per-flow counters and the
  controller polls them every second. Only table-miss first packets reach the controller; the
  flood is forwarded or dropped inside the switch. Show `sudo ./scripts/show_flows.sh` live.
- *How do tcpdump, Wireshark, pandas and matplotlib fit in?* Outside the control loop, so they can
  never slow a block. `scenario.py` runs tcpdump on the target's switch port (`target.pcap`);
  `analyze.py` (pandas) reads the pcap to count attacker packets that still reached h4 after the
  drop was confirmed, and matplotlib draws `pps.png`. Wireshark opens the same pcap.
- *What if the attacker spoofs the source address?* Show it: `sudo ATTACKERS=h3 ./scripts/run_demo.sh
  spoof`. Every spoofed packet is a new flow, so it costs a Packet-In; the second detector sees the
  Packet-In rate of that ingress port jump and blocks the port. The meter on table-miss caps
  Packet-Ins at 1000/s so the controller stays responsive. Before this defence the same attack
  left 11,559 junk flows in the switch and the legitimate client lost 47% of its pings; with it,
  the port is blocked in about 3.6 s and the client loses 0%. Limit: if the attacker shares a
  port with legitimate hosts (a downstream switch), the port block hits them too.
- *What stops a legitimate host being blocked?* Nothing, if it exceeds T. Only the target is
  protected. That is the direct consequence of making detection source-agnostic.
- *Why 3 sigma and a 200 pps floor?* The design started at 50 pps. In the mixed run a
  legitimate UDP iperf at 39 pps burst to 123 pps when it started and stopped and was blocked;
  floods run at about 20,000 pps. 200 pps removes that false block and keeps detection at 3 to 4 s.

Rehearse the answers out loud. Reading them is obvious from the front of a room, and AI is not
permitted in the Q and A.

---

## Part 6. Before you submit

- [ ] `setup_lab.py --check` ends with `Lab ready.` on every member's VM
- [ ] `python3 -m pytest -q tests` passes
- [ ] All six scenarios run end to end, including one instructor-chosen source
- [ ] Key runs repeated five times, with mean and confidence interval
- [ ] Every screenshot in Part 3 captured and legible
- [ ] Tracker updated: Tests, Measurements and Software sheets
- [ ] Every member's AI Usage Log rows written, with verbatim prompts
- [ ] Slides built and assigned
- [ ] Individual reports written by each member, in their own words, no AI
- [ ] Code frozen and tagged `v1.0-demo`
- [ ] `scripts/package.sh` run: topology files and code, no VM image
- [ ] `demo-ready` snapshot taken and the full demo rehearsed from it
