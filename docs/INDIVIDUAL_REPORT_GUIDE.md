# Individual Report Guide: structure, screenshots and what to explain

Team 7, MITS 5200G, Topic 7: SDN-based DoS detection and mitigation.
Repository: <https://github.com/Mangesh-Bhattacharya/sdn-dos-dm>

> **The rule that governs this whole document.** The course requires the individual report to be
> **your own words, written without AI**. This guide therefore contains **no report prose to copy**.
> It gives you four things per section: which screenshot to place, a factual caption you adapt,
> the technical facts as bullet points you must turn into your own sentences, and the line between
> a strong answer and a weak one. Treat the bullet points like lab notes: understand them, then
> write the paragraph yourself. Copying bullet points verbatim is still not your own writing.

Open the course's **Final Project Instructions** and use its exact section letters (a, b, c, d, e)
and their wording. The mapping below is the standard structure; rename the headings to match the
course document before you submit.

---

## Before you write a word: capture the evidence

You cannot write this report from memory. Run the evidence session in `docs/RUN_BOOK.md` Part 2
first, and capture the fifteen screenshots in Part 3. Everything below assumes those files exist
in `~/Documents/team7-evidence/`.

The report is built around **one single-attacker run** you know well, plus the **five-repeat
numbers** for the results section. Pick your cleanest `A_single` run as the worked example and
refer to it throughout, so every figure is from the same run and the story is coherent.

---

## Section a — Introduction and your role

**What it must establish:** what the project is, what you personally built, and why the problem
matters. A marker reads this to know which component is yours to defend.

**Facts to express in your own words:**
- A DoS attack makes a service unavailable by exhausting a server or a link.
- In SDN the control plane is separated from the data plane; a controller programs the switches
  over OpenFlow. The controller sees all traffic, so it is well placed to detect an attack.
- The project builds an emulated SDN on one VM, detects a flood from one or more hosts, and blocks
  only the attacking sources using flow rules the controller installs — no host firewall, no
  built-in Open vSwitch feature. This restriction is part of the Topic 7 brief.
- Your role, stated once and matched to the design document's role table: **Detection and
  Mitigation Lead** — the detector, the drop-rule installer, the barrier confirmation and the
  unblock logic in `controller/dos_guard.py`. (Confirm this against the final role split; the
  workbook and the design document must agree before you write this sentence.)

**Strong vs weak:** a strong introduction names your component in one sentence and moves on. A
weak one restates the whole team's work and never says what *you* did.

---

## Section b — Lab environment

**Screenshot:** `setup_check_ok.png` (the `setup_lab.py --check` result) and `snapshots.png`.

**Figure caption to adapt:** "Figure 1. Verified lab environment on VM-A: `setup_lab.py --check`
reports all checks passing on Ubuntu 26.04.1 LTS with Mininet 2.3.0, Open vSwitch 3.7.1 and
os-ken 4.1.1."

**Facts to express in your own words:**
- One VM, VM-A `sdn-lab`, built by every member so anyone can run the demo alone.
- The exact versions from `results/lab_versions.txt` — paste the table.
- **The controller-runtime decision, stated plainly** (this is a strength, not something to hide):
  the design proposed Ryu; Ryu is unmaintained and does not build on Python 3.12 or newer; Ubuntu
  26.04 ships Python 3.14; so the controller runs on os-ken, the maintained fork with the same
  application API, which was already the design's named fallback. os-ken 4.x is a library with no
  manager binary, so `scripts/osken_manager.py` is the launcher. The controller code did not
  change.
- Containment: the VM uses a host-only or NAT adapter, never bridged, so flood traffic never
  leaves the machine.
- Three snapshots: clean-install, baseline-working, demo-ready.

**Strong vs weak:** a strong environment section turns the Ryu problem into evidence of
engineering judgment — you hit a real incompatibility and resolved it against the design's own
fallback. A weak one either hides it or presents it as a failure.

---

## Section c — Design and implementation of your component

This is the core of your report, because it is your component. Three figures.

### c.1 Topology

**Screenshot:** `pingall_0pct.png`, plus the topology figure from `docs/img/topology.png`.

**Caption to adapt:** "Figure 2. Topology A: one OpenFlow 1.3 switch, four hosts on 10.0.0.0/24,
10 Mbit/s links. `pingall` shows 0% loss, confirming forwarding before any attack."

**Facts to express in your own words:**
- s1, four hosts, 10 Mbit/s links, OpenFlow 1.3. The loader rejects any address or role that
  differs from the profile and re-checks each host after start.
- The link rate is deliberately low so a flood is visible and the VM CPU is not the bottleneck.
- **The attacking source is a run-time input, not a property of a host.** Any host can be the
  attacker; only the target is protected. This is the point the design was corrected on after the
  instructor's feedback, so state it clearly.

### c.2 Detection

**Screenshot:** `baseline_threshold.png` (the `report_numbers.py threshold` output) and
`pps_plot.png`.

**Caption to adapt:** "Figure 3. Learned baseline and threshold for run A_single_01: mean = __
pps, sigma = __, T = __ pps. The per-source packet rate crosses T when the flood begins."

**Facts to express in your own words (use YOUR measured numbers, not these placeholders):**
- The switch keeps per-flow counters. The controller polls them every 1 second and computes
  packets per second per source from the counter differences. **Only table-miss first packets
  reach the controller** — not all traffic. (This answers the instructor's statistics question
  directly.)
- Over a 30-second baseline the controller learns the mean and standard deviation of the normal
  per-source rate.
- The threshold is `T = max(mean + 3*sigma, floor)`, with a floor of 50 pps so a very steady
  baseline does not produce a threshold so low that normal jitter trips it.
- A source is flagged only after `k = 3` consecutive samples above T, which suppresses single-poll
  spikes.
- A prediction you can state and then test: detection cannot be faster than about
  `k x poll_interval`, roughly 3 seconds. Say this *before* you show your measured detection time.

### c.3 Mitigation

**Screenshot:** `flows_before_attack.png` and `flows_after_drop.png` side by side, plus
`events_csv.png`.

**Caption to adapt:** "Figure 4. Flow table before (left) and after (right) detection. A
priority-100 rule matching `nw_src=10.0.0.2` with an empty action list drops the attacker's
traffic. `events.csv` shows detected, drop_sent and drop_confirmed with timestamps."

**Facts to express in your own words:**
- On detection the controller installs a flow-mod at priority 100 matching the attacker's source
  address, with an empty instruction list, which drops the traffic.
- The rule has a 60-second hard timeout and the SEND_FLOW_REM flag.
- The controller then sends an OpenFlow **barrier request**; the barrier reply confirms the switch
  installed the rule. The time between drop_sent and drop_confirmed is the mitigation latency.
- Only the target is on the protected list, because its own replies would otherwise look like an
  attack. Every other host can be blocked.
- When the hard timeout expires the source is re-evaluated; if the flood continues it is detected
  again after about k seconds.

**The before/after flow-table pair is the single most important evidence in the whole report.** It
proves the block came from your controller installing an OpenFlow rule, not from a firewall. Make
both images legible and point to the `priority=100 ... actions=drop` line explicitly in your text.

---

## Section d — Results and analysis

**Screenshots:** `analyze_output.png`, `repeats_ci.png`, `custom_h1_attack.png`,
`mixed_client_survives.png`, `triple_topology_b.png`.

**Table to fill from YOUR runs** (this goes in the Measurements sheet too):

| Scenario | Detection time (s) | Mitigation latency (ms) | False blocks | Client recovery |
|---|---|---|---|---|
| Single attacker (mean of 5) | | | | |
| Two attackers | | | | |
| Mixed (UDP client through flood) | | | | |
| Three attackers (topology B) | | | | |

**Facts to express in your own words:**
- Report detection time as a **mean with a 95% confidence interval over five runs**, not a single
  number. `report_numbers.py repeats` computes it. A single run is not a measurement.
- Compare your measured detection time against the `k x poll_interval` prediction from section c.2.
  If it is close, say so; if it is larger, explain why (the first above-threshold sample may land
  mid-poll).
- The any-source result: show the run where `ATTACKERS=h1` made the "client" host the attacker and
  it was detected and blocked like any other source. Reference `attackers.json` from that run,
  which records who attacked. This is what closes the instructor's comment that the source must
  not be fixed.
- The mixed result: the legitimate UDP stream (about 35 pps) continues through the attack because
  it stays below T.

**Strong vs weak:** a strong results section states a prediction, then tests it, and reports
spread. A weak one reports one number per scenario with no indication of variance and no
prediction to check against.

---

## Section e — Limitations and reflection

This section earns marks by being honest. Name the limits before the Q&A finds them.

**Facts to express in your own words:**
- **Spoofed sources.** Per-source rate detection cannot separate a spoofed-source flood from many
  real sources. Out of scope by the design, and a stated limit (test 14).
- **High-rate legitimate host.** A legitimate host that exceeds T is blocked like any other source,
  because detection is deliberately source-agnostic. This is the direct consequence of making the
  attacker a run-time input, and it is why the mixed test uses a light UDP stream rather than a TCP
  iperf (which at 10 Mbit/s is about 900 pps and would be blocked).
- **Polling granularity.** Detection is bounded by the 1-second poll interval.
- **The controller itself is not defended.** Out of scope.

**Reflection prompts to answer in your own words** (do not answer these with AI):
1. Which parameter — the floor, k, or the timeout — most changed your false-block count, and why?
2. What did the barrier reply tell you that the flow-mod alone did not?
3. What would you change to handle a spoofed-source attack?

---

## The AI Usage Log — do this, it already cost you marks once

The instructor deducted on Revision 1 for an incomplete AI statement. Each member writes their own
rows in the AI Log sheet and in `docs/AI_USAGE_LOG.md`. Each row needs:
- the date and the tool,
- the **verbatim prompt** (or first ~100 words plus a transcript link if long),
- whether you discarded, adapted, or used the output as-is,
- how you verified it and where that shows in the repo.

Your report prose is your own, so it generates no AI-log row. The setup scripts, controller and
analysis you *used* were AI-assisted, so those get rows — written by whoever ran the prompt, in
their own account of what they kept and how they checked it.

---

## Final checks before you submit the report

- [ ] Every figure is from the same worked run, numbered, and captioned
- [ ] Every number in the results table has a source file behind it
- [ ] Detection time is a mean with a confidence interval, not one run
- [ ] You stated the `k x poll_interval` prediction and tested it
- [ ] The any-source run (`ATTACKERS=h1`) is shown and explained
- [ ] Every limitation is named before the reader has to ask
- [ ] The report is in your own words — no AI, including for rewording
- [ ] Your AI Usage Log rows are written, with verbatim prompts
- [ ] The role you claim matches the final design-document role table
- [ ] Screenshots are legible and the `team-8` prompt is cropped or explained
