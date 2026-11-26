# Individual Report Guide — Mangesh Bhattacharya

Team 7, MITS 5200G, Topic 7. Canvas due **18 Dec 2026**, team target **16 Dec**.

> **This file contains no report sentences, and must not.** The course rule is that the individual
> report and the live Q and A are your own work with no AI, and the instructor already deducted
> once over AI disclosure. What follows is a map: which of your work belongs in which section,
> which screenshot and which number proves it, and what each section has to establish. The
> writing is yours. Do not paste anything from here, and do not run your draft through an AI to
> "improve" it — reworded AI text is still AI text, and similarity is checked.

Open the course's *Final Project Instructions* and use its exact wording for sections a to e. The
five blocks below are the standard shape; match them to the real headings before you start.

---

## Your role, and the one thing to settle first

The submitted design document names you **Detection and Mitigation Lead**: the detector, the
drop-rule installer, the barrier confirmation and the unblock logic. The tracker said something
different (topology and Mininet) and Majak was given the controller. **The tracker has been
corrected to match the design document**, because the design document is what the instructor
holds and marks against.

Confirm this with the team before anyone writes. If two members both describe the detector as
their own work, that is the fastest way to lose participation marks. Your report should claim:

- **Primary**: detector (threshold learning, the k-consecutive rule), mitigator (flow-mod, barrier
  request, hard timeout, unblock), the any-source redesign after the instructor's comment 4
- **Secondary, state as supporting work**: topology YAML and loader, VM build and `setup_lab.py`,
  the os-ken launcher, the one-command demo runner, packaging and submission

Claim the secondary work as *enabling* work in one short paragraph. Do not let it crowd out the
detector and mitigator, which are what your role is marked on.

---

## Block A — Introduction and objective

**Must establish:** what problem Topic 7 sets, what your system does about it, and what you
personally owned.

| Include | Source |
|---|---|
| Topology figure | `docs/img/topology.png` |
| One sentence on scope: detection and mitigation inside an SDN emulation, not a production defence | — |
| Your role, in one sentence | design document, roles table |

No screenshots needed here. Keep it short; markers are looking for a clear problem statement, not
background padding.

**Answer in your own words:** why is a controller-side defence interesting at all, when a firewall
could drop the same packets? (The real answer is in your architecture: the switch enforces, the
controller decides, and the decision uses flow counters the switch already keeps.)

---

## Block B — Design and architecture

**Must establish:** how the five modules fit together, and where the statistics come from. This is
where instructor comment 3 gets answered permanently.

| Include | Source |
|---|---|
| Architecture figure | `docs/img/controller_architecture.png` |
| Detection state machine | `docs/img/detection_state_machine.png` |
| The threshold formula, with **your measured numbers**, not the symbols | `baseline_threshold.png` |

Three points that must appear explicitly, because each was a marked weakness:

1. **Statistics come from the switch's per-flow counters, polled every second.** Only table-miss
   first packets reach the controller. Say this plainly; do not leave it implied.
2. **tcpdump, Wireshark, pandas and matplotlib are outside the control loop.** tcpdump captures
   during the run, the rest analyse afterwards. None is in the detection path.
3. **No host is a designated attacker.** Only the target is protected. Any source that exceeds T
   is blocked, including h1.

**Answer in your own words:** why `max(mean + 3·sigma, floor)` rather than a fixed threshold, and
what the floor is actually protecting you from? (You know this one: a very steady baseline drives
sigma toward zero.)

---

## Block C — Implementation, your own work

**Must establish:** that you built the detector and mitigator, that you understand every line, and
that you made real decisions with alternatives you rejected.

| Screenshot | Where it goes | What it proves |
|---|---|---|
| `setup_check_ok.png` | Start of the section | The environment, with versions |
| `flows_before_attack.png` | Beside the mitigation paragraph | Only priority 10 and 0 rules exist normally |
| `flows_after_drop.png` | Immediately after it | `priority=100 ... nw_src=... actions=drop`, attacker only |
| `events_csv.png` | After the barrier paragraph | `detected`, `drop_sent`, `drop_confirmed` with timestamps |

The before-and-after flow table pair is the strongest evidence in your whole report. Put them
adjacent, same width, and caption them so the difference is obvious without reading the body text.

Cover these, each in a few sentences of your own:

- **Detection.** Baseline window, the threshold, and the k-consecutive-samples rule. Say why k
  exists rather than blocking on the first sample above T.
- **Mitigation.** Flow-mod at priority 100 with an empty instruction list, hard timeout 60 s,
  `OFPFF_SEND_FLOW_REM`. Explain why an *empty action list* is a drop, which is not obvious.
- **The barrier request.** This is your differentiator. Most student projects send the flow-mod
  and assume it worked. You wait for the switch to confirm, and you measure how long it took.
- **Unblock.** The hard timeout expires and the source is re-evaluated. Say what that costs you
  (a continuing attacker is briefly unblocked and then re-detected after about k seconds) and why
  it is still better than a permanent block.
- **The any-source change.** You rewrote detection to be source-agnostic after the instructor's
  comment. Describe what it used to do, why that was wrong, and what changed.

**Design choice with a rejected alternative** — the demo asks for one, so write it here:
you install one drop rule per offending source rather than rate-limiting the port. State what you
gave up by choosing that.

Include **a short code excerpt, not a code dump**. Ten to fifteen lines of the mitigation path
with the barrier, with your own commentary around it. Markers do not read pasted files.

---

## Block D — Testing, results and analysis

**Must establish:** that your numbers come from repeated runs on a real VM, with spread reported.

| Screenshot | What it proves |
|---|---|
| `pingall_0pct.png` | The topology works before any attack |
| `baseline_threshold.png` | The measured mean, sigma and T |
| `pps_plot.png` | The rate spike and the drop, visually |
| `analyze_output.png` | Detection time, barrier delay, false blocks |
| `repeats_ci.png` | n, mean, standard deviation, 95% confidence interval |
| `custom_h1_attack.png` | The client host attacking, detected and blocked |
| `attackers_json.png` | The run recorded who attacked, chosen at run time |
| `mixed_client_survives.png` | A legitimate flow continues through an attack |
| `triple_topology_b.png` | Three attackers blocked, both clients unblocked |
| `wireshark_target.png` | `target.pcap`: traffic at h4 before and after the rule |

Build one results table. Rows are the scenarios, columns are: detection time with CI, barrier
confirmation delay, false blocks, client recovery. Fill it from
`analysis/report_numbers.py repeats`, not from one run each.

Three things that lift this section:

1. **Predict, then measure.** Detection cannot beat roughly `k × poll_interval`, about 3 s. Write
   the prediction, then show the measurement, then say whether it held and why.
2. **Report the interval.** "2.1 s" invites "how do you know?". "2.1 s, 95% CI 1.9–2.4, n=5" does
   not.
3. **Explain one anomaly.** There will be a slow run or an outlier. Explaining one honestly is
   worth more than five clean numbers.

**Answer in your own words:** which parameter — `floor_pps`, `k`, or the timeout — moved false
blocks the most when you tuned it, and why that follows from the formula?

---

## Block E — Limitations, conclusion and reflection

**Must establish:** that you know where your system fails. This is where reports gain or lose the
most, because it is the only section that cannot be faked.

State all five, each with one sentence on why:

1. **Spoofed source addresses** defeat per-source blocking entirely. Per-source rate cannot
   distinguish a spoofed flood from many real clients. Run test 14 and report what actually
   happened, even if it failed.
2. **A legitimate host above T is blocked**, because detection is deliberately source-agnostic.
   Direct consequence of fixing comment 4. Your `mixed` scenario uses about 35 pps UDP for exactly
   this reason; a TCP iperf at 10 Mbit/s is roughly 900 pps and would be blocked.
3. **Detection granularity is bounded by the 1 s polling interval.**
4. **The hard timeout releases a still-active attacker** for a few seconds before re-detection.
5. **The controller itself is undefended**, and is out of scope by design.

Then: what you would change with more time, and what you learned that you did not expect. The
os-ken discovery is a genuine answer to the second — the design named Ryu, Ryu does not build on
Python 3.14, and os-ken 4.x turned out to ship no manager binary at all, so you wrote the
launcher. That is a real engineering story and it is yours.

---

## Screenshot discipline

- **Capture during the run.** `s1-eth4` and the flow table exist only while Mininet is running.
- **Crop to the terminal.** Full-desktop screenshots look careless.
- **Keep commands and timestamps legible.** An unreadable screenshot is worth zero.
- **Caption every figure** with what it shows and which run it came from. Number them and refer to
  them by number in the text.
- **Your VM prompt reads `team-8@sdn-lab` and you are Team 7.** Crop the prompt out, or say once
  in a footnote that the VM account name is unrelated to the team number. Do not leave a marker
  wondering.

## Before you submit

- [ ] Every section maps to the course's real a-to-e headings, in its wording
- [ ] Every figure numbered, captioned, referenced in the text
- [ ] Every number has n and a spread, not a single run
- [ ] All five limitations stated
- [ ] Your own AI Usage Log rows written, verbatim prompts, for the build work only
- [ ] Not copied from the design document or the slides, and not reworded AI text
- [ ] Read aloud once: anything you cannot explain unprompted should not be in there, because the
      Q and A will find it
