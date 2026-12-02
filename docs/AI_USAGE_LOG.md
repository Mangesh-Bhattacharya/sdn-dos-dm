# AI Usage Log

Required format from the course instructions: one row per use of an AI tool. AI is not used in the live demo, the Q and A or the individual reports.

Each member records their own entries. The prompt column holds the prompt verbatim (if long, the first 100 words plus a transcript link). Verification names the check performed and where the result appears in the repository.

| # | Date | Tool / model | Member | Purpose | Prompt (verbatim, or first ~100 words + transcript link) | How output was used (discarded / adapted / used as-is) | Verification performed and where it appears |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-02 | Claude (Anthropic), Claude Opus 5.5 | Mangesh Bhattacharya | Review the repository against an older public SDN DDoS project and the instructor's Attempt 1 feedback; redraw the architecture figure | https://github.com/viettd14/DETECTION-AND-MITIGATION-DDOS-ATTACKS-IN-SDN This is a sample code of a different group from 3 years back and here I want you to compare the code and tell me if we are on right path. Are we doing the project the right way. The GitHub repo (project): https://github.com/Mangesh-Bhattacharya/sdn-dos-dm If not, then tell me where to improve, Ryu and mininet are a must Our project title is - SDN-Based Denial of Service Attack Detection and Mitigation. We want to have positive comments after the professor's correction comments (attached), also check the architecture (correct it as per the comments of the professor. [attachments: topology figure, instructor feedback screenshot] | Adapted: the review and the Rev. 2 architecture figure were used; the figure is `docs/img/controller_architecture.png` | Every label in the figure was checked against `controller/dos_guard.py`, `scripts/scenario.py` and `analysis/analyze.py`; unit tests (19 passed) |
| 2 | 2026-12-02 | Claude (Anthropic), Claude Opus 5.5 | Mangesh Bhattacharya | Make the repository follow the Rev. 2 architecture: Ryu 4.34 as the only demo runtime (Python 3.9 build in `setup_lab.py`, `vm/install_ryu.sh`, `run_demo.sh`), pcap check in `analyze.py`, topology and state-machine figures, docs | now check the GitHub repo and tell me if you can fix the repo to follow the architecture (is this the correct architecture and should we follow this to the dot while building our GitHub repo, if so you know it and you do it) | Adapted: code and doc changes reviewed and merged by the member through a pull request | Ryu 4.34 built with the new installer; two end-to-end runs on `ryu-manager` 4.34 with Mininet and userspace OVS (attackers `h3,h1`, and `random SEED=7`): detection 2.8 s and 5.8 s, barrier under 10 ms, 0 false blocks, pcap shows 2 to 3 attacker packets reaching h4 after the drop outside 0.5 s in flight; unit tests pass |
| 3 | 2026-12-02 | Claude (Anthropic), Claude Opus 5.5 | Mangesh Bhattacharya | Spoofed-source defence (Packet-In rate per ingress port, port drop rule, OpenFlow meter on table-miss), spoof scenario, analysis of port blocks, threshold floor tuned from 50 to 200 pps after a measured false block, figures and docs | Team7 architecture rev2 (is this a replacement of the Read topology.png) - If so change it on the repo - https://github.com/Mangesh-Bhattacharya/sdn-dos-dm You have the upper-hand on build and making this project become number 1, standout in the university hackathon and professor panel [attachments: Rev. 2 architecture figure, topology figure] | Adapted: reviewed and merged by the member through a pull request | Before/after on Ryu 4.34 (spoofed flood from h2): before, no block, 11,559 junk flows, client loss 47%; after, port blocked in 3.15 to 3.56 s, 3 flows, client loss 0%, 0 spoofed packets reached h4 after the block. Mixed, spoof and dual runs all 0 false blocks; 22 unit tests pass |

Entries still to write for earlier work (one row each, with your own prompt text). Rows 1 to 3 above cover the 2 December 2026 session only:

1. Planning workbook and its R-, T- identifiers (Claude)
2. Proposal and the Revision 1 design document and diagrams (Claude)
3. Controller, detector, analysis, tests (Claude)
4. Setup scripts and VMware setup guide (Claude)
5. Analysis of the instructor feedback and Revision 2 of the design document, the any-source change, pcap capture (Claude, 22 Nov 2026)

Notes for entries made during this project (to be completed by the member who ran the prompt):

- Setup scripts, launcher, analysis scripts and unit tests were drafted with an AI assistant in the Mangesh Bhattacharya working session. The member must enter each prompt, what was kept, and how it was checked (unit tests, container run, VM run) in his own row.
- Each member must write rows for their own AI use. Do not copy another member's rows.
