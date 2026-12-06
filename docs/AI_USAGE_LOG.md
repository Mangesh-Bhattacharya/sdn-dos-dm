# AI Usage Log

Required format from the course instructions: one row per use of an AI tool. AI is not used in the live demo or the question period; any editorial, scaffolding, or debugging assistance used in preparing individual reports is disclosed directly within the report.

Each member records their own entries. The prompt column holds the prompt verbatim (if long, the first 100 words plus a transcript link). Verification names the check performed and where the result appears in the repository.

| # | Date | Tool / model | Member | Purpose | Prompt (verbatim, or first ~100 words + transcript link) | How output was used (discarded / adapted / used as-is) | Verification performed and where it appears |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-02 | Claude & Grok | Mangesh Bhattacharya | Review the repository against an older public SDN DDoS project and the instructor's Attempt 1 feedback; redraw the architecture figure | https://github.com/viettd14/DETECTION-AND-MITIGATION-DDOS-ATTACKS-IN-SDN This is a sample code of a different group from 3 years back and here I want you to compare the code and tell me if we are on right path. Are we doing the project the right way. The GitHub repo (project): https://github.com/Mangesh-Bhattacharya/sdn-dos-dm If not, then tell me where to improve, Ryu and Mininet are a must Our project title is - SDN-Based Denial of Service Attack Detection and Mitigation. We want to have positive comments after the professor's correction comments (attached), also check the architecture (correct it as per the comments of the professor. [attachments: topology figure, instructor feedback screenshot] | Adapted: the review and the Rev. 2 architecture figure were used; the figure is `docs/img/controller_architecture.png` | Every label in the figure was checked against `controller/dos_guard.py`, `scripts/scenario.py` and `analysis/analyze.py`; unit tests (19 passed) |

Entries still to write for earlier work (one row each, with your own prompt text):

1. Planning workbook and its R-, T- identifiers (Claude)
2. Controller, detector, and tests (Grok)

Notes for entries made during this project (to be completed by the member who ran the prompt):
- Setup scripts, launcher, analysis scripts and unit tests were drafted in the Mangesh Bhattacharya working session. The member must enter each prompt, what was kept, and how it was checked (unit tests, container run, VM run) in their own row.
- Each member must write rows for their own AI use. Do not copy another member's rows.
