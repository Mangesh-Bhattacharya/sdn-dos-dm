# sdn-dos-dm

SDN-based DoS/DDoS detection and mitigation (MITS 5200G, Team 7, Topic 7). Mininet + Open vSwitch + Ryu, OpenFlow 1.3.

Topology: s1 with h1 (client), h2 and h3 (attackers), h4 (target), 10 Mbit/s links.
The controller polls flow stats once a second, learns a per-source baseline, flags sources above T = max(mean + 3 sigma, 50 pps) for k = 3 samples, and installs a priority 100 drop rule (hard timeout 60 s) confirmed by a barrier.

```
controller/   dos_guard.py (Ryu/os-ken app), detector.py (pure Python)
config/       dos_guard.yaml
topology/     topic7.yaml, build_topology.py
scripts/      run_demo.sh, cleanup.sh, show_flows.sh, scenario.py
analysis/     analyze.py
tests/        test_detector.py
vm/           Vagrantfile, provision scripts
docs/         SETUP_GUIDE.md, INTERIM_REPORT_MANGESH.md
```

Quick start (see docs/SETUP_GUIDE.md): `sudo ./scripts/run_demo.sh dual`

Use only in an isolated lab. The flood scripts must never target any other network.
