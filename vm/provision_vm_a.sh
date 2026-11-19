#!/usr/bin/env bash
# VM-A (and VM-C): Mininet lab node. Idempotent.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y mininet openvswitch-switch hping3 iperf iperf3 tcpdump wireshark-common tshark \
  python3-pip python3-yaml python3-pandas python3-matplotlib git curl net-tools
systemctl enable --now openvswitch-switch
pip3 install --quiet pytest || true
echo "Mininet: $(mn --version)"; echo "OVS: $(ovs-vsctl --version | head -1)"
echo "Done. Controller IP for this VM's topology: 192.168.56.11 (VM-B). Edit topology/topic7.yaml accordingly."
