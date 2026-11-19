#!/usr/bin/env bash
# VM-A sdn-lab (and VM-C fallback): Mininet, OVS, traffic tools. Run provision_vm_b.sh after it to add Ryu (Vagrantfile does both).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y mininet openvswitch-switch hping3 iperf iperf3 tcpdump wireshark-common tshark \
  python3-pip python3-yaml python3-pandas python3-matplotlib git curl net-tools
systemctl enable --now openvswitch-switch
pip3 install --quiet pytest || true
echo "Mininet: $(mn --version)"; echo "OVS: $(ovs-vsctl --version | head -1)"
echo "Hosts are fixed by the design: h1 10.0.0.1, h2 10.0.0.2, h3 10.0.0.3, h4 10.0.0.4 (/24). Single-VM default: controller on 127.0.0.1:6653."
