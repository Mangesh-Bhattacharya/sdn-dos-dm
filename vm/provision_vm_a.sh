#!/usr/bin/env bash
# VM-A sdn-lab: Mininet, Open vSwitch, traffic tools and the controller runtime.
# Works on Ubuntu 26.04 LTS (the team default) and on 22.04 (VM-C fallback).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

. /etc/os-release
echo "Provisioning on ${PRETTY_NAME}, python3 $(python3 -V 2>&1 | awk '{print $2}')"

apt-get update -y
apt-get install -y mininet openvswitch-switch openvswitch-common hping3 iperf iperf3 \
  tcpdump tshark python3-pip python3-yaml python3-pandas python3-matplotlib \
  python3-pytest git curl net-tools

# Controller runtime: Ryu 4.34 on a private Python 3.9 (see vm/install_ryu.sh).
bash "$(dirname "$0")/install_ryu.sh" 2>/dev/null || bash /home/vagrant/sdn-dos-dm/vm/install_ryu.sh

systemctl enable --now openvswitch-switch

# tc qdiscs are what enforce the 10 Mbit/s links; on cloud and minimal images the
# scheduler modules live in a separate package and the links silently stay unshaped.
apt-get install -y "linux-modules-extra-$(uname -r)" 2>/dev/null || \
  echo "note: linux-modules-extra not available for $(uname -r); check 'tc qdisc show' after the first run"

echo "Mininet: $(mn --version)"
echo "OVS:     $(ovs-vsctl --version | head -1)"
echo "Ryu:     $(ryu-manager --version 2>&1 | tail -1)"
echo "Topology A hosts: h1 10.0.0.1 client, h2 10.0.0.2 attacker, h3 10.0.0.3 attacker, h4 10.0.0.4 target."
echo "Topology B adds:  h5 10.0.0.5 attacker, h6 10.0.0.6 client. Controller on 127.0.0.1:6653 by default."
