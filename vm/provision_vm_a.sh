#!/usr/bin/env bash
# VM-A sdn-lab: Mininet, Open vSwitch, traffic tools and the controller runtime.
# Works on Ubuntu 26.04 LTS (the team default) and on 22.04 (VM-C fallback).
# Run provision_vm_b.sh after this only if you want the legacy Ryu runtime too.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

. /etc/os-release
echo "Provisioning on ${PRETTY_NAME}, python3 $(python3 -V 2>&1 | awk '{print $2}')"

apt-get update -y
apt-get install -y mininet openvswitch-switch openvswitch-common hping3 iperf iperf3 \
  tcpdump tshark python3-pip python3-yaml python3-pandas python3-matplotlib \
  python3-pytest git curl net-tools

# Controller runtime. os-ken is the maintained fork of Ryu and is the only one
# packaged for current Ubuntu; Ryu itself is unmaintained and does not build on
# Python 3.12 or newer. The controller app imports either one.
if apt-get install -y python3-os-ken; then
  echo "controller runtime: os-ken (apt)"
else
  echo "python3-os-ken not in this release's archive, falling back to pip"
  pip3 install --break-system-packages os-ken
fi

systemctl enable --now openvswitch-switch

# tc qdiscs are what enforce the 10 Mbit/s links; on cloud and minimal images the
# scheduler modules live in a separate package and the links silently stay unshaped.
apt-get install -y "linux-modules-extra-$(uname -r)" 2>/dev/null || \
  echo "note: linux-modules-extra not available for $(uname -r); check 'tc qdisc show' after the first run"

echo "Mininet: $(mn --version)"
echo "OVS:     $(ovs-vsctl --version | head -1)"
echo "Library: $(python3 -c 'import os_ken,importlib.metadata as m;print("os-ken", m.version("os-ken"))' 2>/dev/null || echo NONE)"
echo "Launcher: scripts/osken_manager.py (os-ken 4.x ships no manager binary)"
echo "Topology A hosts: h1 10.0.0.1 client, h2 10.0.0.2 attacker, h3 10.0.0.3 attacker, h4 10.0.0.4 target."
echo "Topology B adds:  h5 10.0.0.5 attacker, h6 10.0.0.6 client. Controller on 127.0.0.1:6653 by default."
