#!/usr/bin/env bash
# VM-B ryu-ctl: controller-only VM for the optional two-VM demo, and the legacy
# Ryu runtime for VM-C.
#
# Which runtime you get depends on the release:
#   Ubuntu 24.04 and newer  -> os-ken from apt. Ryu cannot be installed here:
#                              it is unmaintained and does not build on Python 3.12+.
#   Ubuntu 22.04 and older  -> Ryu 4.34 in a venv with the pinned eventlet, which
#                              is the combination the design document names.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
MAJOR=${VERSION_ID%%.*}

apt-get update -y
apt-get install -y python3-pip python3-venv python3-dev python3-yaml build-essential git curl

if [ "$MAJOR" -ge 24 ]; then
  apt-get install -y python3-os-ken || pip3 install --break-system-packages os-ken
  echo "controller runtime: os-ken (library only, no manager binary)."
  echo "start with: python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py"
else
  python3 -m venv /opt/ryu-env
  /opt/ryu-env/bin/pip install --quiet "setuptools<58" wheel "eventlet==0.30.2" ryu==4.34 pyyaml pytest
  ln -sf /opt/ryu-env/bin/ryu-manager /usr/local/bin/ryu-manager
  echo "controller runtime: Ryu 4.34, start with: ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py"
fi
