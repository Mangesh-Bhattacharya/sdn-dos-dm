#!/usr/bin/env bash
# Ryu install (VM-A sdn-lab, VM-C, or the optional controller-only VM-B ryu-ctl). Uses a virtualenv; Ryu 4.34 needs eventlet 0.30.2 and setuptools<58 on Python 3.10.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3-venv python3-pip python3-dev build-essential git net-tools tcpdump
python3 -m venv /opt/ryu-env
/opt/ryu-env/bin/pip install --quiet "setuptools<58" wheel
/opt/ryu-env/bin/pip install --quiet "eventlet==0.30.2" ryu==4.34 pyyaml pytest
ln -sf /opt/ryu-env/bin/ryu-manager /usr/local/bin/ryu-manager
echo "Ryu: $(ryu-manager --version 2>&1)"
echo "Fallback if Ryu fails to build: /opt/ryu-env/bin/pip install os-ken==3.1.1 eventlet (command: osken-manager)"
