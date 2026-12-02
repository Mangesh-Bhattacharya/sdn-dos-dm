#!/usr/bin/env bash
# VM-B ryu-ctl: controller-only VM for the optional two-VM demo. Installs Ryu 4.34
# exactly as on VM-A (private Python 3.9, see vm/install_ryu.sh for why).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3-pip python3-yaml git curl
bash "$(dirname "$0")/install_ryu.sh" 2>/dev/null || bash /home/vagrant/sdn-dos-dm/vm/install_ryu.sh
