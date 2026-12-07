#!/usr/bin/env bash

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3-pip python3-yaml git curl
bash "$(dirname "$0")/install_ryu.sh" 2>/dev/null || bash /home/vagrant/sdn-dos-dm/vm/install_ryu.sh
