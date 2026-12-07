#!/usr/bin/env bash

set -euo pipefail
export UV_PYTHON_INSTALL_DIR=/opt/uv-python
command -v uv >/dev/null 2>&1 || pip3 install --break-system-packages uv 2>/dev/null || pip3 install uv
UV=$(command -v uv || echo /usr/local/bin/uv)
"$UV" python install 3.9
"$UV" venv --clear -p 3.9 /opt/ryu-env
VIRTUAL_ENV=/opt/ryu-env "$UV" pip install "setuptools<58" wheel pbr
VIRTUAL_ENV=/opt/ryu-env "$UV" pip install --no-build-isolation "ryu==4.34" "eventlet==0.30.2" pyyaml
ln -sf /opt/ryu-env/bin/ryu-manager /usr/local/bin/ryu-manager
echo "controller runtime: $(/opt/ryu-env/bin/ryu-manager --version 2>&1 | tail -1) on $(/opt/ryu-env/bin/python -V)"
echo "start with: ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py"
