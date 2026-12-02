#!/usr/bin/env bash
# Ryu 4.34, the project's controller, on a private CPython 3.9. Same on Ubuntu
# 22.04, 24.04 and 26.04; the system Python is not touched.
#
# Why: Ryu is unmaintained. Ryu 4.34 fails on Python 3.10+ (eventlet 0.30.2
# cannot patch the now-immutable TimeoutError; dnspython uses the removed
# collections.MutableMapping), and every current Ubuntu ships 3.10 or newer.
# Its sdist also needs setuptools<58 (hooks.py calls easy_install.get_script_args)
# and pbr at build time, so the build runs without isolation on those pins.
# This is the same procedure as install_ryu() in scripts/setup_lab.py.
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
