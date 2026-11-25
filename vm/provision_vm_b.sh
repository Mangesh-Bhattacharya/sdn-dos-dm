#!/usr/bin/env bash
# VM-B ryu-ctl: controller-only VM for the optional two-VM demo, and the legacy
# Ryu runtime for VM-C.
#
# Which runtime you get depends on the release:
#   Ubuntu 24.04 and newer  -> os-ken from apt. Ryu cannot be installed here:
#                              it does not build on Python 3.12+.
#   Ubuntu 22.04            -> Ryu 4.34, but NOT on the system Python. Ubuntu
#                              22.04 ships Python 3.10, and Ryu 4.34 fails at
#                              import on 3.10: eventlet 0.30.2 cannot patch the
#                              now-immutable TimeoutError, and dnspython uses the
#                              removed collections.MutableMapping. The fix is to
#                              build the venv on Python 3.9 (from deadsnakes),
#                              which is the last interpreter Ryu 4.34 supports
#                              cleanly. Verified: ryu-manager 4.34 loads the
#                              DosGuard app on 3.9.
#   Ubuntu 20.04 and older  -> Ryu 4.34 on the system Python 3.8 directly.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
MAJOR=${VERSION_ID%%.*}

apt-get update -y
apt-get install -y python3-pip python3-venv python3-dev python3-yaml build-essential git curl software-properties-common

build_ryu_venv() {  # $1 = python interpreter to build the venv with
  local PY="$1"
  rm -rf /opt/ryu-env
  "$PY" -m venv /opt/ryu-env
  # Ryu 4.34's sdist build is caught between two failures, so the build
  # environment is pinned explicitly rather than left to pip:
  #   * Modern setuptools (>=58) removed easy_install.get_script_args, which
  #     Ryu's hooks.py calls at build time -> build error. Needs setuptools<58.
  #   * Ryu uses pbr to stamp its version; if pbr is absent at build time the
  #     sdist builds as 0.0.0 and pip rejects it. Needs pbr present.
  # Pre-installing setuptools<58, wheel and pbr, then building with
  # --no-build-isolation, gives a deterministic build that does not depend on
  # whatever setuptools pip's isolated build would otherwise fetch.
  /opt/ryu-env/bin/python -m pip install --quiet "pip<24" "setuptools<58" wheel pbr
  /opt/ryu-env/bin/python -m pip install --quiet --no-build-isolation \
      "ryu==4.34" "eventlet==0.30.2" pyyaml pytest
  ln -sf /opt/ryu-env/bin/ryu-manager /usr/local/bin/ryu-manager
  echo "controller runtime: Ryu 4.34 on $("$PY" -V 2>&1)"
  echo "start with: ryu-manager --ofp-tcp-listen-port 6653 controller/dos_guard.py"
  /opt/ryu-env/bin/ryu-manager --version
}

if [ "$MAJOR" -ge 24 ]; then
  apt-get install -y python3-os-ken || pip3 install --break-system-packages os-ken
  echo "controller runtime: os-ken (library only, no manager binary)."
  echo "start with: python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py"
elif [ "$MAJOR" -eq 22 ]; then
  # Ryu 4.34 will not run on 22.04's Python 3.10. Build on Python 3.9 instead.
  if ! command -v python3.9 >/dev/null 2>&1; then
    add-apt-repository -y ppa:deadsnakes/ppa
    apt-get update -y
    apt-get install -y python3.9 python3.9-venv python3.9-dev
  fi
  build_ryu_venv python3.9
else
  # 20.04 and older: system Python (3.8) runs Ryu 4.34 directly.
  build_ryu_venv python3
fi
