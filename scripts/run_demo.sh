#!/usr/bin/env bash
# One command demo: controller + topology + scenario. Run from the repo root with sudo.
#   sudo ./scripts/run_demo.sh [baseline|single|dual|triple|mixed|spoof|custom] [kernel|user] [A|B]
# The topology profile defaults to A, and to B automatically for the triple scenario.
# Env: ATTACKERS, STAGGER_S, SEED, SPOOF (see scripts/scenario.py)
#      GUI=1  also start the read-only live dashboard (controller/dashboard.py) on
#             http://127.0.0.1:8080/ (GUI_HOST / GUI_PORT to change; 0.0.0.0 only on a host-only network)
set -euo pipefail
SCEN=${1:-single}; DP=${2:-kernel}; PROF=${3:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"

if [ -z "$PROF" ]; then
  if [ "$SCEN" = "triple" ]; then PROF=B; else PROF=A; fi
fi
case "$SCEN" in
  baseline|single|dual|triple|mixed|spoof|custom) ;;
  *) echo "scenario must be one of baseline single dual triple mixed spoof custom"; exit 1 ;;
esac
case "$DP" in kernel|user) ;; *) echo "datapath must be kernel or user"; exit 1 ;; esac
case "$PROF" in
  A) TOPO=topology/topic7.yaml;   CFG_IN=config/dos_guard.yaml   ;;
  B) TOPO=topology/topic7_b.yaml; CFG_IN=config/dos_guard_b.yaml ;;
  *) echo "profile must be A or B"; exit 1 ;;
esac

# Controller runtime. Ryu is the project's controller (course requirement), so
# ryu-manager is always used when present. setup_lab.py installs Ryu 4.34 in
# /opt/ryu-env (Python 3.9) and links /usr/local/bin/ryu-manager.
# os-ken is kept only as a development fallback and prints a warning.
if command -v ryu-manager >/dev/null 2>&1; then
  MGR=(ryu-manager)
elif [ -x /opt/ryu-env/bin/ryu-manager ]; then
  MGR=(/opt/ryu-env/bin/ryu-manager)
elif python3 -c "import os_ken" >/dev/null 2>&1; then
  echo "WARNING: Ryu not found, falling back to os-ken. The graded demo must run on Ryu:"
  echo "         sudo python3 scripts/setup_lab.py   (installs Ryu 4.34 in /opt/ryu-env)"
  MGR=(python3 "$ROOT/scripts/osken_manager.py")
else
  echo "No controller runtime. Install Ryu: sudo python3 scripts/setup_lab.py"
  exit 1
fi
OUT="results/$(date +%Y%m%d_%H%M%S)_${PROF}_$SCEN"; mkdir -p "$OUT"
./scripts/cleanup.sh >/dev/null 2>&1 || true

python3 - "$CFG_IN" "$OUT" <<'PY'
import sys, yaml
src, out = sys.argv[1], sys.argv[2]
c = yaml.safe_load(open(src)); c["log_dir"] = out
yaml.safe_dump(c, open(f"{out}/run_config.yaml", "w"))
PY

APPS=(controller/dos_guard.py)
WSAPI=()
if [ "${GUI:-0}" = "1" ]; then
  APPS+=(controller/dashboard.py)
  WSAPI=(--wsapi-host "${GUI_HOST:-127.0.0.1}" --wsapi-port "${GUI_PORT:-8080}")
fi
echo "profile $PROF | topology $TOPO | config $CFG_IN | controller ${MGR[*]} | apps ${APPS[*]}" | tee "$OUT/run_info.txt"
DOS_GUARD_CONFIG="$OUT/run_config.yaml" "${MGR[@]}" --ofp-tcp-listen-port 6653 "${WSAPI[@]}" "${APPS[@]}" \
  > "$OUT/controller.log" 2>&1 &
CPID=$!; sleep 3
if ! kill -0 "$CPID" 2>/dev/null; then
  echo "controller exited at start; see $OUT/controller.log:"; tail -20 "$OUT/controller.log"; exit 1
fi
if [ "${GUI:-0}" = "1" ]; then
  echo "dashboard: http://${GUI_HOST:-127.0.0.1}:${GUI_PORT:-8080}/  (read only; open it in the VM's browser)"
fi
trap 'kill $CPID 2>/dev/null; ./scripts/cleanup.sh >/dev/null 2>&1' EXIT
SCEN=$SCEN OUT="$OUT" TOPO="$TOPO" \
  python3 topology/build_topology.py --config "$TOPO" --datapath "$DP" --script scripts/scenario.py \
  | tee "$OUT/scenario.log"
echo "Results in $OUT"; python3 analysis/analyze.py "$OUT" || true
