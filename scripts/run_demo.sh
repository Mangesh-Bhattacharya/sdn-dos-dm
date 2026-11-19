#!/usr/bin/env bash
# One command demo: controller + topology + scenario. Run from repo root with sudo.
#   sudo ./scripts/run_demo.sh [single|dual|mixed|baseline] [kernel|user]
set -euo pipefail
SCEN=${1:-single}; DP=${2:-kernel}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
MGR=$(command -v ryu-manager || command -v osken-manager || true)
[ -n "$MGR" ] || { echo "ryu-manager or osken-manager not found"; exit 1; }
OUT="results/$(date +%Y%m%d_%H%M%S)_$SCEN"; mkdir -p "$OUT"
./scripts/cleanup.sh >/dev/null 2>&1 || true
DOS_GUARD_CONFIG=${DOS_GUARD_CONFIG:-config/dos_guard.yaml} \
  python3 - <<PY
import yaml,os
c=yaml.safe_load(open("config/dos_guard.yaml")); c["log_dir"]="$OUT"
yaml.safe_dump(c,open("$OUT/run_config.yaml","w"))
PY
DOS_GUARD_CONFIG="$OUT/run_config.yaml" "$MGR" --ofp-tcp-listen-port 6653 controller/dos_guard.py \
  > "$OUT/controller.log" 2>&1 &
CPID=$!; sleep 3
trap 'kill $CPID 2>/dev/null; ./scripts/cleanup.sh >/dev/null 2>&1' EXIT
SCEN=$SCEN OUT="$OUT" python3 topology/build_topology.py --datapath "$DP" --script scripts/scenario.py | tee "$OUT/scenario.log"
echo "Results in $OUT"; python3 analysis/analyze.py "$OUT" || true
