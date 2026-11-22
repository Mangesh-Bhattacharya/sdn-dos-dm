#!/usr/bin/env bash
# One command demo: controller + topology + scenario. Run from the repo root with sudo.
#   sudo ./scripts/run_demo.sh [baseline|single|dual|triple|mixed] [kernel|user] [A|B]
# The topology profile defaults to A, and to B automatically for the triple scenario.
set -euo pipefail
SCEN=${1:-single}; DP=${2:-kernel}; PROF=${3:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"

if [ -z "$PROF" ]; then
  if [ "$SCEN" = "triple" ]; then PROF=B; else PROF=A; fi
fi
case "$PROF" in
  A) TOPO=topology/topic7.yaml;   CFG_IN=config/dos_guard.yaml   ;;
  B) TOPO=topology/topic7_b.yaml; CFG_IN=config/dos_guard_b.yaml ;;
  *) echo "profile must be A or B"; exit 1 ;;
esac

MGR=$(command -v osken-manager || command -v ryu-manager || true)
[ -n "$MGR" ] || { echo "osken-manager or ryu-manager not found"; exit 1; }
OUT="results/$(date +%Y%m%d_%H%M%S)_${PROF}_$SCEN"; mkdir -p "$OUT"
./scripts/cleanup.sh >/dev/null 2>&1 || true

python3 - "$CFG_IN" "$OUT" <<'PY'
import sys, yaml
src, out = sys.argv[1], sys.argv[2]
c = yaml.safe_load(open(src)); c["log_dir"] = out
yaml.safe_dump(c, open(f"{out}/run_config.yaml", "w"))
PY

echo "profile $PROF | topology $TOPO | config $CFG_IN | controller $(basename "$MGR")" | tee "$OUT/run_info.txt"
DOS_GUARD_CONFIG="$OUT/run_config.yaml" "$MGR" --ofp-tcp-listen-port 6653 controller/dos_guard.py \
  > "$OUT/controller.log" 2>&1 &
CPID=$!; sleep 3
trap 'kill $CPID 2>/dev/null; ./scripts/cleanup.sh >/dev/null 2>&1' EXIT
SCEN=$SCEN OUT="$OUT" TOPO="$TOPO" \
  python3 topology/build_topology.py --config "$TOPO" --datapath "$DP" --script scripts/scenario.py \
  | tee "$OUT/scenario.log"
echo "Results in $OUT"; python3 analysis/analyze.py "$OUT" || true
