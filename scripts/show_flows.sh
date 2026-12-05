#!/usr/bin/env bash
# Live flow table of s1 (OpenFlow 1.3), one compact line per rule, refreshed every second.
# A plain loop instead of `watch`: watch mangles the output in some terminals (Windows Terminal/WSL).
#   110  in_port=N            -> drop   spoofed-source flood: whole port blocked
#   100  nw_src=10.0.0.X      -> drop   one attacking source blocked
#    10  in_port,src,dst      -> output normal forwarding, one rule per pair
#     0  (table-miss)         -> meter:1,CONTROLLER (Packet-Ins capped by the meter)
# Run with sudo, or after `sudo -v`. Ctrl+C to stop.
SW=${1:-s1}
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
while true; do
  OUT=$($SUDO ovs-ofctl -O OpenFlow13 dump-flows "$SW" 2>&1)
  printf '\033[H\033[2J'
  printf 'Flow table of %s   %s   (drop rules first)\n\n' "$SW" "$(date +%T)"
  printf '%-5s %12s  %-44s %s\n' PRIO PACKETS MATCH ACTIONS
  printf '%-5s %12s  %-44s %s\n' ---- ------- ----- -------
  echo "$OUT" | awk '
    /priority=/ {
      prio=0; pk=0; act=""; m=""
      if (match($0, /priority=[0-9]+/)) prio=substr($0, RSTART+9, RLENGTH-9)
      if (match($0, /n_packets=[0-9]+/)) pk=substr($0, RSTART+10, RLENGTH-10)
      if (match($0, /actions=.*/)) act=substr($0, RSTART+8)
      if (act=="" || act=="drop") act="DROP"
      gsub(/"s1-eth/, "", act); gsub(/"/, "", act)
      rest=$0; sub(/.*priority=[0-9]+,?/, "", rest); sub(/ ?actions=.*/, "", rest)
      gsub(/ip,|eth_type=0x0800,|"s1-eth/, "", rest); gsub(/"/, "", rest)
      m=(rest=="" ? "(table-miss)" : rest)
      if (prio==10 && pk==0) { idle++; next }   # e.g. one per spoofed address: hidden, counted below
      printf "%05d|%012d|%-5s %12s  %-44s %s\n", 99999-prio, 999999999999-pk, prio, pk, m, act
    }
    END { if (idle) printf "99999|999999999999|      (%d forwarding rules with 0 packets hidden)\n", idle }' \
    | sort | cut -d"|" -f3- | awk 'NR<=18 || /hidden/'
  echo "$OUT" | grep -q "is not a bridge" && echo "(switch $SW not up yet: start the topology)"
  sleep 1
done
