#!/usr/bin/env bash
# Live flow table view on s1 (OpenFlow 1.3). Drop rules show priority=100 with no actions.
watch -n1 "sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | sed 's/cookie=0x0, //'"
