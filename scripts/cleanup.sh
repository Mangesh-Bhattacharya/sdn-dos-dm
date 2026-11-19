#!/usr/bin/env bash
mn -c >/dev/null 2>&1; pkill -f dos_guard.py 2>/dev/null; pkill hping3 2>/dev/null; pkill iperf 2>/dev/null; exit 0
