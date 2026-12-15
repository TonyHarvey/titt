#!/bin/sh
# Prometheus agent mode for a customer site (hub 2.23.0):  sh site/agent-mode.sh on | off | status
# In agent mode this site's Prometheus only collects and forwards to the hub; it keeps no database of its own,
# so it needs a fraction of the memory and disk (no more "container disk full" from the local database).
# Alert rules already run on the hub. Checks everything first and puts it back by itself if Prometheus won't start.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
case "${1:-status}" in
  on) python3 "$HERE/promcfg.py" agent-on ;;
  off) python3 "$HERE/promcfg.py" agent-off ;;
  status) python3 "$HERE/promcfg.py" agent-status ;;
  *) echo "Usage: sh site/agent-mode.sh on|off|status"; exit 1 ;;
esac
