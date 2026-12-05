#!/usr/bin/env bash

set -euo pipefail

ACTION="${1:-apply}"
IFACE="${2:-lo}"

case "$ACTION" in
  apply)
    tc qdisc replace dev "$IFACE" root netem delay 150ms 35ms distribution normal loss 5% reorder 2% 50%
    echo "Applied chaos netem profile to $IFACE (150ms±35ms RTT, 5% loss, 2% reorder)."
    ;;
  clear)
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    echo "Cleared netem qdisc on $IFACE."
    ;;
  *)
    echo "Usage: $0 [apply|clear] [iface]" >&2
    exit 1
    ;;
esac
