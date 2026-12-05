#!/usr/bin/env bash

set -euo pipefail

PID="${1:?Usage: $0 <zurvan_pid> [output_csv]}"
OUT="${2:-soak_metrics.csv}"

echo "timestamp,rss_kb,vsz_kb,open_fds,cpu_pct" > "$OUT"
while kill -0 "$PID" 2>/dev/null; do
  TS="$(date -Iseconds)"
  RSS="$(awk '/VmRSS:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)"
  VSZ="$(awk '/VmSize:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)"
  FDS="$(ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l || echo 0)"
  CPU="$(ps -p "$PID" -o %cpu= 2>/dev/null | tr -d ' ' || echo 0)"
  echo "$TS,$RSS,$VSZ,$FDS,$CPU" >> "$OUT"
  sleep 60
done
