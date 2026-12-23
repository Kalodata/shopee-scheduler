#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PID_DIR="$ROOT/logs/pids"

shopt -s nullglob
FILES=("$PID_DIR"/*.pid)

if [[ ${#FILES[@]} -eq 0 ]]; then
  echo "NO_RUNNING_PROCESSES"
  exit 0
fi

for pf in "${FILES[@]}"; do
  name="$(basename "$pf" .pid)"
  pid="$(cat "$pf" 2>/dev/null || true)"
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for _ in {1..20}; do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.5
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    echo "STOPPED $name pid=$pid"
  else
    echo "STALE $name pid=$pid"
  fi
  rm -f "$pf"
done
