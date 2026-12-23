#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PID_DIR="$ROOT/logs/pids"
PY="$ROOT/.venv/bin/python"

echo "=== PROCESSES ==="
shopt -s nullglob
for pf in "$PID_DIR"/*.pid; do
  name="$(basename "$pf" .pid)"
  pid="$(cat "$pf" 2>/dev/null || true)"
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    echo "RUNNING  $name  pid=$pid"
  else
    echo "DEAD     $name  pid=$pid"
  fi
done

echo "=== CLIENTS & QUEUES ==="
if [[ -x "$PY" ]]; then
  "$PY" -c "
from core.account_pg import AccountPGStore
from core.redis_pool import RedisTaskPool
pg = AccountPGStore()
for c in pg.list_enabled_clients():
    ck = c['client_key']
    q = RedisTaskPool(task_name=ck).pending_estimate()
    print(f\"client={ck} plugin={c['task_plugin']} region={c['region']} login={c['requires_login']} priority={c['priority']} redis_q={q}\")
print('captcha_q=', RedisTaskPool(task_name='global').captcha_queue_len())
" 2>/dev/null || true
fi
