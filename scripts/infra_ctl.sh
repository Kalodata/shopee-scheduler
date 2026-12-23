#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/mamba/envs/shopee/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGDATA="${PGDATA:-$HOME/pgdata}"
REDISDATA="${REDISDATA:-$HOME/redisdata}"
LOGDIR="${LOGDIR:-$HOME/logs}"
mkdir -p "$PGDATA" "$REDISDATA" "$LOGDIR"

cmd="${1:-status}"

case "$cmd" in
  start)
    if ! pg_ctl -D "$PGDATA" status >/dev/null 2>&1; then
      pg_ctl -D "$PGDATA" -l "$LOGDIR/postgres.log" start
    fi
    if ! redis-cli -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1; then
      redis-server --bind 127.0.0.1 --port 6379 --dir "$REDISDATA" --daemonize yes --logfile "$LOGDIR/redis.log"
    fi
    if ! pgrep -f "uvicorn app:app --host 127.0.0.1 --port 8002" >/dev/null 2>&1; then
      cd "$ROOT/email_registry"
      nohup uvicorn app:app --host 127.0.0.1 --port 8002 --no-access-log > "$LOGDIR/email_registry.log" 2>&1 < /dev/null &
      sleep 1
    fi
    if ! pgrep -f "uvicorn workers.web_panel:app" >/dev/null 2>&1; then
      cd "$ROOT"
      nohup "$ROOT/.venv/bin/uvicorn" workers.web_panel:app --host 0.0.0.0 --port "${PANEL_PORT:-8080}" --no-access-log > "$LOGDIR/web_panel.log" 2>&1 < /dev/null &
      sleep 1
    fi
    ;;
  stop)
    pkill -f "uvicorn workers.web_panel:app" >/dev/null 2>&1 || true
    pkill -f "uvicorn app:app --host 127.0.0.1 --port 8002" >/dev/null 2>&1 || true
    redis-cli -h 127.0.0.1 -p 6379 shutdown >/dev/null 2>&1 || true
    if pg_ctl -D "$PGDATA" status >/dev/null 2>&1; then
      pg_ctl -D "$PGDATA" stop
    fi
    ;;
  status)
    echo -n "postgres: "; pg_ctl -D "$PGDATA" status >/dev/null 2>&1 && echo "RUNNING (127.0.0.1:5432)" || echo "STOPPED"
    echo -n "redis:    "; redis-cli -h 127.0.0.1 -p 6379 ping 2>/dev/null || echo "STOPPED"
    echo -n "email:    "; pgrep -f "uvicorn app:app" >/dev/null 2>&1 && echo "RUNNING (127.0.0.1:8002)" || echo "STOPPED"
    echo -n "panel:    "; pgrep -f "uvicorn workers.web_panel:app" >/dev/null 2>&1 && echo "RUNNING (0.0.0.0:${PANEL_PORT:-8080})" || echo "STOPPED"
    ;;
  *)
    echo "Usage: $0 {start|stop|status}" >&2
    exit 1
    ;;
esac
