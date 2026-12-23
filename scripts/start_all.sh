#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
else
  echo "未找到 Python 解释器" >&2
  exit 1
fi

WORKER_PROCS="${WORKER_PROCS:-2}"
WORKER_SLOTS="${WORKER_SLOTS:-12}"
CAPTCHA_CONC="${CAPTCHA_CONC:-12}"
PID_DIR="$ROOT/logs/pids"
mkdir -p "$PID_DIR" "$ROOT/logs"

ulimit -n 32768 >/dev/null 2>&1 || true

start_proc() {
  local name="$1"
  shift
  local pid_file="$PID_DIR/${name}.pid"
  local log_file="$ROOT/logs/${name}.log"
  if [[ -f "$pid_file" ]]; then
    local old_pid
    old_pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
      echo "SKIP $name (already running pid=$old_pid)"
      return 0
    fi
    rm -f "$pid_file"
  fi
  nohup "$PY" -u "$@" >> "$log_file" 2>&1 < /dev/null &
  local new_pid=$!
  echo "$new_pid" > "$pid_file"
  sleep 0.5
  if kill -0 "$new_pid" 2>/dev/null; then
    echo "STARTED $name pid=$new_pid log=$log_file"
  else
    echo "FAILED $name (check $log_file)" >&2
    rm -f "$pid_file"
    return 1
  fi
}

# 多客户优先级模式（登录态任务架构，不含 TG 推送）
start_proc "account_keeper" workers/account_keeper.py
start_proc "captcha_worker" workers/captcha_worker.py --task global --concurrency "$CAPTCHA_CONC"
start_proc "task_feeder" workers/task_feeder.py

for i in $(seq 1 "$WORKER_PROCS"); do
  start_proc "task_worker_${i}" workers/task_worker.py --worker-id "$(hostname -s)-w${i}" --slots "$WORKER_SLOTS"
done
