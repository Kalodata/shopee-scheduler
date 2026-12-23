#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="${1:-/var/app/current}"
VENV_DIR="${SHOPEE_VENV_DIR:-/var/app/venv}"
cd "$PROJECT_DIR"

export PYTHONUNBUFFERED=1

if [[ -f "$PROJECT_DIR/deploy/aws-s3-runtime.env" ]]; then
    set -a
    source "$PROJECT_DIR/deploy/aws-s3-runtime.env"
    set +a
fi

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    echo "缺少虚拟环境：请先运行 deploy/install_dependencies.sh" >&2
    exit 1
fi

exec "$VENV_DIR/bin/python" -m uvicorn app:app --host 0.0.0.0 --port 8000 --workers 1
