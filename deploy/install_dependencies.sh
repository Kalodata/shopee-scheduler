#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="${1:-/var/app/current}"
APP_DIR="${SHOPEE_APP_DIR:-/var/app}"
VENV_DIR="$APP_DIR/venv"
cd "$PROJECT_DIR"

PYTHON_BIN=""
for candidate in python3.11 python3.12 python3.13 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; assert (3, 11) <= sys.version_info[:2] < (3, 14)' 2>/dev/null; then
        PYTHON_BIN="$(command -v "$candidate")"
        break
    fi
done
if [[ -z "$PYTHON_BIN" ]]; then
    echo "服务器需要 Python 3.11-3.13" >&2
    exit 1
fi

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m ensurepip --upgrade
"$VENV_DIR/bin/python" -m pip install --no-cache-dir -r requirements.txt
"$VENV_DIR/bin/python" -m pip check

find deploy -name '*.sh' -type f -exec chmod +x {} \;
echo "依赖准备完成"
