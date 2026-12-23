#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="${1:-/var/app/current}"
APP_DIR="${SHOPEE_APP_DIR:-/var/app}"
VENV_DIR="$APP_DIR/venv"
MODEL_DIR="$APP_DIR/models/captcha"
cd "$PROJECT_DIR"

if command -v dnf >/dev/null 2>&1; then
    dnf install -y mesa-libGL glib2 libgomp
elif command -v yum >/dev/null 2>&1; then
    yum install -y mesa-libGL glib2 libgomp
elif command -v apt-get >/dev/null 2>&1; then
    apt-get update
    apt-get install -y libgl1 libglib2.0-0 libgomp1
fi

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

"$VENV_DIR/bin/python" -m pip install --no-cache-dir \
    --index-url https://download.pytorch.org/whl/cpu \
    -r deploy/requirements-pytorch.txt
"$VENV_DIR/bin/python" -m pip install --no-cache-dir -r requirements.txt

if ! (cd "$MODEL_DIR" 2>/dev/null && sha256sum --status -c "$PROJECT_DIR/deploy/model-files.sha256"); then
    MODEL_URI="$(cat deploy/models.oss-uri)"
    MODEL_ARCHIVE="$(mktemp /tmp/shopee-models.XXXXXX.tar.gz)"
    MODEL_STAGE="$(mktemp -d /tmp/shopee-models.XXXXXX)"
    trap 'rm -f "$MODEL_ARCHIVE"; rm -rf "$MODEL_STAGE"' EXIT
    ossutil cp "$MODEL_URI" "$MODEL_ARCHIVE" --force
    tar -xzf "$MODEL_ARCHIVE" -C "$MODEL_STAGE"
    (cd "$MODEL_STAGE" && sha256sum -c "$PROJECT_DIR/deploy/model-files.sha256")
    mkdir -p "$(dirname "$MODEL_DIR")"
    if [[ -e "$MODEL_DIR" ]]; then
        mv "$MODEL_DIR" "${MODEL_DIR}.old.$(date +%s)"
    fi
    mv "$MODEL_STAGE" "$MODEL_DIR"
fi

if [[ -f "$PROJECT_DIR/deploy/type11.pt" ]]; then
    mkdir -p "$MODEL_DIR/type11"
    cp -f "$PROJECT_DIR/deploy/type11.pt" "$MODEL_DIR/type11/type11.pt"
fi
if [[ -f "$PROJECT_DIR/deploy/question_bank_new.pkl" ]]; then
    mkdir -p "$MODEL_DIR/type10"
    cp -f "$PROJECT_DIR/deploy/question_bank_new.pkl" "$MODEL_DIR/type10/question_bank_new.pkl"
fi

if [[ -e captcha/models && ! -L captcha/models ]]; then
    rm -rf captcha/models
fi
ln -sfn "$MODEL_DIR" captcha/models

find deploy -name '*.sh' -type f -exec chmod +x {} \;
echo "依赖与模型准备完成"
