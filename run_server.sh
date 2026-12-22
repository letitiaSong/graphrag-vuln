#!/usr/bin/env bash
# 漏洞知识图谱 GraphRAG 问答系统 —— 一键启动（Linux / macOS）
#   ./run_server.sh              默认 127.0.0.1:8010
#   PORT=9000 ./run_server.sh    指定端口
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/src"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8010}"
PY="${PYTHON:-python3}"

if ! "$PY" -c "import fastapi, uvicorn" >/dev/null 2>&1; then
  echo "[提示] 缺少依赖，正在安装 requirements.txt ..."
  "$PY" -m pip install -r "$ROOT/requirements.txt"
fi

if [ ! -d "$ROOT/data/processed/vertices" ]; then
  echo "[提示] 未找到 data/processed，正在从 data/raw 重建图谱 ..."
  "$PY" "$SRC/kg/build_kg.py"
fi

export PYTHONIOENCODING=utf-8
echo "启动服务：http://$HOST:$PORT/"
cd "$SRC"
exec "$PY" -m uvicorn api.app:app --host "$HOST" --port "$PORT"