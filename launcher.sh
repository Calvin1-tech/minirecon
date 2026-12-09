#!/usr/bin/env bash
# MiniRecon 终端启动器：macOS / Linux 通用。
# 已有控制台在跑就直接打开，否则从 ~/MiniRecon 起一个。
set -u
DIR="${MINIRECON_HOME:-$HOME/MiniRecon}"
PORT="${MINIRECON_PORT:-8764}"
URL="http://127.0.0.1:$PORT"

open_url() {
  if command -v open >/dev/null 2>&1; then
    open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 || true
  fi
}

cd "$DIR" 2>/dev/null || {
  echo "找不到 $DIR（先运行仓库根目录的 install.sh）"
  exit 1
}

if curl -s -m 1 "$URL/api/state" >/dev/null 2>&1; then
  echo "MiniRecon 已经在运行：$URL"
  open_url
  exit 0
fi

PY=""
for c in /opt/anaconda3/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)' 2>/dev/null; then
    PY="$c"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "没找到 Python 3.9+（macOS: brew install python；Debian/Ubuntu: sudo apt install python3）"
  exit 1
fi

echo "▶ MiniRecon 控制台 $URL"
echo "  停止：Ctrl+C"
exec "$PY" minirecon.py web --port "$PORT"
