#!/bin/bash
# MiniRecon 终端版：被桌面 App 调用，也可直接双击
set -u
DIR="$HOME/MiniRecon"
PORT=8764
URL="http://127.0.0.1:$PORT"
cd "$DIR" || { echo "找不到 $DIR"; read -r -p "按回车关闭…" _; exit 1; }
if curl -s -m 1 "$URL/api/state" >/dev/null 2>&1; then
  echo "MiniRecon 已经在运行：$URL"
  open "$URL"
  exit 0
fi
PY=""
for c in /opt/anaconda3/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
[ -z "$PY" ] && { echo "没找到 Python 3.9+"; read -r -p "按回车关闭…" _; exit 1; }
echo "▶ MiniRecon 控制台 $URL"
echo "  停止：Ctrl+C，或关掉这个窗口"
exec "$PY" minirecon.py web
