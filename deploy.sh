#!/usr/bin/env bash
# 把 workspace 里的源码同步到运行副本 ~/MiniRecon（桌面 App/command 跑的是那份）
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DST="$HOME/MiniRecon"
mkdir -p "$DST/web" "$DST/lab" "$DST/reports" "$DST/plugins"
cp -a "$SRC/minirecon.py" "$SRC/web.py" "$SRC/i18n.py" "$SRC/selftest.py" "$DST/"
cp -a "$SRC/launcher.command" "$DST/MiniRecon.command"
cp -a "$SRC/launcher.sh" "$SRC/install.sh" "$DST/"
chmod +x "$DST/MiniRecon.command" "$DST/launcher.sh" "$DST/install.sh"
cp -a "$SRC/web/index.html" "$DST/web/"
cp -a "$SRC/lab/app.py" "$DST/lab/"
cp -a "$SRC/plugins/." "$DST/plugins/" 2>/dev/null || true
for f in LICENSE AUTHORIZED_USE.md SECURITY.md; do
  if [ -f "$SRC/$f" ]; then cp -a "$SRC/$f" "$DST/$f"; fi
done
mkdir -p "$DST/docs"
cp -a "$SRC/docs/." "$DST/docs/"
if [ -f "$SRC/lab/lab.db" ]; then cp -a "$SRC/lab/lab.db" "$DST/lab/"; fi
echo "已同步到 $DST"
