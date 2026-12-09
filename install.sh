#!/usr/bin/env bash
# MiniRecon 安装器：把仓库同步到 ~/MiniRecon，并放一个 `minirecon` 命令。
# macOS / Linux 通用；只依赖 python3（3.9+），没有任何第三方包。
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DST="${MINIRECON_HOME:-$HOME/MiniRecon}"

command -v python3 >/dev/null 2>&1 || {
  echo "缺 python3。macOS: brew install python；Debian/Ubuntu: sudo apt install python3"
  exit 1
}
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)' || {
  echo "Python 版本太低：$(python3 -V)，需要 3.9+"
  exit 1
}

mkdir -p "$DST"/{web,lab,reports,docs,cache,plugins}
cp -a "$SRC/minirecon.py" "$SRC/web.py" "$SRC/i18n.py" "$SRC/selftest.py" "$DST/"
cp -a "$SRC/web/index.html" "$DST/web/"
cp -a "$SRC/lab/app.py" "$DST/lab/"
cp -a "$SRC/plugins/." "$DST/plugins/"
cp -a "$SRC/launcher.sh" "$DST/launcher.sh"
chmod +x "$DST/launcher.sh"
cp -a "$SRC/docs/." "$DST/docs/"
for f in LICENSE AUTHORIZED_USE.md SECURITY.md README.md CHANGELOG.md; do
  [ -f "$SRC/$f" ] && cp -a "$SRC/$f" "$DST/$f"
done
[ -f "$SRC/lab/lab.db" ] && cp -a "$SRC/lab/lab.db" "$DST/lab/" || true

# 命令入口优先放用户目录（不需要 sudo），实在不行才落到 /usr/local/bin
BIN="$HOME/.local/bin"
if ! mkdir -p "$BIN" 2>/dev/null || [ ! -w "$BIN" ]; then
  BIN="/usr/local/bin"
  if [ ! -w "$BIN" ]; then
    echo "找不到可写的 bin 目录：$HOME/.local/bin 和 /usr/local/bin 都不可写"
    exit 1
  fi
fi
ln -sf "$DST/launcher.sh" "$BIN/minirecon"

if [ "$(uname -s)" = "Linux" ]; then
  APPS="$HOME/.local/share/applications"
  mkdir -p "$APPS"
  cat > "$APPS/minirecon.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=MiniRecon
Comment=Authorized recon console
Exec=$DST/launcher.sh
Terminal=true
Categories=Utility;Security;
DESKTOP
  echo "已写桌面入口：$APPS/minirecon.desktop"
fi

echo "安装完成：$DST"
echo "启动：minirecon    （或 $DST/launcher.sh）"
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "注意：$BIN 不在 PATH 里，先 export PATH=\"$BIN:\$PATH\" 或把上面那行加进 shell 配置" ;;
esac
