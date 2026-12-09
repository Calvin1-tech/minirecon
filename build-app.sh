#!/usr/bin/env bash
# 生成桌面 App（~/Desktop/MiniRecon.app）——只是个壳：双击后调起终端里的 MiniRecon.command
set -euo pipefail
NAME="MiniRecon"
APP="${1:-$HOME/Desktop/$NAME.app}"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>$NAME</string>
  <key>CFBundleIdentifier</key><string>local.minirecon.console</string>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundleDisplayName</key><string>$NAME 控制台</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.11.0</string>
  <key>CFBundleVersion</key><string>6</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

cat > "$APP/Contents/MacOS/$NAME" <<SH
#!/bin/bash
# 双击入口：服务已在跑就直接开页面，否则调起终端命令
set -u
URL="http://127.0.0.1:8764"
CMD="\$HOME/$NAME/$NAME.command"

if curl -s -m 1 "\$URL/api/state" >/dev/null 2>&1; then
  open "\$URL"
  exit 0
fi
if [ ! -x "\$CMD" ]; then
  /usr/bin/osascript -e 'display alert "$NAME" message "找不到 ~/$NAME/$NAME.command，先在源码目录跑 ./deploy.sh。"' >/dev/null 2>&1
  exit 1
fi
open -a Terminal "\$CMD"
SH

chmod +x "$APP/Contents/MacOS/$NAME"
codesign --force --sign - "$APP" >/dev/null 2>&1 || true
echo "已生成 $APP"
