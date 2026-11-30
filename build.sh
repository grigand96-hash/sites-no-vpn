#!/bin/bash
# Собирает «Сайты без VPN.app» (Apple Silicon + Intel).
#   ./build.sh            — собрать в build/
#   ./build.sh --install  — собрать и положить в ~/Applications
#   ./build.sh --zip      — собрать и упаковать в dist/ для релиза
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1.0.0}"
APP="Сайты без VPN.app"
OUT="build/$APP"
MIN_OS=14.0

rm -rf build && mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources"
for arch in arm64 x86_64; do
  swiftc -O -parse-as-library -target "$arch-apple-macos$MIN_OS" app/main.swift -o "build/SitesNoVPN-$arch"
done
lipo -create build/SitesNoVPN-arm64 build/SitesNoVPN-x86_64 -output "$OUT/Contents/MacOS/SitesNoVPN"
rm build/SitesNoVPN-*
cp daemon/vpn-bypass resolver/resolve-sites.py app/AppIcon.icns "$OUT/Contents/Resources/"
cat > "$OUT/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Сайты без VPN</string>
  <key>CFBundleDisplayName</key><string>Сайты без VPN</string>
  <key>CFBundleIdentifier</key><string>local.sites-no-vpn</string>
  <key>CFBundleExecutable</key><string>SitesNoVPN</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_OS</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$OUT"
echo "Собрано: $OUT"

case "${1:-}" in
  --install)
    mkdir -p ~/Applications
    rm -rf ~/Applications/"$APP"
    cp -R "$OUT" ~/Applications/
    echo "Установлено: ~/Applications/$APP" ;;
  --zip)
    mkdir -p dist
    ditto -c -k --keepParent "$OUT" "dist/SitesNoVPN-$VERSION.zip"
    echo "Архив: dist/SitesNoVPN-$VERSION.zip" ;;
esac
