#!/usr/bin/env bash
set -euo pipefail

GUI_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$GUI_DIR/.." && pwd)"
VERSION="1.3.0"

BUILD_DIR="$GUI_DIR/build"
DIST_DIR="$GUI_DIR/dist"
APP_NAME="CheckFile.app"
APP_DIR="$BUILD_DIR/$APP_NAME"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RES_DIR="$CONTENTS_DIR/Resources"
STAGE_DIR="$BUILD_DIR/dmg_stage"
DMG_PATH="$DIST_DIR/CheckFile-v${VERSION}.dmg"

rm -rf "$BUILD_DIR" "$DMG_PATH" "$DIST_DIR"/CheckFile-ULTRA-PRO-MAX-*.dmg
mkdir -p "$MACOS_DIR" "$RES_DIR" "$DIST_DIR" "$STAGE_DIR"

echo "1/6 Building universal v${VERSION} checkfile CLI core..."
make -C "$ROOT_DIR" clean >/dev/null
make -C "$ROOT_DIR" universal
cp "$ROOT_DIR/checkfile" "$RES_DIR/checkfile"
chmod 755 "$RES_DIR/checkfile"

echo "2/6 Generating native macOS app icon..."
swift "$GUI_DIR/make_icon.swift" "$ROOT_DIR/assets/banner.png" "$BUILD_DIR/AppIcon.iconset"
iconutil -c icns "$BUILD_DIR/AppIcon.iconset" -o "$RES_DIR/AppIcon.icns"

echo "3/6 Compiling universal SwiftUI app (arm64 + x86_64)..."
if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
  export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
fi

xcrun swiftc -O -parse-as-library -swift-version 5 -target arm64-apple-macos13.0 \
  -framework SwiftUI -framework AppKit \
  "$GUI_DIR/CheckFileGUI.swift" -o "$BUILD_DIR/CheckFile-arm64"

xcrun swiftc -O -parse-as-library -swift-version 5 -target x86_64-apple-macos13.0 \
  -framework SwiftUI -framework AppKit \
  "$GUI_DIR/CheckFileGUI.swift" -o "$BUILD_DIR/CheckFile-x86_64"

lipo -create -output "$MACOS_DIR/CheckFile" \
  "$BUILD_DIR/CheckFile-arm64" "$BUILD_DIR/CheckFile-x86_64"
chmod 755 "$MACOS_DIR/CheckFile"

echo "4/6 Writing Info.plist..."
cat > "$CONTENTS_DIR/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>CheckFile</string>
  <key>CFBundleExecutable</key>
  <string>CheckFile</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.davidzejdlik.checkfile-gui</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>CheckFile</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

echo "5/6 Ad-hoc signing app bundle..."
codesign --force --deep --sign - "$APP_DIR"

echo "6/6 Creating compressed DMG..."
cp -R "$APP_DIR" "$STAGE_DIR/$APP_NAME"
ln -s /Applications "$STAGE_DIR/Applications"
cat > "$STAGE_DIR/README.txt" <<EOF
CheckFile v${VERSION} for macOS (Apple Silicon + Intel)

Install:
  Drag CheckFile.app into Applications.

First launch (unsigned developer build):
  Right-click CheckFile.app -> Open -> Open
  (or run: xattr -cr /Applications/CheckFile.app)

Supports SHA-256, BLAKE3, and XXH3-128 checksums.
EOF

hdiutil create \
  -volname "CheckFile" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

# Restore native optimized checkfile binary in repo root
make -C "$ROOT_DIR" clean >/dev/null
make -C "$ROOT_DIR" >/dev/null

echo "DONE! DMG created at: $DMG_PATH"
ls -lh "$DMG_PATH"
