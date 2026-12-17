#!/bin/sh
# Build universal (Apple Silicon + Intel) e empacota em .dmg com atalho para /Applications
set -eu
cd "$(dirname "$0")/.."

APP="ip-scanner"
BUILD="build"
STAGE="$BUILD/dmg"
DMG="$BUILD/IP Scanner.dmg"

xcodebuild -project "$APP.xcodeproj" -scheme "$APP" -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath "$BUILD/derived" \
  ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO build

rm -rf "$STAGE"
mkdir -p "$STAGE"
ditto "$BUILD/derived/Build/Products/Release/IP Scanner.app" "$STAGE/IP Scanner.app"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "IP Scanner" -srcfolder "$STAGE" -ov -format UDZO "$DMG"

lipo -archs "$STAGE/IP Scanner.app/Contents/MacOS/IP Scanner"
echo "OK: $DMG"
