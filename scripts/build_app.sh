#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="/opt/homebrew/bin:/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin:$PATH"
export SDKROOT="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"

APP_DIR="build/007 First Light.app"
SHADER_DIR="build/shaders_msl"

echo "[1/4] Extracting all real DXIL shaders from PipelineCache.bin..."
python3 scripts/extract_shaders.py "/Users/katoaroosultan/Games/007 First Light/Retail/PipelineCache.bin" "$SHADER_DIR" 10000

echo "[2/4] Compiling batched MSL shaders into 007FirstLight.metallib..."
METAL_BIN="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/metal"
METALLIB_BIN="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/metallib"
if [ -x "$METAL_BIN" ] && [ -x "$METALLIB_BIN" ]; then
    AIR_FILES=()
    for f in "$SHADER_DIR"/batch_*.metal; do
        air="${f%.metal}.air"
        "$METAL_BIN" -c "$f" -o "$air"
        AIR_FILES+=("$air")
    done
    "$METALLIB_BIN" "${AIR_FILES[@]}" -o "$SHADER_DIR/007FirstLight.metallib"
    echo "Built $SHADER_DIR/007FirstLight.metallib (${#AIR_FILES[@]} batches)"
else
    echo "Metal offline compiler not found at $METAL_BIN; skipping .metallib link"
fi

echo "[3/4] Building native ARM64 + Metal 4 binary..."
cmake --build build --target 007FirstLight_recomp

echo "[4/4] Packaging macOS .app bundle -> $APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/shaders_msl"
install -m 755 build/007FirstLight_recomp "$APP_DIR/Contents/MacOS/007FirstLight_recomp"
cp "$SHADER_DIR"/batch_*.metal "$APP_DIR/Contents/Resources/shaders_msl/"
if [ -f "$SHADER_DIR/007FirstLight.metallib" ]; then
    cp "$SHADER_DIR/007FirstLight.metallib" "$APP_DIR/Contents/Resources/007FirstLight.metallib"
fi

# Valve's libsteam_api.dylib uses @loader_path/libsteam_api.dylib -> place directly in Contents/MacOS/
for candidate in "${STEAMWORKS_SDK_DIR:-}/redistributable_bin/osx/libsteam_api.dylib" "./libsteam_api.dylib" "/usr/local/lib/libsteam_api.dylib" "/opt/homebrew/lib/libsteam_api.dylib"; do
    if [ -n "$candidate" ] && [ -f "$candidate" ]; then
        install -m 755 "$candidate" "$APP_DIR/Contents/MacOS/libsteam_api.dylib"
        echo "Bundled native Steamworks SDK into Contents/MacOS/ from $candidate"
        lipo -info "$APP_DIR/Contents/MacOS/libsteam_api.dylib" || true
        break
    fi
done
printf '5283790\n' > "$APP_DIR/Contents/MacOS/steam_appid.txt"
printf '5283790\n' > build/steam_appid.txt
echo "Configured Steam app ID 5283790 for the native recomp"
echo "Verifying binary load paths:"
otool -L "$APP_DIR/Contents/MacOS/007FirstLight_recomp" | head -n 12

cat > "$APP_DIR/Contents/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>007 First Light</string>
    <key>CFBundleDisplayName</key>
    <string>007 First Light (Metal 4 Recomp)</string>
    <key>CFBundleIdentifier</key>
    <string>com.recomp.007firstlight.metal4</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>007FirstLight_recomp</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

echo "Bundle ready: $APP_DIR"
