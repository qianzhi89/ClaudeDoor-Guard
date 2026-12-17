#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$SCRIPT_DIR/Sources"
APP_NAME="ClaudeDoor.app"
OUT_APP="$SCRIPT_DIR/$APP_NAME"
UNIVERSAL=0

for arg in "$@"; do
    case "$arg" in
        --universal) UNIVERSAL=1 ;;
        --out=*) OUT_APP="${arg#*=}" ;;
        -h|--help)
            echo "Usage: ./build.sh [--universal] [--out=/path/to/ClaudeDoor.app]"
            exit 0
            ;;
    esac
done

if ! command -v swiftc >/dev/null 2>&1; then
    echo "Error: swiftc not found. Please install Xcode Command Line Tools first:"
    echo "  xcode-select --install"
    exit 1
fi

SOURCES=(
    "$SRC_DIR/Models.swift"
    "$SRC_DIR/RegionMatcher.swift"
    "$SRC_DIR/ProxyDetector.swift"
    "$SRC_DIR/SecurityChecks.swift"
    "$SRC_DIR/SecurityHardener.swift"
    "$SRC_DIR/DesktopApp.swift"
    "$SRC_DIR/DoorVisualView.swift"
    "$SRC_DIR/LauncherWindow.swift"
    "$SRC_DIR/main.swift"
)

rm -rf "$OUT_APP"
mkdir -p "$OUT_APP/Contents/MacOS" "$OUT_APP/Contents/Resources"

COMMON_FLAGS=(
    -swift-version 5
    -O
    -framework Cocoa
    -framework Security
    -framework SystemConfiguration
    -framework CoreLocation
)

BIN_OUT="$OUT_APP/Contents/MacOS/ClaudeDoor"

if [ "$UNIVERSAL" -eq 1 ]; then
    echo "Building Universal Binary (arm64 + x86_64)..."
    TMP_ARM="$(mktemp /tmp/claudedoor_arm64.XXXXXX)"
    TMP_X64="$(mktemp /tmp/claudedoor_x86_64.XXXXXX)"
    trap 'rm -f "$TMP_ARM" "$TMP_X64"' EXIT
    swiftc "${COMMON_FLAGS[@]}" -target arm64-apple-macos12.0 "${SOURCES[@]}" -o "$TMP_ARM"
    swiftc "${COMMON_FLAGS[@]}" -target x86_64-apple-macos12.0 "${SOURCES[@]}" -o "$TMP_X64"
    lipo -create "$TMP_ARM" "$TMP_X64" -output "$BIN_OUT"
else
    ARCH="$(uname -m)"
    echo "Building native macOS binary ($ARCH)..."
    swiftc "${COMMON_FLAGS[@]}" -target "${ARCH}-apple-macos12.0" "${SOURCES[@]}" -o "$BIN_OUT"
fi

# Generate Info.plist
cat > "$OUT_APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleExecutable</key>
    <string>ClaudeDoor</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.claudedoor.guard</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>ClaudeDoor</string>
    <key>CFBundleDisplayName</key>
    <string>ClaudeDoor Guard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>3.0.0</string>
    <key>CFBundleVersion</key>
    <string>300</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

# Generate crisp macOS AppIcon.icns using built-in CoreGraphics + iconutil
if command -v iconutil >/dev/null 2>&1; then
    ICON_WORK="$(mktemp -d /tmp/claudedoor_icon.XXXXXX)"
    ICONSET="$ICON_WORK/AppIcon.iconset"
    mkdir -p "$ICONSET"
    cat > "$ICON_WORK/gen_icon.swift" <<'ICONSWIFT'
import Cocoa

let outDir = CommandLine.arguments[1]
let sizes: [(Int, String)] = [
    (16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png")
]

let coral = NSColor(srgbRed: 0xD9/255.0, green: 0x77/255.0, blue: 0x57/255.0, alpha: 1)
let coralLight = NSColor(srgbRed: 0xF0/255.0, green: 0x9C/255.0, blue: 0x7B/255.0, alpha: 1)
let bgDark = NSColor(srgbRed: 0x14/255.0, green: 0x14/255.0, blue: 0x16/255.0, alpha: 1)
let innerGlow = NSColor(srgbRed: 0x36/255.0, green: 0x24/255.0, blue: 0x1D/255.0, alpha: 1)

for (px, name) in sizes {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    )!
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = ctx
    let s = CGFloat(px) / 100.0
    ctx.cgContext.translateBy(x: 0, y: CGFloat(px))
    ctx.cgContext.scaleBy(x: s, y: -s)

    let squircle = NSBezierPath(roundedRect: CGRect(x: 6, y: 6, width: 88, height: 88), xRadius: 20, yRadius: 20)
    bgDark.setFill(); squircle.fill()
    NSColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.16).setStroke()
    squircle.lineWidth = 1.6; squircle.stroke()

    let frame = NSBezierPath(roundedRect: CGRect(x: 27, y: 17, width: 46, height: 66), xRadius: 4, yRadius: 4)
    innerGlow.setFill(); frame.fill()
    coral.setStroke(); frame.lineWidth = 3.2; frame.stroke()

    let leaf = NSBezierPath()
    leaf.move(to: NSPoint(x: 33, y: 23))
    leaf.line(to: NSPoint(x: 56, y: 16))
    leaf.line(to: NSPoint(x: 56, y: 84))
    leaf.line(to: NSPoint(x: 33, y: 77))
    leaf.close()
    coral.setFill(); leaf.fill()
    coralLight.setStroke(); leaf.lineWidth = 1.2; leaf.stroke()

    let base = NSBezierPath()
    base.move(to: NSPoint(x: 20, y: 83)); base.line(to: NSPoint(x: 80, y: 83))
    coral.setStroke(); base.lineWidth = 3.2; base.lineCapStyle = .round; base.stroke()

    NSGraphicsContext.restoreGraphicsState()
    if let png = rep.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: (outDir as NSString).appendingPathComponent(name)))
    }
}
ICONSWIFT
    if swift "$ICON_WORK/gen_icon.swift" "$ICONSET" >/dev/null 2>&1; then
        iconutil -c icns "$ICONSET" -o "$OUT_APP/Contents/Resources/AppIcon.icns" >/dev/null 2>&1 || true
    fi
    rm -rf "$ICON_WORK"
fi

# Ad-hoc codesign so macOS launches cleanly locally
if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$OUT_APP" >/dev/null 2>&1 || true
fi

echo "Built successfully: $OUT_APP"
