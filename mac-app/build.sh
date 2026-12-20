#!/bin/bash
# Builds the status app into build/<display name>.app next to this script.
#
#   ./build.sh
#
# It can be run from any directory. It needs the Xcode command line
# tools (swift, swiftc, sips, iconutil, codesign) and nothing else.
# The app is signed ad hoc, which is enough to run it on the Mac that built it.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

# The two names are written once, in StatusApp.swift. Read them from there.
constant() {
    sed -n "s/^let $1 = \"\\(.*\\)\"\$/\\1/p" StatusApp.swift
}
short_name="$(constant shortName)"
display_name="$(constant displayName)"
if [ -z "$short_name" ] || [ -z "$display_name" ]; then
    echo "build.sh: could not read the names from StatusApp.swift" >&2
    exit 1
fi

version="2.1.0"
build_number="1"
minimum_system="13.0"
bundle_id="local.$short_name.status"
executable="$short_name-status"

build="$here/build"
work="$build/work"
app="$build/$display_name.app"
contents="$app/Contents"

# Start clean, so nothing from an older build is left in the bundle.
rm -rf "$app" "$work"
mkdir -p "$work" "$contents/MacOS" "$contents/Resources"

# 1. Draw the icon and make every size the icon file needs.
xcrun swift make_icon.swift "$work/icon_1024.png"
iconset="$work/AppIcon.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
    double=$((size * 2))
    sips -z "$size" "$size" "$work/icon_1024.png" \
        --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$double" "$double" "$work/icon_1024.png" \
        --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$contents/Resources/AppIcon.icns"

# 2. Compile the one source file.
xcrun swiftc -O -swift-version 6 -parse-as-library \
    -target "$(uname -m)-apple-macos$minimum_system" \
    StatusApp.swift -o "$contents/MacOS/$executable"

# 3. Describe the bundle.
cat > "$contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>$display_name</string>
    <key>CFBundleDisplayName</key>
    <string>$display_name</string>
    <key>CFBundleIdentifier</key>
    <string>$bundle_id</string>
    <key>CFBundleExecutable</key>
    <string>$executable</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleVersion</key>
    <string>$build_number</string>
    <key>LSMinimumSystemVersion</key>
    <string>$minimum_system</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticTermination</key>
    <false/>
    <key>NSSupportsSuddenTermination</key>
    <false/>
</dict>
</plist>
PLIST
plutil -lint "$contents/Info.plist" >/dev/null

# 4. Sign ad hoc and say where the app is.
codesign --force --sign - "$app"
echo "$app"
