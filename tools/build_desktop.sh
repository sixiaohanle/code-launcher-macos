#!/bin/zsh
set -eu
cd -- "$(dirname -- "$0")/.."
export CLAUDE_ENTRY_BUNDLE_ID="${CLAUDE_ENTRY_BUNDLE_ID:-io.github.sixiaohanle.claude-entry}"
export CLAUDE_ENTRY_TEAM="${CLAUDE_ENTRY_TEAM:-}"
if [[ ! "$CLAUDE_ENTRY_BUNDLE_ID" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then
  print -u2 '请输入有效的反向域名 Bundle ID。'; exit 2
fi

signing=()
case "${1:-}" in
  --offline) signing+=(CODE_SIGNING_ALLOWED=NO); mode=offline ;;
  '') : "${CLAUDE_ENTRY_TEAM:?签名构建需要设置 CLAUDE_ENTRY_TEAM。}"; mode=signed ;;
  *) print -u2 '用法：./tools/build_desktop.sh [--offline]'; exit 2 ;;
esac
output="$PWD/build/desktop/$mode/$CLAUDE_ENTRY_BUNDLE_ID"
icons="$PWD/build/desktop/AppIcon.iconset"
mkdir -p "$icons" build/firewall-assets
for size in 16 32 128 256 512; do
  /usr/bin/sips -z "$size" "$size" assets/ClaudeEntryIcon.png --out "$icons/icon_${size}x${size}.png" >/dev/null
  /usr/bin/sips -z "$((size * 2))" "$((size * 2))" assets/ClaudeEntryIcon.png --out "$icons/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$icons" -o build/firewall-assets/AppIcon.icns
xcodegen generate --spec desktop-project.yml
xcodebuild -project ClaudeEntry.xcodeproj -scheme Entry -configuration Release -destination 'generic/platform=macOS' \
    -derivedDataPath "$PWD/build/desktop/DerivedData" -jobs 2 CONFIGURATION_BUILD_DIR="$output" "${signing[@]}" build
