#!/bin/zsh
set -eu
cd -- "$(dirname -- "$0")"
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode-27.app/Contents/Developer ]]; then
  export DEVELOPER_DIR=/Applications/Xcode-27.app/Contents/Developer
fi
settings=()
output="$PWD/build"
variant=""
for option in "$@"; do
  case "$option" in
    --offline) settings+=(CODE_SIGNING_ALLOWED=NO); output="$PWD/build/firewall-offline" ;;
    --public) variant="public"; settings+=("ENTRY_VARIANT=PUBLIC_DESKTOP_ENTRY") ;;
    *) print -u2 '用法：./build.sh [--offline] [--public]'; exit 2 ;;
  esac
done
if [[ -n "$variant" ]]; then output="$output/$variant"; fi
if [[ -n "${CLAUDE_ENTRY_TEAM:-}" ]]; then settings+=("DEVELOPMENT_TEAM=$CLAUDE_ENTRY_TEAM"); fi
export CLAUDE_ENTRY_TEAM="${CLAUDE_ENTRY_TEAM:-}"
if [[ "$*" != *--offline* && -z "$CLAUDE_ENTRY_TEAM" ]]; then print -u2 "签名构建需要 CLAUDE_ENTRY_TEAM"; exit 2; fi
export CLAUDE_ENTRY_BUNDLE_ID="${CLAUDE_ENTRY_BUNDLE_ID:-org.example.claudeentry}"
if [[ ! "$CLAUDE_ENTRY_BUNDLE_ID" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then
  print -u2 '请输入有效的反向域名 Bundle ID。'; exit 2
fi
if [[ "$CLAUDE_ENTRY_BUNDLE_ID" != org.example.claudeentry ]]; then output="$output/$CLAUDE_ENTRY_BUNDLE_ID"; fi
mkdir -p build/module-cache build/firewall-assets
swift_target="$(/usr/bin/uname -m)-apple-macos14.0"
xcrun swiftc src/make_icon.swift -target "$swift_target" -swift-version 5 -O -module-cache-path "$PWD/build/module-cache" -framework AppKit -o build/make-icon
build/make-icon "$PWD"
iconutil --convert icns build/AppIcon.iconset --output build/firewall-assets/AppIcon.icns
xcodegen generate --spec firewall-project.yml
xcodebuild -project ClaudeEntry.xcodeproj -scheme Entry -configuration Release -destination 'generic/platform=macOS' -derivedDataPath "$PWD/build/firewall-derived" -jobs 2 CONFIGURATION_BUILD_DIR="$output" "${settings[@]}" build
