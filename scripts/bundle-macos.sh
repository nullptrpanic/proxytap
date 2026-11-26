#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="debug"
CARGO_FLAGS=()
INSTALL=0

for arg in "$@"; do
  case "$arg" in
    --release)
      PROFILE="release"
      CARGO_FLAGS+=(--release)
      ;;
    --install)
      INSTALL=1
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--release] [--install]" >&2
      exit 1
      ;;
  esac
done

TEAM_ID="3U9S9CK5PJ"
APP_BUNDLE_ID="com.nullptrpanic.proxytap"
DAEMON_BUNDLE_ID="com.nullptrpanic.proxytap.daemon"

resolve_identity() {
  if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    echo "$SIGN_IDENTITY"
    return 0
  fi
  local hash
  hash="$(security find-identity -v -p codesigning | awk '/Apple Development|Developer ID Application/{print $2; exit}')"
  if [[ -z "$hash" ]]; then
    echo "Error: no valid Apple Development or Developer ID signing identity found." >&2
    exit 1
  fi
  echo "$hash"
}

IDENTITY="$(resolve_identity)"
echo "Using signing identity: $IDENTITY (Team $TEAM_ID)"

cd "$ROOT_DIR"
cargo build ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p proxytap-app --bin proxytap-app -p proxytap-daemon --bin proxytap-daemon

APP_BIN="$ROOT_DIR/target/$PROFILE/proxytap-app"
DAEMON_BIN="$ROOT_DIR/target/$PROFILE/proxytap-daemon"
BUNDLE_DIR="$ROOT_DIR/target/bundle/ProxyTap.app"

rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR/Contents/MacOS"
mkdir -p "$BUNDLE_DIR/Contents/Library/LaunchDaemons"

cp "$ROOT_DIR/macos/Info.plist" "$BUNDLE_DIR/Contents/Info.plist"
cp "$ROOT_DIR/macos/com.nullptrpanic.proxytap.daemon.plist" \
   "$BUNDLE_DIR/Contents/Library/LaunchDaemons/com.nullptrpanic.proxytap.daemon.plist"
cp "$APP_BIN" "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
cp "$DAEMON_BIN" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
chmod 755 "$BUNDLE_DIR/Contents/MacOS/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"

# Sign embedded LaunchDaemon first, then the outer app bundle.
codesign --force --options runtime --timestamp=none \
  --identifier "$DAEMON_BUNDLE_ID" \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"

codesign --force --options runtime --timestamp=none \
  --identifier "$APP_BUNDLE_ID" \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR"

codesign --verify --deep --strict --verbose=2 "$BUNDLE_DIR"
echo "Built and signed: $BUNDLE_DIR"

if [[ "$INSTALL" -eq 1 ]]; then
  rm -rf "/Applications/ProxyTap.app"
  ditto "$BUNDLE_DIR" "/Applications/ProxyTap.app"
  echo "Installed to /Applications/ProxyTap.app"
fi
