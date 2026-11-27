#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="debug"
CARGO_FLAGS=()
INSTALL=0
NOTARIZE=0
ARCH="arm64"
MIN_MACOS="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      CARGO_FLAGS+=(--release)
      ;;
    --install)
      INSTALL=1
      ;;
    --notarize)
      NOTARIZE=1
      ;;
    --arch)
      shift
      if [[ $# -eq 0 ]]; then
        echo "Error: --arch requires a value: arm64 | intel | universal" >&2
        exit 1
      fi
      ARCH="$1"
      ;;
    --arch=*)
      ARCH="${1#*=}"
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: $0 [--release] [--arch arm64|intel|universal] [--notarize] [--install]" >&2
      exit 1
      ;;
  esac
  shift
done

case "$ARCH" in
  arm64|intel|universal) ;;
  *)
    echo "Error: unsupported --arch '$ARCH' (expected: arm64, intel, or universal)" >&2
    exit 1
    ;;
esac

export MACOSX_DEPLOYMENT_TARGET="$MIN_MACOS"

TEAM_ID="3U9S9CK5PJ"
APP_BUNDLE_ID="com.nullptrpanic.proxytap"
DAEMON_BUNDLE_ID="com.nullptrpanic.proxytap.daemon"
APIKEY_DIR="$ROOT_DIR/.apikey"
APP_PROFILE="$APIKEY_DIR/profiles/ProxyTap_Developer_ID.provisionprofile"
APP_ENTITLEMENTS="$ROOT_DIR/macos/ProxyTap.entitlements"

resolve_identity() {
  if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    echo "$SIGN_IDENTITY"
    return 0
  fi
  local identities hash
  identities="$(security find-identity -v -p codesigning)"
  # Prefer Developer ID Application (required for distribution & notarization),
  # then fall back to Apple Development for local development machines.
  hash="$(printf '%s\n' "$identities" | awk -v team="$TEAM_ID" '/Developer ID Application/ && index($0, team) {print $2; exit}')"
  if [[ -z "$hash" ]]; then
    hash="$(printf '%s\n' "$identities" | awk '/Developer ID Application/{print $2; exit}')"
  fi
  if [[ -z "$hash" ]]; then
    hash="$(printf '%s\n' "$identities" | awk '/Apple Development/{print $2; exit}')"
  fi
  if [[ -z "$hash" ]]; then
    echo "Error: no valid Developer ID Application or Apple Development signing identity found." >&2
    exit 1
  fi
  echo "$hash"
}

IDENTITY="$(resolve_identity)"
IDENTITY_LINE="$(security find-identity -v -p codesigning | grep -F "$IDENTITY" | head -n 1 || true)"
IS_DEVELOPER_ID=0
if printf '%s\n' "$IDENTITY_LINE" | grep -q "Developer ID Application"; then
  IS_DEVELOPER_ID=1
fi

if [[ "$NOTARIZE" -eq 1 && "$IS_DEVELOPER_ID" -ne 1 ]]; then
  echo "Error: --notarize requires a 'Developer ID Application' signing identity." >&2
  exit 1
fi

echo "Using signing identity: ${IDENTITY_LINE:-$IDENTITY} (Team $TEAM_ID)"
echo "Target arch: $ARCH | MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET"

cd "$ROOT_DIR"

build_target() {
  local target_triple="$1"
  cargo build ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} \
    --target "$target_triple" \
    -p proxytap-app --bin proxytap-app \
    -p proxytap-daemon --bin proxytap-daemon
}

BUNDLE_DIR="$ROOT_DIR/target/bundle/ProxyTap.app"
rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR/Contents/MacOS"
mkdir -p "$BUNDLE_DIR/Contents/Library/LaunchDaemons"

cp "$ROOT_DIR/macos/Info.plist" "$BUNDLE_DIR/Contents/Info.plist"
cp "$ROOT_DIR/macos/com.nullptrpanic.proxytap.daemon.plist" \
   "$BUNDLE_DIR/Contents/Library/LaunchDaemons/com.nullptrpanic.proxytap.daemon.plist"

case "$ARCH" in
  arm64)
    build_target "aarch64-apple-darwin"
    cp "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
    cp "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-daemon" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
    ;;
  intel)
    build_target "x86_64-apple-darwin"
    cp "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
    cp "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-daemon" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
    ;;
  universal)
    build_target "aarch64-apple-darwin"
    build_target "x86_64-apple-darwin"
    lipo -create \
      "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-app" \
      "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-app" \
      -output "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
    lipo -create \
      "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-daemon" \
      "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-daemon" \
      -output "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
    ;;
esac

chmod 755 "$BUNDLE_DIR/Contents/MacOS/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"

TIMESTAMP_FLAG="--timestamp=none"
APP_SIGN_EXTRA=()
if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  TIMESTAMP_FLAG="--timestamp"
  if [[ -f "$APP_PROFILE" && -f "$APP_ENTITLEMENTS" ]]; then
    cp "$APP_PROFILE" "$BUNDLE_DIR/Contents/embedded.provisionprofile"
    APP_SIGN_EXTRA+=(--entitlements "$APP_ENTITLEMENTS")
    echo "Embedded Developer ID provisioning profile with Network Extension entitlements."
  fi
fi

# Sign embedded LaunchDaemon first, then the outer app bundle.
codesign --force --options runtime "$TIMESTAMP_FLAG" \
  --identifier "$DAEMON_BUNDLE_ID" \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"

codesign --force --options runtime "$TIMESTAMP_FLAG" \
  --identifier "$APP_BUNDLE_ID" \
  ${APP_SIGN_EXTRA[@]+"${APP_SIGN_EXTRA[@]}"} \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR"

codesign --verify --deep --strict --verbose=2 "$BUNDLE_DIR"
echo "Built and signed ($ARCH): $BUNDLE_DIR"

if [[ "$NOTARIZE" -eq 1 ]]; then
  CONFIG_JSON="$APIKEY_DIR/config.json"
  if [[ ! -f "$CONFIG_JSON" ]]; then
    echo "Error: missing App Store Connect API config at $CONFIG_JSON" >&2
    exit 1
  fi
  KEY_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["keyID"])' "$CONFIG_JSON")"
  ISSUER_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["issuerID"])' "$CONFIG_JSON")"
  KEY_FILE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["keyFile"])' "$CONFIG_JSON")"
  KEY_PATH="$APIKEY_DIR/$KEY_FILE"

  SUBMIT_ZIP="$ROOT_DIR/target/bundle/ProxyTap-notarize.zip"
  DIST_ZIP="$ROOT_DIR/target/bundle/ProxyTap-${ARCH}.zip"
  rm -f "$SUBMIT_ZIP" "$DIST_ZIP"

  echo "Packaging $BUNDLE_DIR for Apple notarization..."
  ditto -c -k --norsrc --noextattr --keepParent "$BUNDLE_DIR" "$SUBMIT_ZIP"

  echo "Submitting to Apple notary service (key $KEY_ID)..."
  NOTARY_JSON="$(xcrun notarytool submit "$SUBMIT_ZIP" \
    --key "$KEY_PATH" \
    --key-id "$KEY_ID" \
    --issuer "$ISSUER_ID" \
    --wait \
    --output-format json)"
  rm -f "$SUBMIT_ZIP"
  echo "$NOTARY_JSON"

  NOTARY_STATUS="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("status",""))' "$NOTARY_JSON")"
  NOTARY_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("id",""))' "$NOTARY_JSON")"
  if [[ "$NOTARY_STATUS" != "Accepted" ]]; then
    echo "Error: Apple notarization failed with status '$NOTARY_STATUS' (id: $NOTARY_ID)" >&2
    if [[ -n "$NOTARY_ID" ]]; then
      xcrun notarytool log "$NOTARY_ID" \
        --key "$KEY_PATH" \
        --key-id "$KEY_ID" \
        --issuer "$ISSUER_ID" >&2 || true
    fi
    exit 1
  fi

  echo "Stapling notarization ticket..."
  xcrun stapler staple "$BUNDLE_DIR"
  xcrun stapler validate "$BUNDLE_DIR"

  echo "Assessing with Gatekeeper (spctl)..."
  spctl --assess --type execute --verbose=4 "$BUNDLE_DIR"

  # Never include AppleDouble (._*) sidecar files; they break sealed code signatures on unzip.
  ditto -c -k --norsrc --noextattr --keepParent "$BUNDLE_DIR" "$DIST_ZIP"

  # Verify the archive extracts cleanly with standard unzip and passes distribution checks.
  VERIFY_DIR="$(mktemp -d)"
  trap 'rm -rf "$VERIFY_DIR"' EXIT
  unzip -q "$DIST_ZIP" -d "$VERIFY_DIR"
  codesign --verify --deep --strict --verbose=2 "$VERIFY_DIR/ProxyTap.app"
  spctl --assess --type execute --verbose=4 "$VERIFY_DIR/ProxyTap.app"
  syspolicy_check distribution "$VERIFY_DIR/ProxyTap.app"
  rm -rf "$VERIFY_DIR"
  trap - EXIT
  echo "Notarized and verified clean archive: $DIST_ZIP"
fi

if [[ "$INSTALL" -eq 1 ]]; then
  rm -rf "/Applications/ProxyTap.app"
  ditto "$BUNDLE_DIR" "/Applications/ProxyTap.app"
  echo "Installed to /Applications/ProxyTap.app"
fi
