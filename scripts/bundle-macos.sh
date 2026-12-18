#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="release"
INSTALL=1
NOTARIZE=1
if [[ "$(uname -m)" == "x86_64" ]]; then
  ARCH="intel"
else
  ARCH="arm64"
fi
MIN_MACOS="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

usage() {
  echo "Usage: $0 [--release|--debug] [--arch arm64|intel|universal] [--notarize|--no-notarize] [--install|--no-install]"
  echo "Defaults: --release --arch $ARCH --notarize --install"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      ;;
    --debug)
      PROFILE="debug"
      ;;
    --install)
      INSTALL=1
      ;;
    --no-install)
      INSTALL=0
      ;;
    --notarize)
      NOTARIZE=1
      ;;
    --no-notarize)
      NOTARIZE=0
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
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

CARGO_FLAGS=()
if [[ "$PROFILE" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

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
EXT_BUNDLE_ID="com.nullptrpanic.proxytap.extension"
APIKEY_DIR="$ROOT_DIR/.apikey"
APP_PROFILE="$APIKEY_DIR/profiles/ProxyTap_Developer_ID.provisionprofile"
APP_ENTITLEMENTS="$ROOT_DIR/macos/ProxyTap.entitlements"
EXT_PROFILE="$APIKEY_DIR/profiles/ProxyTap_Extension_Developer_ID.provisionprofile"
EXT_ENTITLEMENTS="$ROOT_DIR/macos/ProxyTapExtension.entitlements"
EXT_SRC_DIR="$ROOT_DIR/macos/ProxyTapExtension"

find_identity_line() {
  local identities="$1"
  local query="$2"
  printf '%s\n' "$identities" | awk -v q="$query" '
    /^[[:space:]]*[0-9]+\)[[:space:]]+[0-9A-Fa-f]{40}[[:space:]]+"/ {
      hash = $2
      name = $0
      sub(/^[^"]*"/, "", name)
      sub(/"[^"]*$/, "", name)
      if (hash == q || name == q) {
        print $0
        exit
      }
    }
  '
}

resolve_identity() {
  local identities hash matched_line matched_name
  identities="$(security find-identity -v -p codesigning)"
  if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    matched_line="$(find_identity_line "$identities" "$SIGN_IDENTITY")"
    if [[ -z "$matched_line" ]]; then
      echo "Error: SIGN_IDENTITY '$SIGN_IDENTITY' did not exactly match any valid codesigning identity hash or quoted name." >&2
      exit 1
    fi
    matched_name="$(printf '%s\n' "$matched_line" | awk '{ name=$0; sub(/^[^"]*"/, "", name); sub(/"[^"]*$/, "", name); print name }')"
    if [[ "$matched_name" != *"($TEAM_ID)" ]]; then
      echo "Error: SIGN_IDENTITY does not belong to required Team '$TEAM_ID' (required by daemon XPC policy): $matched_line" >&2
      exit 1
    fi
    hash="$(printf '%s\n' "$matched_line" | awk '{ print $2 }')"
    echo "$hash"
    return 0
  fi
  # Prefer Developer ID Application (required for distribution & notarization),
  # then fall back to Apple Development for local development machines — strictly scoped to TEAM_ID.
  hash="$(printf '%s\n' "$identities" | awk -v team="($TEAM_ID)" '/^[[:space:]]*[0-9]+\)[[:space:]]+[0-9A-Fa-f]{40}[[:space:]]+"Developer ID Application:/ && index($0, team) {print $2; exit}')"
  if [[ -z "$hash" ]]; then
    hash="$(printf '%s\n' "$identities" | awk -v team="($TEAM_ID)" '/^[[:space:]]*[0-9]+\)[[:space:]]+[0-9A-Fa-f]{40}[[:space:]]+"Apple Development:/ && index($0, team) {print $2; exit}')"
  fi
  if [[ -z "$hash" ]]; then
    echo "Error: no valid Developer ID Application or Apple Development signing identity found for Team '$TEAM_ID'." >&2
    exit 1
  fi
  echo "$hash"
}

ALL_IDENTITIES="$(security find-identity -v -p codesigning)"
IDENTITY="$(resolve_identity)"
IDENTITY_LINE="$(find_identity_line "$ALL_IDENTITIES" "$IDENTITY")"
IS_DEVELOPER_ID=0
if printf '%s\n' "$IDENTITY_LINE" | grep -q '"Developer ID Application:'; then
  IS_DEVELOPER_ID=1
fi

if [[ "$NOTARIZE" -eq 1 && "$IS_DEVELOPER_ID" -ne 1 ]]; then
  echo "Error: --notarize requires a 'Developer ID Application' signing identity." >&2
  exit 1
fi

echo "Using signing identity: ${IDENTITY_LINE:-$IDENTITY} (Team $TEAM_ID)"
echo "Profile: $PROFILE | Target arch: $ARCH | Notarize: $NOTARIZE | Install: $INSTALL | MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET"
if [[ "$IS_DEVELOPER_ID" -eq 1 && "$NOTARIZE" -eq 0 ]]; then
  echo "Warning: signing with Developer ID without --notarize; macOS sysextd rejects unnotarized Developer ID system extensions with Code=8 when SIP is enabled." >&2
fi

cd "$ROOT_DIR"

build_target() {
  local target_triple="$1"
  cargo build --locked ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} \
    --target "$target_triple" \
    -p proxytap-app --bin proxytap-app \
    -p proxytap-daemon --bin proxytap-daemon
}

EXT_SOURCES=(
  "$EXT_SRC_DIR/main.swift"
  "$EXT_SRC_DIR/Models.swift"
  "$EXT_SRC_DIR/IPAddressUtil.swift"
  "$EXT_SRC_DIR/ProtocolSniffer.swift"
  "$EXT_SRC_DIR/RuleEngine.swift"
  "$EXT_SRC_DIR/ProcessIdentityResolver.swift"
  "$EXT_SRC_DIR/TunnelSettingsCoordinator.swift"
  "$EXT_SRC_DIR/TcpRelay.swift"
  "$EXT_SRC_DIR/UdpRelay.swift"
  "$EXT_SRC_DIR/TransparentProxyProvider.swift"
)

build_swift_extension() {
  local swift_arch="$1"
  local out_bin="$2"
  local opt_flag="-Onone"
  if [[ "$PROFILE" == "release" ]]; then
    opt_flag="-O"
  fi
  swiftc "$opt_flag" \
    -module-name ProxyTapExtension \
    -target "${swift_arch}-apple-macosx${MIN_MACOS}" \
    -framework Security \
    -framework NetworkExtension \
    -framework Network \
    -framework Foundation \
    "${EXT_SOURCES[@]}" \
    -o "$out_bin"
}

BUNDLE_DIR="$ROOT_DIR/target/bundle/ProxyTap.app"
EXT_BUNDLE_DIR="$BUNDLE_DIR/Contents/Library/SystemExtensions/${EXT_BUNDLE_ID}.systemextension"
rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR/Contents/MacOS"
mkdir -p "$BUNDLE_DIR/Contents/Resources"
mkdir -p "$BUNDLE_DIR/Contents/Library/LaunchDaemons"
mkdir -p "$EXT_BUNDLE_DIR/Contents/MacOS"

cp "$ROOT_DIR/macos/Info.plist" "$BUNDLE_DIR/Contents/Info.plist"
if [[ -f "$ROOT_DIR/macos/AppIcon.icns" ]]; then
  cp "$ROOT_DIR/macos/AppIcon.icns" "$BUNDLE_DIR/Contents/Resources/AppIcon.icns"
fi
cp "$ROOT_DIR/macos/com.nullptrpanic.proxytap.daemon.plist" \
   "$BUNDLE_DIR/Contents/Library/LaunchDaemons/com.nullptrpanic.proxytap.daemon.plist"
cp "$EXT_SRC_DIR/Info.plist" "$EXT_BUNDLE_DIR/Contents/Info.plist"

# Stamp a strictly monotonic, Apple-valid 3-component CFBundleVersion (<base>.<days>.<slot>,
# every component <= 65535) onto the staged extension plist so sysextd always recognizes a
# newly built extension binary and replaces any older installed version without dirtying git.
EXT_BASE_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$EXT_BUNDLE_DIR/Contents/Info.plist")"
EXT_STAMPED_VER="$(python3 -c '
import datetime, sys
base = sys.argv[1].split(".")[0]
now = datetime.datetime.now(datetime.timezone.utc)
epoch = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
days = max(1, (now - epoch).days)
slot = (now.hour * 3600 + now.minute * 60 + now.second) // 2
print(f"{base}.{days}.{slot}")
' "$EXT_BASE_VER")"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $EXT_STAMPED_VER" "$EXT_BUNDLE_DIR/Contents/Info.plist"
echo "Stamped extension CFBundleVersion: $EXT_STAMPED_VER"

case "$ARCH" in
  arm64)
    build_target "aarch64-apple-darwin"
    cp "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
    cp "$ROOT_DIR/target/aarch64-apple-darwin/$PROFILE/proxytap-daemon" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
    build_swift_extension "arm64" "$EXT_BUNDLE_DIR/Contents/MacOS/$EXT_BUNDLE_ID"
    ;;
  intel)
    build_target "x86_64-apple-darwin"
    cp "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-app" "$BUNDLE_DIR/Contents/MacOS/proxytap-app"
    cp "$ROOT_DIR/target/x86_64-apple-darwin/$PROFILE/proxytap-daemon" "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"
    build_swift_extension "x86_64" "$EXT_BUNDLE_DIR/Contents/MacOS/$EXT_BUNDLE_ID"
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
    mkdir -p "$ROOT_DIR/target/bundle/tmp-ext"
    build_swift_extension "arm64" "$ROOT_DIR/target/bundle/tmp-ext/ext-arm64"
    build_swift_extension "x86_64" "$ROOT_DIR/target/bundle/tmp-ext/ext-x86_64"
    lipo -create \
      "$ROOT_DIR/target/bundle/tmp-ext/ext-arm64" \
      "$ROOT_DIR/target/bundle/tmp-ext/ext-x86_64" \
      -output "$EXT_BUNDLE_DIR/Contents/MacOS/$EXT_BUNDLE_ID"
    rm -rf "$ROOT_DIR/target/bundle/tmp-ext"
    ;;
esac

chmod 755 \
  "$BUNDLE_DIR/Contents/MacOS/proxytap-app" \
  "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon" \
  "$EXT_BUNDLE_DIR/Contents/MacOS/$EXT_BUNDLE_ID"

TIMESTAMP_FLAG="--timestamp=none"
APP_SIGN_EXTRA=()
EXT_SIGN_EXTRA=()
if [[ "$IS_DEVELOPER_ID" -eq 1 || "$NOTARIZE" -eq 1 ]]; then
  for required_file in "$APP_PROFILE" "$APP_ENTITLEMENTS" "$EXT_PROFILE" "$EXT_ENTITLEMENTS"; do
    if [[ ! -f "$required_file" ]]; then
      echo "Error: required Developer ID signing file is missing: $required_file" >&2
      exit 1
    fi
  done
  TIMESTAMP_FLAG="--timestamp"
  cp "$APP_PROFILE" "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 644 "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  APP_SIGN_EXTRA+=(--entitlements "$APP_ENTITLEMENTS")
  echo "Embedded Developer ID provisioning profile for ProxyTap.app."
  cp "$EXT_PROFILE" "$EXT_BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 644 "$EXT_BUNDLE_DIR/Contents/embedded.provisionprofile"
  EXT_SIGN_EXTRA+=(--entitlements "$EXT_ENTITLEMENTS")
  echo "Embedded Developer ID provisioning profile for $EXT_BUNDLE_ID.systemextension."
fi

# Sign inside-out: System Extension first, then LaunchDaemon, then outer app bundle.
codesign --force --options runtime "$TIMESTAMP_FLAG" \
  --identifier "$EXT_BUNDLE_ID" \
  ${EXT_SIGN_EXTRA[@]+"${EXT_SIGN_EXTRA[@]}"} \
  --sign "$IDENTITY" \
  "$EXT_BUNDLE_DIR"

codesign --force --options runtime "$TIMESTAMP_FLAG" \
  --identifier "$DAEMON_BUNDLE_ID" \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR/Contents/MacOS/proxytap-daemon"

codesign --force --options runtime "$TIMESTAMP_FLAG" \
  --identifier "$APP_BUNDLE_ID" \
  ${APP_SIGN_EXTRA[@]+"${APP_SIGN_EXTRA[@]}"} \
  --sign "$IDENTITY" \
  "$BUNDLE_DIR"

codesign --verify --strict --verbose=2 "$EXT_BUNDLE_DIR"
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
