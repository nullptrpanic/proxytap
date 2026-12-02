#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CARGO_EXTRA_ARGS=()
if [[ "${OFFLINE:-0}" == "1" ]]; then
  CARGO_EXTRA_ARGS+=(--offline)
fi

echo "==> [1/4] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> [2/4] cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets ${CARGO_EXTRA_ARGS[@]+"${CARGO_EXTRA_ARGS[@]}"} -- -D warnings

echo "==> [3/4] cargo test --workspace"
cargo test --workspace ${CARGO_EXTRA_ARGS[@]+"${CARGO_EXTRA_ARGS[@]}"}

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "==> [4/4] Swift ProxyTapExtension tests & bundle source check"
  TMP_BIN="$(mktemp -t proxytap-ext-tests.XXXXXX)"
  trap 'rm -f "$TMP_BIN"' EXIT

  EXT_SRC_DIR="$ROOT_DIR/macos/ProxyTapExtension"
  EXT_SOURCES=()
  ALL_EXT_SOURCES=()
  for src in "$EXT_SRC_DIR"/*.swift; do
    base="$(basename "$src")"
    ALL_EXT_SOURCES+=("$src")
    if ! grep -Fq "\$EXT_SRC_DIR/$base" "$ROOT_DIR/scripts/bundle-macos.sh"; then
      echo "ERROR: $base is missing from EXT_SOURCES in scripts/bundle-macos.sh" >&2
      exit 1
    fi
    if [[ "$base" == "main.swift" ]]; then
      continue
    fi
    EXT_SOURCES+=("$src")
  done

  swiftc -typecheck \
    -module-name ProxyTapExtension \
    -framework Security \
    -framework NetworkExtension \
    -framework Network \
    -framework Foundation \
    "${ALL_EXT_SOURCES[@]}"

  swiftc -Onone \
    -framework Security \
    -framework NetworkExtension \
    -framework Network \
    -framework Foundation \
    "${EXT_SOURCES[@]}" \
    "$EXT_SRC_DIR/Tests/ExtensionTests.swift" \
    -o "$TMP_BIN"

  "$TMP_BIN"
else
  echo "==> [4/4] Skipping Swift ProxyTapExtension tests on non-macOS host"
fi

echo "==> ALL TESTS PASSED"
