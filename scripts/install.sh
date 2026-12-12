#!/usr/bin/env bash
set -euo pipefail

REPO="davidzejdlik/checkfile"
INSTALL_DIR="${CHECKFILE_INSTALL_DIR:-$HOME/.local/bin}"
BIN_PATH="$INSTALL_DIR/checkfile"

OS="$(uname -s)"
ARCH="$(uname -m)"

ASSET=""
case "$OS" in
  Darwin) ASSET="checkfile-macos-universal" ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64) ASSET="checkfile-linux-x64" ;;
      *) ASSET="" ;;
    esac
    ;;
esac

mkdir -p "$INSTALL_DIR"

installed=0
if [ -n "$ASSET" ]; then
  URL="https://github.com/$REPO/releases/latest/download/$ASSET"
  SHA_URL="$URL.sha256"
  echo "Downloading $ASSET from latest release..."
  if curl -fsSL "$URL" -o "$BIN_PATH.tmp"; then
    sha_ok=1
    if SHA_LINE="$(curl -fsSL "$SHA_URL" 2>/dev/null || true)" && [ -n "$SHA_LINE" ]; then
      EXPECTED_HASH="$(printf '%s' "$SHA_LINE" | awk '{print tolower($1)}')"
      ACTUAL_HASH=""
      if command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH="$(shasum -a 256 "$BIN_PATH.tmp" | awk '{print tolower($1)}')"
      elif command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH="$(sha256sum "$BIN_PATH.tmp" | awk '{print tolower($1)}')"
      fi
      if [ -n "$ACTUAL_HASH" ] && [ -n "$EXPECTED_HASH" ] && [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
        echo "SHA-256 mismatch for $ASSET! expected=$EXPECTED_HASH actual=$ACTUAL_HASH" >&2
        sha_ok=0
      fi
    fi
    if [ "$sha_ok" -eq 1 ]; then
      chmod +x "$BIN_PATH.tmp"
      mv "$BIN_PATH.tmp" "$BIN_PATH"
      installed=1
    else
      rm -f "$BIN_PATH.tmp"
    fi
  else
    rm -f "$BIN_PATH.tmp"
    echo "Release binary unavailable; falling back to building from source..."
  fi
fi

if [ "$installed" -eq 0 ]; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  git clone --depth 1 "https://github.com/$REPO.git" "$TMP/checkfile"
  make -C "$TMP/checkfile"
  cp "$TMP/checkfile/checkfile" "$BIN_PATH"
  chmod +x "$BIN_PATH"
fi

echo "Installed checkfile to $BIN_PATH"
if ! command -v checkfile >/dev/null 2>&1; then
  echo "Add $INSTALL_DIR to your PATH, e.g.:"
  echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
fi
"$BIN_PATH" --version
