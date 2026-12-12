#!/usr/bin/env bash
set -euo pipefail

REPO="Asuna-Yuuki69/checkfile"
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
  echo "Downloading $ASSET from latest release..."
  if curl -fsSL "$URL" -o "$BIN_PATH.tmp"; then
    chmod +x "$BIN_PATH.tmp"
    mv "$BIN_PATH.tmp" "$BIN_PATH"
    installed=1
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
