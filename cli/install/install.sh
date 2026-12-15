#!/usr/bin/env sh
# Install the standalone Credentials.one CLI on Linux, macOS, WSL, or Git Bash (no Node.js required).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.sh | sh
#   CREDENTIALS_VERSION=1.0.8 curl -fsSL https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.sh | sh
set -eu

REPO="${CREDENTIALS_REPO:-credentials-one/credentials}"
VERSION="${CREDENTIALS_VERSION:-}"
INSTALL_DIR="${CREDENTIALS_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux*)   TARGET_OS="linux" ;;
  darwin*)  TARGET_OS="darwin" ;;
  mingw*|msys*|cygwin*) TARGET_OS="windows" ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64)  TARGET_ARCH="x64" ;;
  aarch64|arm64) TARGET_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$TARGET_OS" = "windows" ]; then
  ASSET="credentials-windows-x64.exe"
  BIN_NAME="credentials.exe"
else
  ASSET="credentials-${TARGET_OS}-${TARGET_ARCH}"
  BIN_NAME="credentials"
fi

if [ -n "$VERSION" ]; then
  case "$VERSION" in
    integrations-v*) TAG="$VERSION" ;;
    *) TAG="integrations-v$VERSION" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    echo "Error: curl or wget is required to download ${ASSET}." >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading ${ASSET} from ${BASE_URL}/${ASSET} ..."
download "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}"

if download "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED="$(awk -v file="$ASSET" '$2 == file { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
    else
      ACTUAL=""
    fi
    if [ -n "$ACTUAL" ] && [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "SHA256 checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})" >&2
      exit 1
    fi
    [ -n "$ACTUAL" ] && echo "Verified SHA256 checksum."
  fi
fi

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/${BIN_NAME}"
chmod +x "${INSTALL_DIR}/${BIN_NAME}"

if [ "$TARGET_OS" != "windows" ]; then
  ln -sf "${INSTALL_DIR}/${BIN_NAME}" "${INSTALL_DIR}/credentials-one"
else
  printf '@echo off\r\n"%%~dp0credentials.exe" %%*\r\n' > "${INSTALL_DIR}/credentials-one.cmd"
fi

echo ""
echo "Installed credentials CLI to ${INSTALL_DIR}/${BIN_NAME}"
"${INSTALL_DIR}/${BIN_NAME}" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH to run 'credentials' from anywhere:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
