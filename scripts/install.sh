#!/usr/bin/env bash
# Zero-dependency installer for Emberbox (Linux host or Linux/macOS client).
# Usage:
#   Host (with /dev/kvm):  curl -fsSL https://raw.githubusercontent.com/NJannasch/emberbox/main/scripts/install.sh | sudo bash
#   Laptop / Client:       curl -fsSL https://raw.githubusercontent.com/NJannasch/emberbox/main/scripts/install.sh | bash
set -euo pipefail

REPO="${EMBERBOX_REPO:-NJannasch/emberbox}"
VERSION="${EMBERBOX_VERSION:-latest}"

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  linux)  OS="linux" ;;
  darwin) OS="macos" ;;
  *)
    echo "Unsupported OS: $OS_RAW (download a Windows binary from https://github.com/${REPO}/releases)" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [ -z "$TAG" ]; then
    echo "Failed to resolve latest release tag from GitHub." >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

ARCHIVE="emberbox-${TAG}-${OS}-${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "==> Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
if curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMPDIR}/${ARCHIVE}.sha256" 2>/dev/null; then
  echo "==> Verifying SHA256 checksum..."
  (
    cd "$TMPDIR"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c "${ARCHIVE}.sha256"
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 -c "${ARCHIVE}.sha256"
    fi
  )
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"
BIN_PATH="$(find "$TMPDIR" -maxdepth 2 -type f -name emberbox | head -n1)"
if [ -z "$BIN_PATH" ]; then
  echo "Archive did not contain an emberbox binary." >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
  DEST="/usr/local/bin/emberbox"
  install -m 0755 "$BIN_PATH" "$DEST"
else
  DEST="${HOME}/.local/bin/emberbox"
  mkdir -p "$(dirname "$DEST")"
  install -m 0755 "$BIN_PATH" "$DEST"
fi

echo ""
echo "Installed emberbox ${TAG} -> ${DEST}"
if [ "$OS" = "linux" ] && [ -e /dev/kvm ] && [ "$(id -u)" -eq 0 ]; then
  echo ""
  echo "Next step (host setup wizard):"
  echo "  sudo emberbox init"
else
  echo ""
  echo "Next steps (connect your coding agent):"
  echo "  emberbox login --url http://<host>:18085"
  echo "  emberbox install-mcp antigravity --auto-route   # or: claude-code | cursor | codex | opencode"
  case ":${PATH}:" in
    *":$(dirname "$DEST"):"*) ;;
    *) echo "  (Add $(dirname "$DEST") to your PATH if 'emberbox' is not found.)" ;;
  esac
fi
