#!/usr/bin/env bash
# One-command host setup for Emberbox on Ubuntu/Debian/Proxmox (Linux x86_64 with /dev/kvm).
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./scripts/setup.sh" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_DIR="${EMBERBOX_DIR:-/opt/firecracker-browser}"

echo "==> 1/4 Installing minimal host prerequisites (nftables, iproute2, e2fsprogs, curl)..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables iproute2 e2fsprogs curl ca-certificates openssl

echo "==> 2/4 Installing emberbox binary..."
if [ -x "${REPO_DIR}/target/release/emberbox" ]; then
  install -m 0755 "${REPO_DIR}/target/release/emberbox" /usr/local/bin/emberbox
elif [ -x /usr/local/bin/emberbox ]; then
  echo "Using existing /usr/local/bin/emberbox"
elif command -v cargo >/dev/null 2>&1; then
  (cd "$REPO_DIR" && cargo build --release)
  install -m 0755 "${REPO_DIR}/target/release/emberbox" /usr/local/bin/emberbox
else
  echo "No prebuilt emberbox binary and cargo not found. Run scripts/install.sh or build first." >&2
  exit 1
fi

echo "==> 3/4 Building default 'chrome' Firecracker template (TZ=${EMBERBOX_GUEST_TZ:-UTC}, LANG=${EMBERBOX_GUEST_LOCALE:-en_US.UTF-8})..."
chmod +x "${REPO_DIR}/templates/chrome/build.sh"
EMBERBOX_DIR="$BASE_DIR" "${REPO_DIR}/templates/chrome/build.sh"

echo "==> 4/4 Writing /etc/emberbox.env and systemd units..."
if [ ! -f /etc/emberbox.env ]; then
  HOST_IP=$(hostname -I | awk '{print $1}')
  TOK=$(openssl rand -hex 24)
  cat > /etc/emberbox.env <<EOF
EMBERBOX_DIR=${BASE_DIR}
EMBERBOX_HOST_LAN_IP=${HOST_IP}
EMBERBOX_LAN_CIDR=192.168.0.0/16
EMBERBOX_PROXY_HOST_IP=${HOST_IP}
EMBERBOX_ALLOWED_CLIENT_IPS=${HOST_IP}
EMBERBOX_LAN_IF=$(ip route show default | awk '/default/ {print $5; exit}')
EMBERBOX_BUILTIN_PROXY=true
EMBERBOX_API_PORT=18085
EMBERBOX_IDLE_FREEZE_MIN=15
EMBERBOX_API_TOKEN=${TOK}
EOF
  chmod 600 /etc/emberbox.env
  echo "Generated /etc/emberbox.env (chmod 600)."
fi

install -m 0644 "${REPO_DIR}/deploy/emberbox@.service" /etc/systemd/system/emberbox@.service
install -m 0644 "${REPO_DIR}/deploy/emberbox-api.service" /etc/systemd/system/emberbox-api.service
systemctl daemon-reload

echo ""
echo "==> Running emberbox doctor:"
set -a && source /etc/emberbox.env && set +a
/usr/local/bin/emberbox doctor
echo ""
echo "Ready! Start the control API with: sudo systemctl enable --now emberbox-api.service"
echo "Create your first session with:    sudo emberbox create default --template chrome && sudo emberbox start default"
