#!/usr/bin/env bash
# Build the `chrome` Firecracker microVM template:
# Ubuntu 24.04 + real google-chrome-stable + Xvfb + openbox + x11vnc/noVNC + @playwright/mcp
set -euo pipefail

BASE_DIR="${EMBERBOX_DIR:-${FC_BROWSER_DIR:-/opt/firecracker-browser}}"
TMPL_NAME="chrome"
TMPL_DIR="${BASE_DIR}/templates/${TMPL_NAME}"
IMAGE_SIZE="${EMBERBOX_IMAGE_SIZE:-4G}"
TZ_NAME="${EMBERBOX_GUEST_TZ:-UTC}"
LOCALE_NAME="${EMBERBOX_GUEST_LOCALE:-en_US.UTF-8}"
CHROME_LANG="${LOCALE_NAME%%.*}"
CHROME_LANG="${CHROME_LANG/_/-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$BASE_DIR/sessions" "$TMPL_DIR"
cd "$BASE_DIR"

# 1. Fetch latest Firecracker binary + CI vmlinux if missing
ARCH=$(uname -m)
if [ ! -x "$BASE_DIR/firecracker" ]; then
  RELEASE_URL="https://github.com/firecracker-microvm/firecracker/releases"
  LATEST=$(basename "$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${RELEASE_URL}/latest")")
  curl -fsSL "${RELEASE_URL}/download/${LATEST}/firecracker-${LATEST}-${ARCH}.tgz" -o fc.tgz
  tar -xzf fc.tgz
  mv "release-${LATEST}-${ARCH}/firecracker-${LATEST}-${ARCH}" "$BASE_DIR/firecracker"
  mv "release-${LATEST}-${ARCH}/jailer-${LATEST}-${ARCH}" "$BASE_DIR/jailer"
  chmod +x "$BASE_DIR/firecracker" "$BASE_DIR/jailer"
  rm -rf fc.tgz "release-${LATEST}-${ARCH}"
fi

if [ ! -f "$BASE_DIR/vmlinux" ]; then
  CI_VER=$(curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/?list-type=2&prefix=firecracker-ci/&delimiter=/" \
    | grep -oE 'firecracker-ci/v[0-9]+\.[0-9]+/' | sort -V | tail -n 1)
  KERNEL_KEY=$(curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/?list-type=2&prefix=${CI_VER}${ARCH}/vmlinux-" \
    | grep -oE "${CI_VER}${ARCH}/vmlinux-[0-9]+\.[0-9]+\.[0-9]+" | sort -V | tail -n 1)
  curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/${KERNEL_KEY}" -o "$BASE_DIR/vmlinux"
fi

# 2. Fetch Ubuntu 24.04 base tarball
BASE_INDEX="https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/"
TARBALL=$(curl -fsSL "$BASE_INDEX" | grep -oE 'ubuntu-base-24\.04(\.[0-9]+)?-base-amd64\.tar\.gz' | sort -V | tail -n 1)
[ -f "$TARBALL" ] || curl -fsSL "${BASE_INDEX}${TARBALL}" -o "$TARBALL"

# 3. Create sparse ext4 rootfs and populate via chroot
OUT_IMG="${TMPL_DIR}/rootfs.ext4"
rm -f "${OUT_IMG}.tmp"
truncate -s "$IMAGE_SIZE" "${OUT_IMG}.tmp"
mkfs.ext4 -q -F "${OUT_IMG}.tmp"

MNT=$(mktemp -d /tmp/emberbox-build.XXXXXX)
cleanup() {
  for d in dev/pts dev proc sys; do umount -lf "$MNT/$d" 2>/dev/null || true; done
  umount -lf "$MNT" 2>/dev/null || true
  rmdir "$MNT" 2>/dev/null || true
}
trap cleanup EXIT

mount -o loop "${OUT_IMG}.tmp" "$MNT"
tar -xzf "$TARBALL" -C "$MNT"
cp /etc/resolv.conf "$MNT/etc/resolv.conf"
mount --bind /dev "$MNT/dev"
mount --bind /dev/pts "$MNT/dev/pts"
mount -t proc proc "$MNT/proc"
mount -t sysfs sysfs "$MNT/sys"

chroot "$MNT" /bin/bash -euo pipefail <<CHROOT
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl gnupg iproute2 iputils-ping locales tzdata procps sudo \
  dbus-x11 xvfb openbox x11vnc novnc websockify xauth xdotool \
  fonts-liberation fonts-noto-core fonts-noto-color-emoji fonts-dejavu-core \
  libgbm1 libnss3 libatk-bridge2.0-0t64 libgtk-3-0t64 libxkbcommon0 libasound2t64

ln -fs "/usr/share/zoneinfo/${TZ_NAME}" /etc/localtime
dpkg-reconfigure -f noninteractive tzdata >/dev/null 2>&1
sed -i "s/# en_US.UTF-8/en_US.UTF-8/; s/# ${LOCALE_NAME}/${LOCALE_NAME}/" /etc/locale.gen
locale-gen >/dev/null 2>&1

install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /etc/apt/keyrings/google-chrome.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list
apt-get update -qq
apt-get install -y -qq google-chrome-stable

# Pre-install uBlock Origin Lite (MV3) via Chrome managed policy to strip ads/trackers
# and eliminate ad-network noise in Freeze-on-Ask mode.
mkdir -p /etc/opt/chrome/policies/managed
cat > /etc/opt/chrome/policies/managed/emberbox.json <<'POLICY'
{
  "ExtensionInstallForcelist": [
    "ddkjiahejlhfcafbddmgiahcphecmpfh;https://clients2.google.com/service/update2/crx"
  ]
}
POLICY

curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null 2>&1
apt-get install -y -qq nodejs
mkdir -p /opt/playwright-mcp
cd /opt/playwright-mcp
npm init -y >/dev/null 2>&1
npm install --no-audit --no-fund @playwright/mcp >/dev/null 2>&1

useradd -m -s /bin/bash browser || true
mkdir -p /home/browser/chrome-profile /home/browser/.vnc
chown -R browser:browser /home/browser

apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/*
CHROOT

# Parameterized /sbin/fc-init (inherits build-time TZ/LOCALE, overridable via kernel cmdline)
cat > "$MNT/sbin/fc-init" <<INIT
#!/bin/bash
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export TZ="${TZ_NAME}"
export LANG="${LOCALE_NAME}"
CHROME_LANG="${CHROME_LANG}"

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /run /tmp
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o size=512M tmpfs /dev/shm 2>/dev/null || true
chmod 1777 /tmp /dev/shm

FC_IP="172.16.10.2/30"
FC_GW="172.16.10.1"
FC_PROXY="http://172.16.10.1:8899"
FC_SESSION="default"
FC_STARTURL="https://example.com"

for tok in \$(cat /proc/cmdline); do
  case "\$tok" in
    fc.ip=*)       FC_IP="\${tok#fc.ip=}" ;;
    fc.gw=*)       FC_GW="\${tok#fc.gw=}" ;;
    fc.proxy=*)    FC_PROXY="\${tok#fc.proxy=}" ;;
    fc.session=*)  FC_SESSION="\${tok#fc.session=}" ;;
    fc.starturl=*) FC_STARTURL="\${tok#fc.starturl=}" ;;
    fc.tz=*)       export TZ="\${tok#fc.tz=}" ;;
    fc.lang=*)     export LANG="\${tok#fc.lang=}" ;;
  esac
done

hostname "fc-\${FC_SESSION}"
echo "127.0.0.1 localhost fc-\${FC_SESSION}" > /etc/hosts

ip link set lo up
if ip link show eth0 >/dev/null 2>&1; then
  ip addr flush dev eth0 || true
  ip addr add "\$FC_IP" dev eth0
  ip link set eth0 up
  ip route replace default via "\$FC_GW"
fi

if [ ! -f /home/browser/.vnc/passwd ]; then
  PW=\$(openssl rand -hex 8)
  x11vnc -storepasswd "\$PW" /home/browser/.vnc/passwd >/dev/null 2>&1
  printf '%s\n' "\$PW" > /home/browser/.vnc/vnc-password.txt
  chown -R browser:browser /home/browser/.vnc
  chmod 600 /home/browser/.vnc/passwd /home/browser/.vnc/vnc-password.txt
  unset PW
fi

su -s /bin/bash browser -c "Xvfb :99 -screen 0 1440x900x24 -ac +extension GLX +render -noreset >/tmp/xvfb.log 2>&1 &"
sleep 0.5
su -s /bin/bash browser -c "DISPLAY=:99 openbox >/tmp/openbox.log 2>&1 &"
su -s /bin/bash browser -c "x11vnc -display :99 -rfbauth /home/browser/.vnc/passwd -listen 127.0.0.1 -rfbport 5900 -forever -shared -noxdamage >/tmp/x11vnc.log 2>&1 &"
su -s /bin/bash browser -c "/usr/bin/websockify --web=/usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/tmp/novnc.log 2>&1 &"

su -s /bin/bash browser -c "DISPLAY=:99 TZ=\${TZ} LANG=\${LANG} /usr/bin/google-chrome-stable \
  --proxy-server=\${FC_PROXY} \
  --proxy-bypass-list='<-loopback>' \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222 \
  --user-data-dir=/home/browser/chrome-profile \
  --no-first-run \
  --no-default-browser-check \
  --disable-blink-features=AutomationControlled \
  --use-gl=angle \
  --use-angle=swiftshader \
  --enable-unsafe-swiftshader \
  --lang=\${CHROME_LANG} \
  --window-size=1440,900 \
  --window-position=0,0 \
  --start-maximized \
  '\${FC_STARTURL}' >/tmp/chrome.log 2>&1 &"

for _ in \$(seq 1 40); do
  curl -fsS http://127.0.0.1:9222/json/version >/dev/null 2>&1 && break
  sleep 0.25
done

# Expose Chrome CDP on the isolated guest TAP IP so host bridge can forward it
GUEST_IP="\${FC_IP%/*}"
if [ -n "\$GUEST_IP" ]; then
  su -s /bin/bash browser -c "/usr/bin/node -e 'const net=require(\"net\");net.createServer(c=>{const u=net.connect(9222,\"127.0.0.1\");c.pipe(u);u.pipe(c);c.on(\"error\",()=>u.destroy());u.on(\"error\",()=>c.destroy());}).listen(9222,process.argv[1]);' '\${GUEST_IP}' >/tmp/cdp-bridge.log 2>&1 &"
fi

su -s /bin/bash browser -c "cd /opt/playwright-mcp && ./node_modules/.bin/playwright-mcp \
  --cdp-endpoint http://127.0.0.1:9222 \
  --host 0.0.0.0 \
  --port 8931 \
  --allowed-hosts '*' \
  --shared-browser-context \
  --redact-url-params access_token,code,token,key,secret >/tmp/mcp.log 2>&1 &"

for _ in \$(seq 1 30); do
  curl -sS -o /dev/null http://127.0.0.1:8931/mcp 2>/dev/null && break
  sleep 0.2
done

echo "FC_BROWSER_READY session=\${FC_SESSION} ip=\${FC_IP} proxy=\${FC_PROXY}"
exec /bin/bash
INIT
chmod +x "$MNT/sbin/fc-init"

cleanup
trap - EXIT
mv "${OUT_IMG}.tmp" "$OUT_IMG"
cp -f "${SCRIPT_DIR}/template.json" "${TMPL_DIR}/template.json"
echo "Built Emberbox template '${TMPL_NAME}' at ${OUT_IMG} (TZ=${TZ_NAME}, LANG=${LOCALE_NAME})."
