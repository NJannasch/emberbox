# fc-browser

A single-binary Rust orchestrator for **isolated, multi-session Firecracker Chrome microVMs** — built for AI agents (`Playwright MCP`) and human-in-the-loop logins (`noVNC`), with strict host-side `nftables` egress lockdown and ~5 ms memory+disk snapshot restore.

## Architecture

- **Hardware KVM isolation:** Each browser session runs in its own Firecracker microVM (runs cleanly side-by-side with Proxmox QEMU VMs on `/dev/kvm`).
- **Real Google Chrome:** Boots Ubuntu 24.04 + `google-chrome-stable` (`webdriver: false`, desktop locale/fonts, persistent profile per session) + `Xvfb` + `openbox` + `x11vnc` + `noVNC` + `@playwright/mcp`.
- **Zero-trust egress:** Each session `N` gets an isolated point-to-point `/30` TAP (`fc-brN`, `172.16.10.<4N+2>/30`) off the LAN broadcast domain. Host `nftables` (`table inet fc_browser`) drops **all** outbound traffic (including WAN, LAN, DNS, and Proxmox host ports) except that session's dedicated domain-allowlist proxy (`FC_PROXY_HOST_IP:<8899+N>`).
- **Single binary:** Replaces CLI management, CIDR-filtered async TCP bridging (`fc-browser bridge`), and the authenticated Bearer-token HTTP control API (`fc-browser serve`).

## Quick Start

```bash
# 1. Build release binary
cargo build --release
sudo cp target/release/fc-browser /usr/local/bin/fc-browser

# 2. Configure host environment (never commit secrets)
sudo cp deploy/fc-browser.env.example /etc/fc-browser.env
sudo chmod 600 /etc/fc-browser.env

# 3. Build the Ubuntu 24.04 + Chrome + noVNC + Playwright MCP base rootfs
sudo ./scripts/build-base-image.sh

# 4. Create, start, snapshot, and restore a session
sudo fc-browser create default --slot 0 --url https://example.com
sudo fc-browser start default
sudo fc-browser snapshot default clean
sudo fc-browser restore default clean
sudo fc-browser inspect default
```

## Control API (`fc-browser serve`)

Protected by `Authorization: Bearer $FC_BROWSER_API_TOKEN` and host `nftables` (restricted to `FC_PROXY_HOST_IP`):

- `GET /health`
- `GET /sessions` / `POST /sessions`
- `GET /sessions/{name}/inspect`
- `GET /sessions/{name}/vnc-password` / `POST /sessions/{name}/vnc-password`
- `POST /sessions/{name}/start|stop|snapshot|restore`
