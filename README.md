# Emberbox

**Emberbox** is a self-contained, single-binary Rust orchestrator for **isolated Firecracker Chrome microVMs** — built for AI agents (`Playwright MCP`), human-in-the-loop logins (`noVNC`), **~5 ms** frozen snapshot/restore, and **Freeze-on-Ask** egress approvals that can be triaged by humans *or* another AI agent.

## Why Emberbox?

- **True hardware KVM isolation:** Each browser session runs in its own Firecracker microVM (dedicated Linux kernel, runs cleanly side-by-side with Proxmox QEMU VMs on `/dev/kvm`).
- **Real Google Chrome:** Boots Ubuntu 24.04 + `google-chrome-stable` (`webdriver: false`, desktop locale/fonts, persistent profile per session) + `Xvfb` + `openbox` + `x11vnc`/`noVNC` + `@playwright/mcp`.
- **Zero-trust egress + built-in Freeze-on-Ask proxy:** Each session `N` gets an isolated point-to-point `/30` TAP (`fc-brN`, off the LAN broadcast domain). Host `nftables` drops all other outbound traffic (WAN, LAN, DNS, host ports) and routes egress strictly through the session's live-reloading domain-allowlist proxy (`anti-SSRF` blocks all RFC1918/loopback/CGNAT IPs).
- **Human *or* AI-agent triage:** Enable `ask_mode` to pause non-allowlisted domain connections and stream `domain_request` events over REST + SSE — approve/deny from a UI or a security triage agent.
- **~5 ms freeze & rollback:** Log into a site once via `noVNC`, call `emberbox snapshot <session> logged-in`, and restore that exact RAM + disk state in milliseconds.

## Python SDK (Zero Dependencies)

```python
from emberbox import EmberboxClient

client = EmberboxClient("http://127.0.0.1:18085", token="...")

with client.session("linkedin", allow=["*.linkedin.com", "*.licdn.com"], ask_mode=True) as box:
    box.on_domain_request(lambda req: "allow_once" if req.host.endswith(".licdn.com") else "deny")
    print("Watch / log in:", box.vnc_url)
    print("Playwright MCP:", box.mcp_url)
    box.snapshot("logged-in")  # ~5 ms restore next run
```

## Quick Start (Rust Binary)

```bash
cargo build --release
sudo cp target/release/emberbox /usr/local/bin/emberbox
sudo cp deploy/fc-browser.env.example /etc/emberbox.env
sudo chmod 600 /etc/emberbox.env

# Build the Ubuntu 24.04 + Chrome + noVNC + Playwright MCP base rootfs
sudo ./scripts/build-base-image.sh

# Create, start, snapshot, and restore a session
sudo emberbox create default --slot 0 --url https://example.com
sudo emberbox start default
sudo emberbox snapshot default clean
sudo emberbox restore default clean
sudo emberbox serve
```

## HTTP / SSE / MCP Control API (`emberbox serve`)

Protected by `Authorization: Bearer $EMBERBOX_API_TOKEN`:

- `GET /health`
- `POST /mcp` *(Control-Plane Streamable HTTP MCP — 11 tools for session lifecycle, snapshots, FS diff, and Freeze-on-Ask triage)*
- `GET /sessions` / `POST /sessions`
- `GET /sessions/{name}/inspect` / `GET /sessions/{name}/diff?snap=<snap>`
- `POST /sessions/{name}/start|stop|thaw|snapshot|restore`
- `GET /sessions/{name}/vnc-password` / `POST /sessions/{name}/vnc-password`
- `GET /sessions/{name}/allowlist` / `PUT /sessions/{name}/allowlist`
- `PUT /sessions/{name}/ask-mode`
- `GET /sessions/{name}/requests` / `POST /sessions/{name}/requests/{id}`
- `GET /sessions/{name}/events` *(SSE stream of live `domain_request` events)*

### CLI Extras

- `emberbox doctor` — 1-second preflight check (`/dev/kvm`, `nft`, `ip`, `debugfs`, Firecracker assets)
- `emberbox diff <session> <snap> [--path /home/browser/Downloads]` — host-side out-of-band FS diff
- `emberbox mcp` — stdio Control-Plane MCP server (for Claude Code, Cursor, Codex)
- `emberbox serve --idle-freeze-min 15` — auto-snapshots (`auto-idle`) and stops idle microVMs to 0% CPU / 0 RAM, ready to `thaw` in ~5 ms
