# Emberbox

[![CI](https://github.com/NJannasch/emberbox/actions/workflows/ci.yml/badge.svg)](https://github.com/NJannasch/emberbox/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NJannasch/emberbox?color=orange)](https://github.com/NJannasch/emberbox/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)
[![Binary](https://img.shields.io/badge/binary-5.1%20MiB%20Rust-f97316)](https://github.com/NJannasch/emberbox/releases/latest)
[![Blog](https://img.shields.io/badge/deep%20dive-njannasch.dev-10b981)](https://njannasch.dev/blog/emberbox-5ms-firecracker-chrome-microvms/)

> **Hardware-isolated Chrome microVMs for AI agents — with 5 ms frozen snapshots, live noVNC co-piloting, and Freeze-on-Ask domain approvals.**

Single **`5 MiB` Rust binary**. Zero Docker. Zero Kubernetes. Zero Postgres. Runs on any Linux `x86_64` host with `/dev/kvm` (bare metal, Proxmox, or nested-virt cloud VM).

![Emberbox Demo: 5.1 ms warm restore, Freeze-on-Ask blocking exfiltration, out-of-band debugfs audit, and 0 MiB auto-idle freeze](docs/demo.gif)

---

## Why Emberbox?

AI browser agents usually force an ugly choice: run Chrome on your own desktop (one prompt injection away from stealing every cookie you own), or spin up heavy Docker/cloud stacks that share a kernel and lose your logged-in state on every restart.

**Emberbox** gives every agent session its own **Firecracker microVM** running **real Google Chrome**:

- **5.1 ms freeze & rollback:** Log into LinkedIn, GitHub, or an internal portal once via `noVNC`, take a snapshot, and restore that exact RAM + disk state in **~5 ms** — or auto-freeze idle sessions to `0%` CPU / `0` RAM.
- **Watch & co-pilot live:** Every session streams over `noVNC` so you can watch the agent click in real time and take over the mouse/keyboard for 2FA, logins, or CAPTCHAs.
- **Zero-trust egress + Freeze-on-Ask:** Each microVM sits on an isolated point-to-point `/30` TAP (`fc-brN`, off your LAN broadcast domain). Host `nftables` drops **all** WAN, LAN, DNS, and host traffic except the session's built-in domain-allowlist proxy (`anti-SSRF` blocks all private/RFC1918/CGNAT IPs). Turn on **Freeze-on-Ask** to pause unknown domains and let a **human or a separate AI triage agent** approve/deny live over REST, SSE, or MCP.
- **Native MCP (both ways):** Each microVM exposes `@playwright/mcp` (25 browser tools) **and** Emberbox itself exposes an 11-tool Control-Plane MCP (`emberbox mcp` stdio + `POST /mcp` HTTP).

---

## Architecture

![Emberbox Architecture](docs/architecture.png)

---

## Measured Benchmarks *(Proxmox KVM host, `2 vCPU`, `2.5 GiB` RAM)*

| Operation | Measured |
| --- | --- |
| **Snapshot restore** (full `2.5 GiB` Chrome RAM + disk) | **`5.1 ms`** *(demand-paged)* |
| **Cold boot** (Linux `6.1` + Chrome + noVNC + Playwright MCP) | **`~3.5 s`** |
| **Playwright MCP navigate + a11y snapshot** (`example.com` / Wikipedia 1,529 links) | **`74 ms`** / **`803 ms`** |
| **Single Rust binary size** (`emberbox` CLI + API + proxy + bridge + MCP) | **`5.1 MiB`** |

---

## How It Compares

| Feature | **Emberbox** | Docker + Playwright | Managed Cloud (E2B / Browserbase) |
| --- | --- | --- | --- |
| **Kernel isolation** | Hardware KVM (Firecracker) | Shared host kernel | Varies / remote cloud |
| **5 ms RAM+disk rollback** | Yes | No (cold restart) | Limited / paid |
| **Residential home IP** | Yes (self-hosted) | Yes | Datacenter IP (bot flags) |
| **Kernel-enforced per-session allowlist + Freeze-on-Ask** | Built-in (`nftables` + Rust proxy) | DIY | DIY |
| **Host footprint** | 1 Rust binary (`5 MiB`) | Docker daemon + compose | External SaaS |

---

## 60-Second Quickstart

**Prerequisites:** Any Linux `x86_64` host with `/dev/kvm` and `nftables`, `iproute2`, `e2fsprogs` (`setup.sh` installs them automatically on Debian/Ubuntu/Proxmox).

```bash
# Option A: Grab the prebuilt 5.1 MiB binary (no Rust toolchain needed)
curl -fsSL https://github.com/NJannasch/emberbox/releases/latest/download/emberbox-v0.4.0-linux-x86_64.tar.gz | tar -xz
sudo install -m 0755 emberbox-v0.4.0-linux-x86_64/emberbox /usr/local/bin/emberbox
git clone --depth 1 https://github.com/NJannasch/emberbox && cd emberbox

# Option B: Build from source
# git clone https://github.com/NJannasch/emberbox && cd emberbox && cargo build --release

# 1-command host setup: installs prereqs, builds the `chrome` template,
# generates /etc/emberbox.env with a random token, and runs `emberbox doctor`
sudo EMBERBOX_GUEST_TZ=Europe/Berlin EMBERBOX_GUEST_LOCALE=de_DE.UTF-8 ./scripts/setup.sh

# Start the control API + built-in Freeze-on-Ask proxy
sudo systemctl enable --now emberbox-api.service

# Spin up your first isolated Chrome microVM
sudo emberbox create default --template chrome --url https://example.com
sudo emberbox start default
sudo emberbox snapshot default clean
sudo emberbox restore default clean   # ~5 ms!
```

---

## Plug Into Claude Code / Cursor / Codex (MCP)

Add Emberbox's Control-Plane MCP to your MCP client config:

```json
{
  "mcpServers": {
    "emberbox": {
      "command": "emberbox",
      "args": ["mcp"]
    }
  }
}
```

Or connect remotely via Streamable HTTP (`POST http://<host>:18085/mcp` with `Authorization: Bearer <token>`).

---

## Zero-Dependency Python SDK (Human or AI Triage)

```bash
pip install -e ./python
```

```python
from emberbox import EmberboxClient

client = EmberboxClient("http://127.0.0.1:18085", token="...")

with client.session("linkedin", allow=["*.linkedin.com", "*.licdn.com"], ask_mode=True) as box:
    # Plug in a policy function or an LLM security-triage agent!
    box.on_domain_request(lambda req: "allow_once" if req.host.endswith(".licdn.com") else "deny")

    print("Watch / log in:", box.vnc_url)
    print("Playwright MCP:", box.mcp_url)
    box.snapshot("logged-in")  # ~5 ms restore next run
```

See [python/examples/triage_agent.py](python/examples/triage_agent.py) for a complete runnable example.

---

## Zero-Dependency Go SDK

```go
import "github.com/NJannasch/emberbox/go/emberbox"

client := emberbox.New("http://127.0.0.1:18085", token)
sess, _ := client.CreateSession(ctx, emberbox.CreateOptions{
    Name:      "linkedin",
    Template:  "chrome",
    Allowlist: "*.linkedin.com\n*.licdn.com\n",
})
_, _ = client.Snapshot(ctx, sess.Name, "logged-in", false)
```

---

## Pluggable VM Templates

Templates live in `<EMBERBOX_DIR>/templates/<name>/` (`rootfs.ext4` + `template.json`):

```bash
emberbox templates                                    # list installed templates
emberbox create work --template chrome --url https://github.com
emberbox diff work clean --path /home/browser/Downloads  # out-of-band download audit
emberbox doctor                                       # 1-second host preflight check
```

To create a custom template (e.g., `firefox`, `ubuntu-dev`, or a stripped headless image), copy [templates/chrome/](templates/chrome/) and adjust `template.json` + `build.sh`.

---

## HTTP / SSE / MCP API (`emberbox serve`)

All routes require `Authorization: Bearer $EMBERBOX_API_TOKEN`:

- `GET /health` · `GET /templates` · `POST /mcp` *(11 Control-Plane MCP tools)*
- `GET /sessions` · `POST /sessions` · `GET /sessions/{name}/inspect` · `GET /sessions/{name}/diff?snap=<snap>`
- `POST /sessions/{name}/start` · `stop` · `thaw` · `snapshot` · `restore`
- `GET/POST /sessions/{name}/vnc-password`
- `GET/PUT /sessions/{name}/allowlist` · `PUT /sessions/{name}/ask-mode`
- `GET /sessions/{name}/requests` · `POST /sessions/{name}/requests/{id}` · `GET /sessions/{name}/events` *(SSE)*
- Auto-idle freeze: `emberbox serve --idle-freeze-min 15` snapshots (`auto-idle`) and stops idle microVMs automatically (`0%` CPU / `0` RAM), ready to `thaw` in ~5 ms.

---

## Related Projects

- Need **rootless Linux 7.x sandboxes on macOS, Windows, or Linux without `/dev/kvm`** (for CLI tools, Copy-on-Write `:cow` code workspaces, or wrapping untrusted `npx`/`uvx` MCP servers)? Check out **[`unkernel-rs`](https://github.com/NJannasch/unkernel-rs)** (`pip install unkernel-rs` / `cargo install unkernel-rs`).
- Engineering deep-dive & benchmarks: **[5 ms Chrome MicroVMs for AI Agents on `njannasch.dev`](https://njannasch.dev/blog/emberbox-5ms-firecracker-chrome-microvms/)**.

---

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
