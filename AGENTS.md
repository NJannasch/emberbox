# fc-browser

Standalone Rust orchestrator for isolated multi-session Firecracker Chrome microVMs.

## Working agreements

- Keep host-specific IPs, LAN CIDRs, and API tokens out of source and Git; load them from `/etc/fc-browser.env` via `HostConfig::from_env()`.
- Preserve strict default-`DROP` `nftables` egress isolation on `fc-br*` (`table inet fc_browser`) and never touch Proxmox `pve-firewall` tables.
- Keep `SessionMeta` JSON compatible with `/opt/firecracker-browser/sessions/*/meta.json` and the `fc-browser` HTTP API contract consumed by `nono-agent`.
- Run `cargo test` and `cargo clippy --all-targets` before committing.
