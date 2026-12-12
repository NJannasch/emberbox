use crate::config::HostConfig;
use crate::session::SessionMeta;
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};

pub fn ensure_tap(meta: &SessionMeta) -> Result<()> {
    let exists = Command::new("ip")
        .args(["link", "show", &meta.tap])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !exists {
        run_cmd("ip", &["tuntap", "add", "dev", &meta.tap, "mode", "tap"])?;
    }
    let _ = Command::new("ip")
        .args(["addr", "flush", "dev", &meta.tap])
        .status();
    run_cmd(
        "ip",
        &["addr", "add", &format!("{}/30", meta.host_ip), "dev", &meta.tap],
    )?;
    run_cmd("ip", &["link", "set", &meta.tap, "up"])?;
    Ok(())
}

pub fn delete_tap(meta: &SessionMeta) {
    let _ = Command::new("ip")
        .args(["link", "del", &meta.tap])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn effective_clients(cfg: &HostConfig) -> Vec<String> {
    if cfg.allowed_client_cidrs.is_empty() {
        vec![cfg.proxy_host_ip.clone()]
    } else {
        cfg.allowed_client_cidrs
            .iter()
            .map(|c| c.strip_suffix("/32").unwrap_or(c).to_string())
            .collect()
    }
}

fn nft_saddr_expr(clients: &[String]) -> String {
    if clients.len() == 1 {
        clients[0].clone()
    } else {
        format!("{{ {} }}", clients.join(", "))
    }
}

/// Render the isolated `table inet fc_browser` nftables ruleset.
/// Pure function so it can be unit-tested without root/nft.
pub fn render_nftables(cfg: &HostConfig, active: &[SessionMeta]) -> String {
    let clients = effective_clients(cfg);
    let client_expr = nft_saddr_expr(&clients);
    let mut lines = vec![
        "table inet fc_browser".to_string(),
        "delete table inet fc_browser".to_string(),
        "table inet fc_browser {".to_string(),
        "  chain input {".to_string(),
        "    type filter hook input priority -10; policy accept;".to_string(),
        r#"    iifname "fc-br*" ct state established,related accept"#.to_string(),
    ];

    if cfg.builtin_proxy {
        for m in active {
            lines.push(format!(
                r#"    iifname "{}" ip saddr {} ip daddr {} tcp dport {} accept"#,
                m.tap, m.guest_ip, m.host_ip, m.proxy_port
            ));
        }
    }

    lines.extend([
        r#"    iifname "fc-br*" drop"#.to_string(),
        format!(
            "    ip daddr {} tcp dport {} ip saddr != {} drop",
            cfg.host_lan_ip, cfg.api_port, client_expr
        ),
    ]);

    for m in active {
        lines.push(format!(
            "    ip daddr {} tcp dport {} ip saddr != {} drop",
            cfg.host_lan_ip, m.mcp_port, client_expr
        ));
        lines.push(format!(
            "    ip daddr {} tcp dport {} ip saddr != {} drop",
            cfg.host_lan_ip,
            m.effective_cdp_port(cfg),
            client_expr
        ));
        lines.push(format!(
            "    ip daddr {} tcp dport {} ip saddr != {} drop",
            cfg.host_lan_ip, m.novnc_port, cfg.lan_cidr
        ));
    }

    lines.extend([
        "  }".to_string(),
        "  chain forward {".to_string(),
        "    type filter hook forward priority -10; policy accept;".to_string(),
        r#"    iifname "fc-br*" ct state established,related accept"#.to_string(),
        r#"    oifname "fc-br*" ct state established,related accept"#.to_string(),
    ]);

    for m in active {
        if !cfg.builtin_proxy {
            lines.push(format!(
                r#"    iifname "{}" ip saddr {} ip daddr {} tcp dport {} accept"#,
                m.tap, m.guest_ip, cfg.proxy_host_ip, m.proxy_port
            ));
        }
        lines.push(format!(
            r#"    oifname "{}" ip saddr {} ip daddr {} tcp dport 6080 accept"#,
            m.tap, cfg.lan_cidr, m.guest_ip
        ));
        lines.push(format!(
            r#"    oifname "{}" ip saddr {} ip daddr {} tcp dport 8931 accept"#,
            m.tap, client_expr, m.guest_ip
        ));
        lines.push(format!(
            r#"    oifname "{}" ip saddr {} ip daddr {} tcp dport 9222 accept"#,
            m.tap, client_expr, m.guest_ip
        ));
    }

    lines.extend([
        r#"    iifname "fc-br*" drop"#.to_string(),
        r#"    oifname "fc-br*" drop"#.to_string(),
        "  }".to_string(),
        "  chain postrouting {".to_string(),
        "    type nat hook postrouting priority srcnat; policy accept;".to_string(),
    ]);

    for m in active {
        lines.push(format!(
            r#"    oifname "{}" ip saddr {} ip daddr {} tcp dport {} snat ip to {}"#,
            cfg.lan_iface, m.guest_ip, cfg.proxy_host_ip, m.proxy_port, cfg.host_lan_ip
        ));
    }

    lines.extend(["  }".to_string(), "}".to_string(), String::new()]);
    lines.join("\n")
}

pub fn sync_nftables(cfg: &HostConfig, active: &[SessionMeta]) -> Result<()> {
    run_cmd("sysctl", &["-q", "-w", "net.ipv4.ip_forward=1"])?;
    let _ = Command::new("nft")
        .args(["add", "table", "inet", "fc_browser"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let script = render_nftables(cfg, active);
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nft")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("nftables apply failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

pub fn run_cmd(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("exec {bin} {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "{bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_strict_drop_rules_per_session() {
        let cfg = HostConfig {
            base_dir: "/opt/firecracker-browser".into(),
            host_lan_ip: "10.0.0.10".into(),
            lan_cidr: "10.0.0.0/24".into(),
            proxy_host_ip: "10.0.0.20".into(),
            allowed_client_cidrs: vec!["10.0.0.20/32".into()],
            lan_iface: "vmbr0".into(),
            api_port: 18085,
            base_proxy_port: 8899,
            base_novnc_port: 6080,
            base_mcp_port: 8931,
            base_cdp_port: 9222,
            builtin_proxy: false,
        };
        let s = SessionMeta::new_for_slot(&cfg, "linkedin", 1, 2, 2560, "https://www.linkedin.com");
        let nft = render_nftables(&cfg, &[s]);
        assert!(nft.contains("tcp dport 18085 ip saddr != 10.0.0.20 drop"));
        assert!(nft.contains("tcp dport 8932 ip saddr != 10.0.0.20 drop"));
        assert!(nft.contains("tcp dport 9223 ip saddr != 10.0.0.20 drop"));
        assert!(nft.contains(r#"oifname "fc-br1" ip saddr 10.0.0.20 ip daddr 172.16.10.6 tcp dport 9222 accept"#));
        assert!(nft.contains(r#"iifname "fc-br1" ip saddr 172.16.10.6 ip daddr 10.0.0.20 tcp dport 8900 accept"#));
        assert!(nft.contains(r#"iifname "fc-br*" drop"#));

        let mut cfg_multi = cfg.clone();
        cfg_multi.allowed_client_cidrs = vec!["10.0.0.20/32".into(), "10.0.0.42/32".into()];
        let s2 = SessionMeta::new_for_slot(&cfg_multi, "work", 1, 2, 2560, "https://example.com");
        let nft_multi = render_nftables(&cfg_multi, &[s2]);
        assert!(nft_multi.contains("tcp dport 18085 ip saddr != { 10.0.0.20, 10.0.0.42 } drop"));
        assert!(nft_multi.contains("tcp dport 9223 ip saddr != { 10.0.0.20, 10.0.0.42 } drop"));
    }
}
