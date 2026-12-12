use std::env;
use std::path::PathBuf;

/// Runtime configuration loaded from `EMBERBOX_*` environment variables
/// (with `FC_*` fallbacks for backward compatibility).
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub base_dir: PathBuf,
    pub host_lan_ip: String,
    pub lan_cidr: String,
    pub proxy_host_ip: String,
    /// Additional client IPs/CIDRs allowed to access `:18085`, Playwright MCP,
    /// and CDP bridges (comma-separated in `EMBERBOX_ALLOWED_CLIENT_IPS`).
    /// Always includes `proxy_host_ip`.
    pub allowed_client_cidrs: Vec<String>,
    pub lan_iface: String,
    pub api_port: u16,
    pub base_proxy_port: u16,
    pub base_novnc_port: u16,
    pub base_mcp_port: u16,
    pub base_cdp_port: u16,
    /// When true, emberbox runs its own built-in HTTP/CONNECT allowlist &
    /// Freeze-on-Ask proxy per session (bound on each session's TAP host IP
    /// `172.16.10.<4*slot+1>:<proxy_port>`). When false, egress is routed to
    /// an external proxy at `proxy_host_ip:<proxy_port>`.
    pub builtin_proxy: bool,
}

fn env_either(primary: &str, fallback: &str, default: &str) -> String {
    env::var(primary)
        .or_else(|_| env::var(fallback))
        .unwrap_or_else(|_| default.to_string())
}

fn env_u16(primary: &str, fallback: &str, default: u16) -> u16 {
    env::var(primary)
        .or_else(|_| env::var(fallback))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl HostConfig {
    pub fn from_env() -> Self {
        let builtin_proxy = env::var("EMBERBOX_BUILTIN_PROXY")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);
        let proxy_host_ip = env_either("EMBERBOX_PROXY_HOST_IP", "FC_PROXY_HOST_IP", "127.0.0.1");
        let allowed_client_cidrs = parse_allowed_clients(
            &proxy_host_ip,
            &env_either("EMBERBOX_ALLOWED_CLIENT_IPS", "FC_ALLOWED_CLIENT_IPS", ""),
        );
        Self {
            base_dir: PathBuf::from(env_either(
                "EMBERBOX_DIR",
                "FC_BROWSER_DIR",
                "/opt/firecracker-browser",
            )),
            host_lan_ip: env_either("EMBERBOX_HOST_LAN_IP", "FC_HOST_LAN_IP", "127.0.0.1"),
            lan_cidr: env_either("EMBERBOX_LAN_CIDR", "FC_LAN_CIDR", "192.168.0.0/16"),
            proxy_host_ip,
            allowed_client_cidrs,
            lan_iface: env_either("EMBERBOX_LAN_IF", "FC_LAN_IF", "vmbr0"),
            api_port: env_u16("EMBERBOX_API_PORT", "FC_API_PORT", 18085),
            base_proxy_port: env_u16("EMBERBOX_BASE_PROXY_PORT", "FC_BASE_PROXY_PORT", 8899),
            base_novnc_port: env_u16("EMBERBOX_BASE_NOVNC_PORT", "FC_BASE_NOVNC_PORT", 6080),
            base_mcp_port: env_u16("EMBERBOX_BASE_MCP_PORT", "FC_BASE_MCP_PORT", 8931),
            base_cdp_port: env_u16("EMBERBOX_BASE_CDP_PORT", "FC_BASE_CDP_PORT", 9222),
            builtin_proxy,
        }
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.base_dir.join("sessions")
    }

    pub fn firecracker_bin(&self) -> PathBuf {
        self.base_dir.join("firecracker")
    }

    pub fn kernel_path(&self) -> PathBuf {
        self.base_dir.join("vmlinux")
    }

    pub fn base_rootfs(&self) -> PathBuf {
        self.base_dir.join("base-rootfs.ext4")
    }

    /// Comma-separated CIDR list for `emberbox bridge` allow-filtering.
    pub fn allowed_clients_csv(&self) -> String {
        if self.allowed_client_cidrs.is_empty() {
            normalize_cidr(&self.proxy_host_ip)
        } else {
            self.allowed_client_cidrs.join(",")
        }
    }
}

pub fn normalize_cidr(entry: &str) -> String {
    let trimmed = entry.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        format!("{trimmed}/128")
    } else {
        format!("{trimmed}/32")
    }
}

pub fn parse_allowed_clients(proxy_host_ip: &str, extra_csv: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in std::iter::once(proxy_host_ip).chain(extra_csv.split(',')) {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let norm = normalize_cidr(t);
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

pub fn validate_name(name: &str, max_len: usize) -> bool {
    if name.is_empty() || name.len() > max_len {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_session_names() {
        assert!(validate_name("default", 24));
        assert!(validate_name("linkedin-1", 24));
        assert!(validate_name("gh_work", 24));
        assert!(!validate_name("", 24));
        assert!(!validate_name("-bad", 24));
        assert!(!validate_name("../evil", 24));
        assert!(!validate_name("UPPER", 24));
        assert!(!validate_name("a".repeat(25).as_str(), 24));
    }
}
