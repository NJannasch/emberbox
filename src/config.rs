use std::env;
use std::path::PathBuf;

/// Runtime configuration loaded from environment variables (or sensible defaults).
/// Host-specific LAN IPs and tokens live in `/etc/fc-browser.env`, never in source.
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub base_dir: PathBuf,
    pub host_lan_ip: String,
    pub lan_cidr: String,
    pub proxy_host_ip: String,
    pub lan_iface: String,
    pub api_port: u16,
    pub base_proxy_port: u16,
    pub base_novnc_port: u16,
    pub base_mcp_port: u16,
}

impl HostConfig {
    pub fn from_env() -> Self {
        Self {
            base_dir: PathBuf::from(
                env::var("FC_BROWSER_DIR").unwrap_or_else(|_| "/opt/firecracker-browser".into()),
            ),
            host_lan_ip: env::var("FC_HOST_LAN_IP").unwrap_or_else(|_| "127.0.0.1".into()),
            lan_cidr: env::var("FC_LAN_CIDR").unwrap_or_else(|_| "192.168.0.0/16".into()),
            proxy_host_ip: env::var("FC_PROXY_HOST_IP").unwrap_or_else(|_| "127.0.0.1".into()),
            lan_iface: env::var("FC_LAN_IF").unwrap_or_else(|_| "vmbr0".into()),
            api_port: env::var("FC_API_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(18085),
            base_proxy_port: env::var("FC_BASE_PROXY_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(8899),
            base_novnc_port: env::var("FC_BASE_NOVNC_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(6080),
            base_mcp_port: env::var("FC_BASE_MCP_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(8931),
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
