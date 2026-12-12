use anyhow::{Context, Result};
use ipnet::IpNet;
use std::net::IpAddr;
use std::str::FromStr;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

/// Run a lightweight, zero-dependency async TCP forwarder that enforces a
/// source-IP CIDR allowlist (single CIDR or comma-separated list) before
/// forwarding to the Firecracker guest IP.
pub async fn run_bridge(listen_addr: &str, target_addr: &str, allow_cidr: &str) -> Result<()> {
    let allow_nets = parse_cidrs(allow_cidr)?;
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind bridge on {listen_addr}"))?;

    loop {
        let (mut client, peer) = listener.accept().await?;
        if !ip_allowed_any(peer.ip(), &allow_nets) {
            continue;
        }
        let target = target_addr.to_string();
        tokio::spawn(async move {
            match TcpStream::connect(&target).await {
                Ok(mut upstream) => {
                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                }
                Err(e) => {
                    warn!("bridge connect {target} failed: {e}");
                }
            }
        });
    }
}

pub fn parse_cidrs(allow_cidr: &str) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for part in allow_cidr.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if trimmed.contains('/') {
            trimmed.to_string()
        } else {
            format!("{trimmed}/32")
        };
        let net = IpNet::from_str(&normalized)
            .with_context(|| format!("invalid allow_cidr {trimmed:?}"))?;
        nets.push(net);
    }
    if nets.is_empty() {
        anyhow::bail!("allow_cidr must contain at least one CIDR");
    }
    Ok(nets)
}

pub fn ip_allowed(ip: IpAddr, net: &IpNet) -> bool {
    net.contains(&ip)
}

pub fn ip_allowed_any(ip: IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|n| ip_allowed(ip, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_allowlist_checks() {
        let lan: IpNet = "192.168.1.0/24".parse().unwrap();
        let single: IpNet = "192.168.1.20/32".parse().unwrap();
        assert!(ip_allowed("192.168.1.85".parse().unwrap(), &lan));
        assert!(!ip_allowed("10.0.0.5".parse().unwrap(), &lan));
        assert!(ip_allowed("192.168.1.20".parse().unwrap(), &single));
        assert!(!ip_allowed("192.168.1.85".parse().unwrap(), &single));

        let multi = parse_cidrs("192.168.1.20/32, 192.168.1.42").unwrap();
        assert!(ip_allowed_any("192.168.1.20".parse().unwrap(), &multi));
        assert!(ip_allowed_any("192.168.1.42".parse().unwrap(), &multi));
        assert!(!ip_allowed_any("192.168.1.99".parse().unwrap(), &multi));
    }
}
