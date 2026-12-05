use anyhow::{Context, Result};
use ipnet::IpNet;
use std::net::IpAddr;
use std::str::FromStr;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

/// Run a lightweight, zero-dependency async TCP forwarder that enforces a
/// source-IP CIDR allowlist before forwarding to the Firecracker guest IP.
pub async fn run_bridge(listen_addr: &str, target_addr: &str, allow_cidr: &str) -> Result<()> {
    let allow_net = IpNet::from_str(allow_cidr)
        .with_context(|| format!("invalid allow_cidr {allow_cidr:?}"))?;
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind bridge on {listen_addr}"))?;

    loop {
        let (mut client, peer) = listener.accept().await?;
        if !ip_allowed(peer.ip(), &allow_net) {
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

pub fn ip_allowed(ip: IpAddr, net: &IpNet) -> bool {
    net.contains(&ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_allowlist_checks() {
        let lan: IpNet = "192.168.178.0/24".parse().unwrap();
        let single: IpNet = "192.168.178.136/32".parse().unwrap();
        assert!(ip_allowed("192.168.178.85".parse().unwrap(), &lan));
        assert!(!ip_allowed("10.0.0.5".parse().unwrap(), &lan));
        assert!(ip_allowed("192.168.178.136".parse().unwrap(), &single));
        assert!(!ip_allowed("192.168.178.85".parse().unwrap(), &single));
    }
}
