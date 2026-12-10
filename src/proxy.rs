use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{copy_bidirectional, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tracing::{info, warn};

static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Enforce,
    Ask,
    Audit,
}

impl ProxyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyMode::Enforce => "enforce",
            ProxyMode::Ask => "ask",
            ProxyMode::Audit => "audit",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "enforce" | "block" | "strict" => Ok(ProxyMode::Enforce),
            "ask" | "freeze" | "prompt" => Ok(ProxyMode::Ask),
            "audit" | "log" | "observe" => Ok(ProxyMode::Audit),
            other => bail!("invalid proxy mode {other:?} (use enforce, ask, or audit)"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedDomainEvent {
    pub host: String,
    pub port: u16,
    pub count: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingDomainRequest {
    pub id: String,
    pub session: String,
    pub host: String,
    pub port: u16,
    pub created_unix: u64,
}

struct PendingWaiter {
    req: PendingDomainRequest,
    waiters: Vec<oneshot::Sender<bool>>,
}

struct ProxyState {
    session: String,
    allowlist_path: PathBuf,
    mode_path: PathBuf,
    mode: ProxyMode,
    temp_allow: HashMap<String, Instant>,
    temp_deny: HashMap<String, Instant>,
    recent_blocked: HashMap<String, BlockedDomainEvent>,
    recent_audited: HashMap<String, BlockedDomainEvent>,
    pending_by_id: HashMap<String, PendingWaiter>,
    pending_by_host: HashMap<String, String>,
}

/// Built-in per-session HTTP/HTTPS CONNECT proxy with live-reloading domain
/// allowlist, anti-SSRF IP filtering, and Freeze-on-Ask approvals.
#[derive(Clone)]
pub struct SessionProxy {
    state: Arc<Mutex<ProxyState>>,
    events_tx: broadcast::Sender<PendingDomainRequest>,
}

impl SessionProxy {
    pub fn new(session: String, allowlist_path: PathBuf) -> Self {
        if !allowlist_path.exists() {
            if let Some(parent) = allowlist_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(
                &allowlist_path,
                format!("# Domain allowlist for emberbox session {session}\nexample.com\n"),
            );
        }
        let mode_path = mode_path_for_allowlist(&allowlist_path);
        let initial_mode = load_persisted_mode(&mode_path);
        let (events_tx, _) = broadcast::channel(64);
        Self {
            state: Arc::new(Mutex::new(ProxyState {
                session,
                allowlist_path,
                mode_path,
                mode: initial_mode,
                temp_allow: HashMap::new(),
                temp_deny: HashMap::new(),
                recent_blocked: HashMap::new(),
                recent_audited: HashMap::new(),
                pending_by_id: HashMap::new(),
                pending_by_host: HashMap::new(),
            })),
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PendingDomainRequest> {
        self.events_tx.subscribe()
    }

    pub fn set_mode(&self, mode: ProxyMode) {
        let mut st = self.state.lock().unwrap();
        st.mode = mode;
        persist_mode(&st.mode_path, mode);

        // Immediately unblock any queued Freeze-on-Ask waiters when leaving Ask mode.
        if mode != ProxyMode::Ask && !st.pending_by_id.is_empty() {
            let allow = mode == ProxyMode::Audit;
            let drained: Vec<PendingWaiter> = st.pending_by_id.drain().map(|(_, w)| w).collect();
            st.pending_by_host.clear();
            for mut w in drained {
                for tx in w.waiters.drain(..) {
                    let _ = tx.send(allow);
                }
                if allow {
                    record_domain_event_locked(&mut st.recent_audited, &w.req.host, w.req.port);
                } else {
                    record_domain_event_locked(&mut st.recent_blocked, &w.req.host, w.req.port);
                }
            }
        }
    }

    pub fn mode(&self) -> ProxyMode {
        self.state.lock().unwrap().mode
    }

    pub fn set_ask_mode(&self, enabled: bool) {
        self.set_mode(if enabled {
            ProxyMode::Ask
        } else {
            ProxyMode::Enforce
        });
    }

    pub fn ask_mode(&self) -> bool {
        self.state.lock().unwrap().mode == ProxyMode::Ask
    }

    pub fn read_allowlist(&self) -> String {
        let path = self.state.lock().unwrap().allowlist_path.clone();
        fs::read_to_string(path).unwrap_or_default()
    }

    pub fn write_allowlist(&self, content: &str) -> Result<()> {
        let path = {
            let mut st = self.state.lock().unwrap();
            st.temp_deny.clear();
            st.allowlist_path.clone()
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut s = content.to_string();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        fs::write(&path, s)?;
        Ok(())
    }

    pub fn pending_requests(&self) -> Vec<PendingDomainRequest> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st.pending_by_id.values().map(|w| w.req.clone()).collect();
        out.sort_by_key(|r| r.created_unix);
        out
    }

    pub fn recent_blocked(&self) -> Vec<BlockedDomainEvent> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st.recent_blocked.values().cloned().collect();
        out.sort_by_key(|b| std::cmp::Reverse(b.last_seen_unix));
        out.truncate(25);
        out
    }

    pub fn recent_audited(&self) -> Vec<BlockedDomainEvent> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st.recent_audited.values().cloned().collect();
        out.sort_by_key(|b| std::cmp::Reverse(b.last_seen_unix));
        out.truncate(25);
        out
    }

    pub fn resolve_request(
        &self,
        id: &str,
        action: &str,
        custom_rule: Option<&str>,
    ) -> Result<PendingDomainRequest> {
        let mut st = self.state.lock().unwrap();
        let Some(mut waiter) = st.pending_by_id.remove(id) else {
            bail!("pending request {id:?} not found or already resolved");
        };
        st.pending_by_host.remove(&waiter.req.host);

        let mut auto_rule: Option<String> = None;
        let approved = match action.trim().to_lowercase().as_str() {
            "allow_once" => {
                st.temp_deny.remove(&waiter.req.host);
                st.temp_allow
                    .insert(waiter.req.host.clone(), Instant::now() + Duration::from_secs(300));
                true
            }
            "allow_always" => {
                let rule = custom_rule
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&waiter.req.host)
                    .trim_end_matches('.')
                    .to_lowercase();
                st.temp_deny.retain(|k, _| !match_domain_rule(k, &rule));
                st.temp_allow
                    .insert(waiter.req.host.clone(), Instant::now() + Duration::from_secs(300));
                append_allowlist_rule_unique(&st.allowlist_path, &rule);
                auto_rule = Some(rule);
                true
            }
            "deny" => {
                st.temp_deny
                    .insert(waiter.req.host.clone(), Instant::now() + Duration::from_secs(300));
                false
            }
            other => {
                // Put back if invalid action
                st.pending_by_host
                    .insert(waiter.req.host.clone(), waiter.req.id.clone());
                st.pending_by_id.insert(waiter.req.id.clone(), waiter);
                bail!("invalid action {other:?} (use allow_once, allow_always, or deny)");
            }
        };

        let req = waiter.req.clone();
        for tx in waiter.waiters.drain(..) {
            let _ = tx.send(approved);
        }
        if let Some(rule) = auto_rule {
            // Auto-approve any other queued pending requests covered by the newly added rule.
            let matching_ids: Vec<String> = st
                .pending_by_id
                .iter()
                .filter(|(_, w)| match_domain_rule(&w.req.host, &rule))
                .map(|(k, _)| k.clone())
                .collect();
            for mid in matching_ids {
                if let Some(mut mw) = st.pending_by_id.remove(&mid) {
                    st.pending_by_host.remove(&mw.req.host);
                    st.temp_allow
                        .insert(mw.req.host.clone(), Instant::now() + Duration::from_secs(300));
                    for tx in mw.waiters.drain(..) {
                        let _ = tx.send(true);
                    }
                }
            }
        }
        if !approved {
            record_domain_event_locked(&mut st.recent_blocked, &req.host, req.port);
        }
        Ok(req)
    }

    pub async fn authorize_host(&self, host: &str, port: u16) -> bool {
        let h = host.trim().trim_end_matches('.').to_lowercase();
        if h.is_empty() || h.parse::<IpAddr>().is_ok() {
            let mut st = self.state.lock().unwrap();
            record_domain_event_locked(&mut st.recent_blocked, &h, port);
            return false;
        }
        if self.is_allowed_now(&h) {
            return true;
        }

        let (rx, maybe_notify) = {
            let mut st = self.state.lock().unwrap();
            match st.mode {
                ProxyMode::Enforce => {
                    record_domain_event_locked(&mut st.recent_blocked, &h, port);
                    return false;
                }
                ProxyMode::Audit => {
                    record_domain_event_locked(&mut st.recent_audited, &h, port);
                    info!(
                        session = %st.session,
                        host = %h,
                        port = port,
                        "proxy audit: allowing non-allowlisted public domain"
                    );
                    return true;
                }
                ProxyMode::Ask => {
                    // Respect recent deny/timeout cooldown so repeated tracker retries don't flood prompts.
                    if let Some(until) = st.temp_deny.get(&h).copied() {
                        if Instant::now() < until {
                            record_domain_event_locked(&mut st.recent_blocked, &h, port);
                            return false;
                        }
                        st.temp_deny.remove(&h);
                    }
                }
            }
            let (tx, rx) = oneshot::channel();
            if let Some(existing_id) = st.pending_by_host.get(&h).cloned() {
                if let Some(w) = st.pending_by_id.get_mut(&existing_id) {
                    w.waiters.push(tx);
                    (rx, None)
                } else {
                    record_domain_event_locked(&mut st.recent_blocked, &h, port);
                    return false;
                }
            } else {
                let id = format!("dom-{}", NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed));
                let req = PendingDomainRequest {
                    id: id.clone(),
                    session: st.session.clone(),
                    host: h.clone(),
                    port,
                    created_unix: now_unix(),
                };
                st.pending_by_host.insert(h.clone(), id.clone());
                st.pending_by_id.insert(
                    id,
                    PendingWaiter {
                        req: req.clone(),
                        waiters: vec![tx],
                    },
                );
                (rx, Some(req))
            }
        };

        if let Some(req) = maybe_notify {
            let _ = self.events_tx.send(req);
        }

        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(approved)) => approved,
            _ => {
                let mut st = self.state.lock().unwrap();
                if let Some(id) = st.pending_by_host.remove(&h) {
                    st.pending_by_id.remove(&id);
                }
                st.temp_deny
                    .insert(h.clone(), Instant::now() + Duration::from_secs(120));
                record_domain_event_locked(&mut st.recent_blocked, &h, port);
                false
            }
        }
    }

    fn is_allowed_now(&self, host: &str) -> bool {
        let (path, temp_ok) = {
            let st = self.state.lock().unwrap();
            let temp_ok = st
                .temp_allow
                .get(host)
                .map(|exp| Instant::now() < *exp)
                .unwrap_or(false);
            (st.allowlist_path.clone(), temp_ok)
        };
        if temp_ok {
            return true;
        }
        load_rules(&path)
            .iter()
            .any(|rule| match_domain_rule(host, rule))
    }

    pub async fn serve(self, listen_addr: String, allowed_client_ip: Option<IpAddr>) -> Result<()> {
        let mut attempts = 0u32;
        let listener = loop {
            match TcpListener::bind(&listen_addr).await {
                Ok(l) => break l,
                Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && attempts < 20 => {
                    attempts += 1;
                    if attempts == 1 {
                        warn!(
                            "emberbox proxy waiting for interface {listen_addr} to come up ({e})"
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    return Err(e).with_context(|| format!("bind emberbox proxy on {listen_addr}"));
                }
            }
        };
        info!("emberbox proxy listening on {listen_addr}");
        loop {
            let (stream, peer) = listener.accept().await?;
            if let Some(want) = allowed_client_ip {
                if peer.ip() != want && !peer.ip().is_loopback() {
                    continue;
                }
            }
            let proxy = self.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_client(proxy, stream).await {
                    warn!("proxy client error: {e}");
                }
            });
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mode_path_for_allowlist(allowlist_path: &Path) -> PathBuf {
    let mut name = allowlist_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    if name == "allowlist.txt" {
        allowlist_path.with_file_name("proxy_mode")
    } else {
        name.push(".mode");
        allowlist_path.with_file_name(name)
    }
}

fn load_persisted_mode(path: &Path) -> ProxyMode {
    let Ok(raw) = fs::read_to_string(path) else {
        return ProxyMode::Enforce;
    };
    ProxyMode::parse(&raw).unwrap_or(ProxyMode::Enforce)
}

fn persist_mode(path: &Path, mode: ProxyMode) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, format!("{}\n", mode.as_str())).is_ok() {
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::write(path, format!("{}\n", mode.as_str()));
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::write(path, format!("{}\n", mode.as_str()));
    }
}

fn append_allowlist_rule_unique(path: &Path, rule: &str) {
    let normalized = rule.trim().trim_end_matches('.').to_lowercase();
    if normalized.is_empty() {
        return;
    }
    let existing = load_rules(path);
    if existing.iter().any(|r| r == &normalized) {
        return;
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{normalized}");
    }
}

fn record_domain_event_locked(
    map: &mut HashMap<String, BlockedDomainEvent>,
    host: &str,
    port: u16,
) {
    if host.is_empty() {
        return;
    }
    let now = now_unix();
    if let Some(ev) = map.get_mut(host) {
        ev.count += 1;
        ev.last_seen_unix = now;
        ev.port = port;
        return;
    }
    if map.len() >= 50 {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| v.last_seen_unix)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(
        host.to_string(),
        BlockedDomainEvent {
            host: host.to_string(),
            port,
            count: 1,
            last_seen_unix: now,
        },
    );
}

fn load_rules(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn match_domain_rule(host: &str, rule: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_lowercase();
    let r = rule.trim().trim_end_matches('.').to_lowercase();
    if h.is_empty() || r.is_empty() {
        return false;
    }
    if let Some(base) = r.strip_prefix("*.") {
        h == base || h.ends_with(&format!(".{base}"))
    } else {
        h == r
    }
}

pub fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

async fn dial_public(host: &str, port: u16) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        bail!("no DNS records for {host}");
    }
    for a in &addrs {
        if is_private_or_local(a.ip()) {
            bail!("blocked private/local IP {} for {host}", a.ip());
        }
    }
    let mut last_err = None;
    for a in addrs {
        match tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => last_err = Some(anyhow::anyhow!("connect timeout to {a}")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to {host}:{port}")))
}

async fn handle_client(proxy: SessionProxy, stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut first_line = String::new();
    if reader.read_line(&mut first_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    // Drain remaining request headers
    let mut header_lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_lines.push(line);
    }

    let mut client = reader.into_inner();
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        if port != 443 && port != 80 {
            client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nBlocked port")
                .await?;
            return Ok(());
        }
        if !proxy.authorize_host(&host, port).await {
            client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\nDomain not allowed")
                .await?;
            return Ok(());
        }
        let mut upstream = match dial_public(&host, port).await {
            Ok(u) => u,
            Err(_) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 16\r\n\r\nUpstream blocked")
                    .await?;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request (GET http://host/path HTTP/1.1)
    let without_scheme = target.strip_prefix("http://").unwrap_or(target);
    let (host_port, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    let (host, port) = split_host_port(host_port, 80);
    if port != 80 && port != 443 {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nBlocked port")
            .await?;
        return Ok(());
    }
    if !proxy.authorize_host(&host, port).await {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\nDomain not allowed")
            .await?;
        return Ok(());
    }
    let mut upstream = match dial_public(&host, port).await {
        Ok(u) => u,
        Err(_) => {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 16\r\n\r\nUpstream blocked")
                .await?;
            return Ok(());
        }
    };
    let req_head = format!("{method} {path} HTTP/1.1\r\n");
    upstream.write_all(req_head.as_bytes()).await?;
    for h in header_lines {
        if !h.to_lowercase().starts_with("proxy-connection:") {
            upstream.write_all(h.as_bytes()).await?;
        }
    }
    upstream.write_all(b"\r\n").await?;
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (s.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_domain_matching() {
        assert!(match_domain_rule("example.com", "example.com"));
        assert!(!match_domain_rule("sub.example.com", "example.com"));
        assert!(match_domain_rule("linkedin.com", "*.linkedin.com"));
        assert!(match_domain_rule("www.linkedin.com", "*.linkedin.com"));
        assert!(!match_domain_rule("notlinkedin.com", "*.linkedin.com"));
    }

    #[test]
    fn blocks_private_and_cgnat_ips() {
        assert!(is_private_or_local("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_local("192.168.1.10".parse().unwrap()));
        assert!(is_private_or_local("10.0.0.1".parse().unwrap()));
        assert!(is_private_or_local("100.64.0.1".parse().unwrap()));
        assert!(!is_private_or_local("93.184.216.34".parse().unwrap()));
    }

    #[tokio::test]
    async fn freeze_on_ask_allows_and_denies() {
        let tmp = std::env::temp_dir().join("emberbox-test-allowlist.txt");
        let _ = fs::remove_file(&tmp);
        let p = SessionProxy::new("test".into(), tmp.clone());
        p.set_ask_mode(true);

        let p2 = p.clone();
        let h = tokio::spawn(async move { p2.authorize_host("news.ycombinator.com", 443).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = p.pending_requests();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].host, "news.ycombinator.com");
        p.resolve_request(&pending[0].id, "allow_once", None).unwrap();
        assert!(h.await.unwrap());
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(mode_path_for_allowlist(&tmp));
    }

    #[tokio::test]
    async fn audit_mode_allows_public_domains_logs_them_and_blocks_raw_ips() {
        let dir = std::env::temp_dir().join(format!("emberbox-audit-test-{}", now_unix()));
        let _ = fs::remove_dir_all(&dir);
        let allow = dir.join("allowlist.txt");
        let p = SessionProxy::new("audit-test".into(), allow.clone());
        p.set_mode(ProxyMode::Audit);

        assert!(p.authorize_host("booking.com", 443).await);
        assert!(p.authorize_host("booking.com", 443).await);
        // Raw IP literals remain blocked even in Audit mode
        assert!(!p.authorize_host("192.168.1.1", 443).await);
        assert!(!p.authorize_host("1.1.1.1", 443).await);

        let audited = p.recent_audited();
        assert_eq!(audited.len(), 1);
        assert_eq!(audited[0].host, "booking.com");
        assert_eq!(audited[0].count, 2);

        // Mode persists across SessionProxy reloads
        let p_reloaded = SessionProxy::new("audit-test".into(), allow.clone());
        assert_eq!(p_reloaded.mode(), ProxyMode::Audit);
        assert!(!p_reloaded.ask_mode());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn allow_always_deduplicates_rules_and_persists_ask_mode() {
        let dir = std::env::temp_dir().join(format!("emberbox-dedup-test-{}", now_unix()));
        let _ = fs::remove_dir_all(&dir);
        let allow = dir.join("allowlist.txt");
        let p = SessionProxy::new("dedup-test".into(), allow.clone());
        p.set_ask_mode(true);

        // Reload confirms ask mode persisted
        let p_reloaded = SessionProxy::new("dedup-test".into(), allow.clone());
        assert_eq!(p_reloaded.mode(), ProxyMode::Ask);
        assert!(p_reloaded.ask_mode());

        // Trigger two different subdomains; resolving the first with *.booking.com
        // auto-approves the second AND only writes the wildcard once.
        let p1 = p.clone();
        let h1 = tokio::spawn(async move { p1.authorize_host("a.booking.com", 443).await });
        let p2 = p.clone();
        let h2 = tokio::spawn(async move { p2.authorize_host("b.booking.com", 443).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = p.pending_requests();
        assert_eq!(pending.len(), 2);
        p.resolve_request(&pending[0].id, "allow_always", Some("*.booking.com"))
            .unwrap();
        assert!(p.pending_requests().is_empty());
        assert!(h1.await.unwrap());
        assert!(h2.await.unwrap());

        let rules = load_rules(&allow);
        let count = rules.iter().filter(|r| r.as_str() == "*.booking.com").count();
        assert_eq!(count, 1, "expected *.booking.com only once, got: {rules:?}");

        // Denying a tracker enters cooldown so immediate retry rejects without re-prompting.
        let p3 = p.clone();
        let h3 = tokio::spawn(async move { p3.authorize_host("ads.tracker.example", 443).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending3 = p.pending_requests();
        assert_eq!(pending3.len(), 1);
        p.resolve_request(&pending3[0].id, "deny", None).unwrap();
        assert!(!h3.await.unwrap());
        // Immediate retry must return false immediately without queuing a new prompt.
        assert!(!p.authorize_host("ads.tracker.example", 443).await);
        assert!(p.pending_requests().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switching_from_ask_to_audit_unblocks_pending_waiters() {
        let dir = std::env::temp_dir().join(format!("emberbox-switch-test-{}", now_unix()));
        let _ = fs::remove_dir_all(&dir);
        let allow = dir.join("allowlist.txt");
        let p = SessionProxy::new("switch-test".into(), allow);
        p.set_mode(ProxyMode::Ask);

        let p2 = p.clone();
        let h = tokio::spawn(async move { p2.authorize_host("example.org", 443).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(p.pending_requests().len(), 1);

        p.set_mode(ProxyMode::Audit);
        assert!(h.await.unwrap());
        assert!(p.pending_requests().is_empty());
        assert_eq!(p.recent_audited().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
