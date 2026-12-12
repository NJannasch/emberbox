use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_jump: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_token_var: Option<String>,
    #[serde(default = "default_session_name")]
    pub default_session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_bin: Option<String>,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: String,
}

fn default_session_name() -> String {
    "antigravity".to_string()
}

fn default_idle_timeout() -> String {
    "5m".to_string()
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AgentKind {
    Antigravity,
    ClaudeCode,
    Cursor,
    Codex,
    Opencode,
    Print,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum McpInstallMode {
    Cdp,
    Control,
}

pub fn home_dir() -> Result<PathBuf> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    bail!("could not determine home directory (HOME/USERPROFILE unset)")
}

pub fn client_config_path() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("EMBERBOX_CLIENT_CONFIG") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Ok(home_dir()?.join(".config/emberbox/client.json"))
}

pub fn load_client_config() -> Result<ClientConfig> {
    let p = client_config_path()?;
    let raw = fs::read_to_string(&p).with_context(|| {
        format!(
            "Emberbox client config not found at {} — run `emberbox login --url http://<host>:18085 ...` first",
            p.display()
        )
    })?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_client_config(cfg: &ClientConfig) -> Result<PathBuf> {
    let p = client_config_path()?;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(cfg)? + "\n";
    fs::write(&p, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    Ok(p)
}

fn parse_node_major(bin: &Path) -> Option<u32> {
    let out = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.trim()
        .trim_start_matches('v')
        .split('.')
        .next()?
        .parse::<u32>()
        .ok()
}

/// Auto-detect a Node >= 20 binary (scanning nvm, fnm, volta, and PATH),
/// preferring an installation that already has `chrome-devtools-mcp` alongside it.
pub fn detect_node_bin() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = home_dir() {
        let nvm_dir = home.join(".nvm/versions/node");
        if let Ok(entries) = fs::read_dir(&nvm_dir) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                candidates.push(d.join("bin/node"));
            }
        }
        candidates.push(home.join(".volta/bin/node"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join("node"));
        }
    }
    let mut first_valid: Option<PathBuf> = None;
    for c in candidates {
        if c.is_file() {
            if let Some(major) = parse_node_major(&c) {
                if major >= 20 {
                    if c.parent().is_some_and(|d| d.join("chrome-devtools-mcp").exists()) {
                        return Some(c);
                    }
                    if first_valid.is_none() {
                        first_valid = Some(c);
                    }
                }
            }
        }
    }
    first_valid
}

/// Auto-detect `chrome-devtools-mcp` binary alongside detected Node or on PATH.
pub fn detect_mcp_bin(node_bin: Option<&Path>) -> Option<PathBuf> {
    if let Some(nb) = node_bin {
        if let Some(dir) = nb.parent() {
            let sibling = dir.join("chrome-devtools-mcp");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("chrome-devtools-mcp");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

fn pick_free_port() -> Result<u16> {
    let l = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

pub fn parse_host_port(url: &str) -> Result<(String, String, u16)> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("invalid URL {url:?} (expected http:// or https://)"))?;
    let authority = rest.split('/').next().unwrap_or("");
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().context("invalid port in URL")?)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        bail!("missing host in URL {url:?}");
    }
    Ok((scheme.to_lowercase(), host, port))
}

pub fn http_url_to_ws(base_url: &str, path: &str) -> Result<String> {
    let (scheme, host, port) = parse_host_port(base_url)?;
    let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Ok(format!("{ws_scheme}://{host}:{port}{clean_path}"))
}

pub(crate) fn resolve_token(cfg: &ClientConfig) -> Result<String> {
    if let Ok(tok) = std::env::var("EMBERBOX_API_TOKEN") {
        if !tok.trim().is_empty() {
            return Ok(tok.trim().to_string());
        }
    }
    if let Some(tok) = &cfg.token {
        if !tok.trim().is_empty() {
            return Ok(tok.trim().to_string());
        }
    }
    if let Some(jump) = &cfg.ssh_jump {
        let env_file = cfg
            .remote_token_env
            .as_deref()
            .unwrap_or("~/nono-agent/.env");
        let env_var = cfg
            .remote_token_var
            .as_deref()
            .unwrap_or("FC_BROWSER_API_TOKEN");
        let remote_cmd = format!(
            r#"grep "^{env_var}=" {env_file} | head -n1 | cut -d= -f2- | tr -d '\r"'\'''"#
        );
        let out = Command::new("ssh")
            .args([
                "-n",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                jump,
                &remote_cmd,
            ])
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("fetch Emberbox token over SSH via {jump}"))?;
        if !out.status.success() {
            bail!(
                "failed to fetch remote token via {jump}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !tok.is_empty() {
            return Ok(tok);
        }
    }
    bail!("no Emberbox API token configured (pass --token to `emberbox login` or set EMBERBOX_API_TOKEN)")
}

pub(crate) struct SshTunnelGuard {
    child: Child,
    pub(crate) local_port: u16,
}

impl SshTunnelGuard {
    pub(crate) fn start(jump: &str, remote_host: &str, remote_port: u16) -> Result<Self> {
        let local_port = pick_free_port()?;
        let forward = format!("127.0.0.1:{local_port}:{remote_host}:{remote_port}");
        let mut child = Command::new("ssh")
            .args([
                "-n",
                "-N",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-L",
                &forward,
                jump,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawn SSH tunnel via {jump}"))?;

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                let mut err = String::new();
                if let Some(mut s) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut s, &mut err);
                }
                bail!("SSH tunnel via {jump} exited ({status}): {}", err.trim());
            }
            if std::net::TcpStream::connect(("127.0.0.1", local_port)).is_ok() {
                return Ok(Self { child, local_port });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        bail!("timed out waiting for SSH tunnel 127.0.0.1:{local_port} via {jump}")
    }
}

impl Drop for SshTunnelGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) async fn api_get_json(host: &str, port: u16, path: &str, token: &str) -> Result<(u16, Value)> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host, port)),
    )
    .await
    .context("API connect timed out")??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .context("API read timed out")??;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from {host}:{port}{path}"))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    let body: Value = serde_json::from_slice(&raw[sep + 4..]).unwrap_or(Value::Null);
    Ok((status, body))
}

pub(crate) async fn api_post_json(
    host: &str,
    port: u16,
    path: &str,
    token: &str,
    payload: &Value,
) -> Result<()> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect((host, port)),
    )
    .await
    .context("API POST connect timed out")??;
    let body = serde_json::to_vec(payload)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    stream.write_all(&body).await?;
    let mut drain = [0u8; 256];
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut drain)).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_login(
    url: String,
    token: Option<String>,
    ssh_jump: Option<String>,
    remote_token_env: Option<String>,
    remote_token_var: Option<String>,
    session: String,
    node_bin: Option<String>,
    mcp_bin: Option<String>,
    idle_timeout: String,
    skip_verify: bool,
) -> Result<()> {
    let (scheme, host, port) = parse_host_port(&url)?;
    if scheme != "http" && scheme != "https" {
        bail!("unsupported URL scheme {scheme:?}");
    }

    let detected_node = node_bin
        .map(PathBuf::from)
        .or_else(detect_node_bin);
    let detected_mcp = mcp_bin
        .map(PathBuf::from)
        .or_else(|| detect_mcp_bin(detected_node.as_deref()));

    let cfg = ClientConfig {
        url: url.trim_end_matches('/').to_string(),
        token,
        ssh_jump,
        remote_token_env,
        remote_token_var,
        default_session: session,
        node_bin: detected_node.map(|p| p.to_string_lossy().to_string()),
        mcp_bin: detected_mcp.map(|p| p.to_string_lossy().to_string()),
        idle_timeout,
    };

    if !skip_verify {
        let tok = resolve_token(&cfg)?;
        let (_tunnel, check_host, check_port) = if let Some(jump) = &cfg.ssh_jump {
            let t = SshTunnelGuard::start(jump, &host, port)?;
            let lp = t.local_port;
            (Some(t), "127.0.0.1".to_string(), lp)
        } else {
            (None, host.clone(), port)
        };
        let (status, health) = api_get_json(&check_host, check_port, "/health", &tok).await?;
        if status != 200 {
            bail!("Emberbox /health check failed (HTTP {status}): {health}");
        }
        let ver = health
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        eprintln!("[emberbox] verified connection to {} (v{ver})", cfg.url);
    }

    let saved = save_client_config(&cfg)?;
    println!("Saved Emberbox client config to {}", saved.display());
    println!("  url:             {}", cfg.url);
    println!(
        "  transport:       {}",
        cfg.ssh_jump
            .as_deref()
            .map(|j| format!("ssh-jump ({j})"))
            .unwrap_or_else(|| "direct".to_string())
    );
    println!("  default_session: {}", cfg.default_session);
    println!(
        "  node_bin:        {}",
        cfg.node_bin.as_deref().unwrap_or("(PATH fallback)")
    );
    println!(
        "  chrome-devtools: {}",
        cfg.mcp_bin
            .as_deref()
            .unwrap_or("(npx -y chrome-devtools-mcp fallback)")
    );
    Ok(())
}

pub(crate) fn build_mcp_command(
    cfg: &ClientConfig,
    ws_endpoint: &str,
    token: &str,
    extra_args: &[String],
) -> Result<Command> {
    let ws_headers = serde_json::to_string(&json!({
        "Authorization": format!("Bearer {token}")
    }))?;

    let node_bin = cfg
        .node_bin
        .as_deref()
        .map(PathBuf::from)
        .or_else(detect_node_bin);
    let mcp_bin = cfg
        .mcp_bin
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| detect_mcp_bin(node_bin.as_deref()));

    let mut cmd = match (&node_bin, &mcp_bin) {
        (Some(nb), Some(mb)) => {
            let mut c = Command::new(nb);
            c.arg(mb);
            c
        }
        (None, Some(mb)) => Command::new(mb),
        (Some(nb), None) => {
            let npx = nb
                .parent()
                .map(|d| d.join("npx"))
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from("npx"));
            let mut c = Command::new(npx);
            c.args(["-y", "chrome-devtools-mcp"]);
            c
        }
        (None, None) => {
            let mut c = Command::new("npx");
            c.args(["-y", "chrome-devtools-mcp"]);
            c
        }
    };

    if let Some(nb) = &node_bin {
        if let Some(dir) = nb.parent() {
            let cur_path = std::env::var("PATH").unwrap_or_default();
            cmd.env("PATH", format!("{}:{cur_path}", dir.display()));
        }
    }

    cmd.args([
        "--wsEndpoint",
        ws_endpoint,
        "--wsHeaders",
        &ws_headers,
        "--idleTimeout",
        &cfg.idle_timeout,
        "--no-usage-statistics",
        "--no-performance-crux",
    ]);
    cmd.args(extra_args);
    Ok(cmd)
}

/// Launch `chrome-devtools-mcp` over stdio backed by a remote Emberbox session's
/// authenticated, auto-thawing `/sessions/{name}/cdp` WebSocket endpoint.
pub async fn run_cdp_mcp(
    session_override: Option<String>,
    extra_args: Vec<String>,
) -> Result<()> {
    let cfg = load_client_config()?;
    let session = session_override.unwrap_or_else(|| cfg.default_session.clone());
    let token = resolve_token(&cfg)?;
    let (_, host, port) = parse_host_port(&cfg.url)?;

    let (_tunnel, ws_endpoint) = if let Some(jump) = &cfg.ssh_jump {
        let tunnel = SshTunnelGuard::start(jump, &host, port)?;
        let ws = format!("ws://127.0.0.1:{}/sessions/{session}/cdp", tunnel.local_port);
        eprintln!(
            "[emberbox] cdp-mcp session={session} via ssh-jump={jump} -> {}",
            cfg.url
        );
        (Some(tunnel), ws)
    } else {
        let ws = http_url_to_ws(&cfg.url, &format!("/sessions/{session}/cdp"))?;
        eprintln!("[emberbox] cdp-mcp session={session} direct -> {ws}");
        (None, ws)
    };

    let cmd = build_mcp_command(&cfg, &ws_endpoint, &token, &extra_args)?;

    let mut tokio_cmd = tokio::process::Command::from(cmd);
    let mut child = tokio_cmd
        .spawn()
        .context("failed to launch chrome-devtools-mcp")?;

    let status = wait_child_or_signal(&mut child).await?;
    drop(_tunnel);
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

async fn wait_child_or_signal(
    child: &mut tokio::process::Child,
) -> Result<std::process::ExitStatus> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        tokio::select! {
            res = child.wait() => Ok(res?),
            _ = sigterm.recv() => {
                let _ = child.kill().await;
                Ok(child.wait().await?)
            }
            _ = sigint.recv() => {
                let _ = child.kill().await;
                Ok(child.wait().await?)
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            res = child.wait() => Ok(res?),
            _ = tokio::signal::ctrl_c() => {
                let _ = child.kill().await;
                Ok(child.wait().await?)
            }
        }
    }
}

/// Expose a plain local `http://127.0.0.1:<port>` CDP endpoint for Playwright,
/// Puppeteer, or DevTools by injecting the Bearer token and forwarding to
/// `/sessions/{name}/cdp/...` on the Emberbox API.
pub async fn run_cdp_tunnel(session_override: Option<String>, local_port: u16) -> Result<()> {
    let cfg = load_client_config()?;
    let session = session_override.unwrap_or_else(|| cfg.default_session.clone());
    let token = resolve_token(&cfg)?;
    let (_, host, port) = parse_host_port(&cfg.url)?;

    let (_tunnel, up_host, up_port) = if let Some(jump) = &cfg.ssh_jump {
        let tunnel = SshTunnelGuard::start(jump, &host, port)?;
        let lp = tunnel.local_port;
        (Some(tunnel), "127.0.0.1".to_string(), lp)
    } else {
        (None, host, port)
    };

    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .await
        .with_context(|| format!("bind local CDP tunnel on 127.0.0.1:{local_port}"))?;
    let bound = listener.local_addr()?.port();
    eprintln!(
        "[emberbox] CDP tunnel ready: http://127.0.0.1:{bound} -> {}/sessions/{session}/cdp",
        cfg.url
    );

    loop {
        let (mut client, _) = listener.accept().await?;
        let up_host = up_host.clone();
        let session = session.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let Ok(n) = client.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let head_end = buf[..n].windows(4).position(|w| w == b"\r\n\r\n");
            let Some(sep) = head_end else {
                return;
            };
            let head_str = String::from_utf8_lossy(&buf[..sep]);
            let mut lines = head_str.split("\r\n");
            let Some(req_line) = lines.next() else {
                return;
            };
            let mut parts = req_line.split_whitespace();
            let (Some(method), Some(path), Some(ver)) = (parts.next(), parts.next(), parts.next())
            else {
                return;
            };
            let rewritten_path = if path.starts_with(&format!("/sessions/{session}/cdp")) {
                path.to_string()
            } else {
                format!("/sessions/{session}/cdp{path}")
            };
            let mut rebuilt = format!("{method} {rewritten_path} {ver}\r\n");
            let mut has_auth = false;
            for line in lines {
                if line.to_ascii_lowercase().starts_with("authorization:") {
                    has_auth = true;
                }
                rebuilt.push_str(line);
                rebuilt.push_str("\r\n");
            }
            if !has_auth {
                rebuilt.push_str(&format!("Authorization: Bearer {token}\r\n"));
            }
            rebuilt.push_str("\r\n");

            let Ok(mut upstream) = TcpStream::connect((up_host.as_str(), up_port)).await else {
                return;
            };
            if upstream.write_all(rebuilt.as_bytes()).await.is_err() {
                return;
            }
            if sep + 4 < n && upstream.write_all(&buf[sep + 4..n]).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
    }
}

fn resolve_emberbox_bin() -> String {
    if let Ok(home) = home_dir() {
        let local = home.join(".local/bin/emberbox");
        if local.exists() {
            return local.to_string_lossy().to_string();
        }
    }
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "emberbox".to_string())
}

fn server_spec(
    emberbox_bin: &str,
    session: &str,
    mode: McpInstallMode,
    auto_route: bool,
) -> (&'static str, Value) {
    match mode {
        McpInstallMode::Cdp => {
            let args = if auto_route {
                json!(["cdp-mcp", "--auto-route"])
            } else {
                json!(["cdp-mcp", session])
            };
            (
                "chrome_devtools",
                json!({
                    "command": emberbox_bin,
                    "args": args
                }),
            )
        }
        McpInstallMode::Control => (
            "emberbox",
            json!({
                "command": emberbox_bin,
                "args": ["mcp"]
            }),
        ),
    }
}

pub fn merge_mcp_json(existing: &str, server_name: &str, entry: Value) -> Result<String> {
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing).context("parse existing MCP JSON config")?
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("MCP config root must be a JSON object"))?;
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("mcpServers must be a JSON object"))?;
    servers.insert(server_name.to_string(), entry);
    Ok(serde_json::to_string_pretty(&root)? + "\n")
}

pub fn merge_opencode_json(
    existing: &str,
    server_name: &str,
    emberbox_bin: &str,
    session: &str,
    mode: McpInstallMode,
    auto_route: bool,
) -> Result<String> {
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing).context("parse existing opencode.json")?
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("opencode config root must be a JSON object"))?;
    let mcp = obj
        .entry("mcp")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("opencode mcp field must be a JSON object"))?;
    let command = match mode {
        McpInstallMode::Cdp if auto_route => json!([emberbox_bin, "cdp-mcp", "--auto-route"]),
        McpInstallMode::Cdp => json!([emberbox_bin, "cdp-mcp", session]),
        McpInstallMode::Control => json!([emberbox_bin, "mcp"]),
    };
    mcp.insert(
        server_name.to_string(),
        json!({
            "type": "local",
            "command": command,
            "enabled": true
        }),
    );
    Ok(serde_json::to_string_pretty(&root)? + "\n")
}

pub fn upsert_codex_toml(
    existing: &str,
    server_name: &str,
    emberbox_bin: &str,
    session: &str,
    mode: McpInstallMode,
    auto_route: bool,
) -> String {
    let header = format!("[mcp_servers.{server_name}]");
    let args_toml = match mode {
        McpInstallMode::Cdp if auto_route => r#"["cdp-mcp", "--auto-route"]"#.to_string(),
        McpInstallMode::Cdp => format!(r#"["cdp-mcp", "{session}"]"#),
        McpInstallMode::Control => r#"["mcp"]"#.to_string(),
    };
    let block = format!(
        "{header}\ncommand = \"{emberbox_bin}\"\nargs = {args_toml}\n"
    );

    let mut out = String::new();
    let mut skipping = false;
    let mut replaced = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == header {
            skipping = true;
            if !replaced {
                out.push_str(&block);
                replaced = true;
            }
            continue;
        }
        if skipping && trimmed.starts_with('[') && trimmed.ends_with(']') {
            skipping = false;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&block);
    }
    out
}

pub fn run_install_mcp(
    agent: AgentKind,
    session_override: Option<String>,
    mode: McpInstallMode,
    auto_route: bool,
    config_path: Option<PathBuf>,
    dry_run: bool,
) -> Result<()> {
    let session = session_override.unwrap_or_else(|| {
        load_client_config()
            .map(|c| c.default_session)
            .unwrap_or_else(|_| default_session_name())
    });
    let emberbox_bin = resolve_emberbox_bin();
    let (server_name, entry) = server_spec(&emberbox_bin, &session, mode, auto_route);

    if matches!(agent, AgentKind::Print) {
        println!("# JSON (Antigravity / Claude Code / Cursor):");
        println!("{}", merge_mcp_json("{}", server_name, entry)?);
        println!("# Codex (~/.codex/config.toml):");
        println!(
            "{}",
            upsert_codex_toml("", server_name, &emberbox_bin, &session, mode, auto_route)
        );
        println!("# OpenCode (~/.config/opencode/opencode.json):");
        println!(
            "{}",
            merge_opencode_json("{}", server_name, &emberbox_bin, &session, mode, auto_route)?
        );
        return Ok(());
    }

    let home = home_dir()?;
    let target = config_path.unwrap_or_else(|| match agent {
        AgentKind::Antigravity => home.join(".gemini/config/mcp_config.json"),
        AgentKind::ClaudeCode => home.join(".claude.json"),
        AgentKind::Cursor => home.join(".cursor/mcp.json"),
        AgentKind::Codex => home.join(".codex/config.toml"),
        AgentKind::Opencode => home.join(".config/opencode/opencode.json"),
        AgentKind::Print => unreachable!(),
    });

    let existing = fs::read_to_string(&target).unwrap_or_default();
    let updated = match agent {
        AgentKind::Antigravity | AgentKind::ClaudeCode | AgentKind::Cursor => {
            merge_mcp_json(&existing, server_name, entry)?
        }
        AgentKind::Opencode => merge_opencode_json(
            &existing,
            server_name,
            &emberbox_bin,
            &session,
            mode,
            auto_route,
        )?,
        AgentKind::Codex => upsert_codex_toml(
            &existing,
            server_name,
            &emberbox_bin,
            &session,
            mode,
            auto_route,
        ),
        AgentKind::Print => unreachable!(),
    };

    if dry_run {
        println!("Would write {}:\n{updated}", target.display());
        return Ok(());
    }

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target, &updated)?;
    let target_label = if auto_route {
        "auto-route".to_string()
    } else {
        format!("session={session}")
    };
    println!(
        "Installed Emberbox MCP server `{server_name}` into {} ({target_label})",
        target.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_http_urls_to_ws() {
        assert_eq!(
            http_url_to_ws("http://10.0.0.10:18085", "/sessions/default/cdp").unwrap(),
            "ws://10.0.0.10:18085/sessions/default/cdp"
        );
        assert_eq!(
            http_url_to_ws("https://ember.example.com", "sessions/work/cdp").unwrap(),
            "wss://ember.example.com:443/sessions/work/cdp"
        );
    }

    #[test]
    fn merges_mcp_json_preserving_other_servers() {
        let orig = r#"{"mcpServers":{"existing":{"command":"foo"}}}"#;
        let out = merge_mcp_json(
            orig,
            "chrome_devtools",
            json!({"command":"emberbox","args":["cdp-mcp","antigravity"]}),
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["mcpServers"]["existing"]["command"], "foo");
        assert_eq!(parsed["mcpServers"]["chrome_devtools"]["command"], "emberbox");
    }

    #[test]
    fn upserts_codex_toml_section_idempotently() {
        let orig = "model = \"gpt-5\"\n\n[mcp_servers.chrome_devtools]\ncommand = \"old\"\nargs = []\n\n[mcp_servers.other]\ncommand = \"keep\"\n";
        let out = upsert_codex_toml(
            orig,
            "chrome_devtools",
            "/usr/local/bin/emberbox",
            "antigravity",
            McpInstallMode::Cdp,
            false,
        );
        assert!(out.contains(r#"command = "/usr/local/bin/emberbox""#));
        assert!(out.contains(r#"args = ["cdp-mcp", "antigravity"]"#));
        assert!(out.contains("[mcp_servers.other]\ncommand = \"keep\""));
        assert!(!out.contains(r#"command = "old""#));
    }

    #[test]
    fn merges_opencode_json() {
        let out = merge_opencode_json(
            "{}",
            "chrome_devtools",
            "emberbox",
            "antigravity",
            McpInstallMode::Cdp,
            true,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["mcp"]["chrome_devtools"]["type"], "local");
        assert_eq!(parsed["mcp"]["chrome_devtools"]["command"][1], "cdp-mcp");
        assert_eq!(parsed["mcp"]["chrome_devtools"]["command"][2], "--auto-route");
    }
}
