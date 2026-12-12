use crate::audit;
use crate::config::{validate_name, HostConfig};
use crate::diff;
use crate::mcp;
use crate::proxy::{ProxyMode, SessionProxy};
use crate::routes::{self, RouteConfig};
use crate::session;
use crate::template;
use anyhow::{Context, Result};
use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tracing::{info, warn};

struct IdleTrack {
    last_bytes: u64,
    last_active: Instant,
}

struct AppState {
    cfg: HostConfig,
    token: String,
    idle_freeze_min: u64,
    proxies: Mutex<HashMap<String, SessionProxy>>,
    idle: Mutex<HashMap<String, IdleTrack>>,
}

impl AppState {
    fn get_or_spawn_proxy(&self, meta: &session::SessionMeta) -> SessionProxy {
        let mut map = self.proxies.lock().unwrap();
        if let Some(p) = map.get(&meta.name) {
            return p.clone();
        }
        let allow_path = session::session_dir(&self.cfg, &meta.name).join("allowlist.txt");
        let proxy = SessionProxy::new(meta.name.clone(), allow_path);
        map.insert(meta.name.clone(), proxy.clone());
        drop(map);

        if self.cfg.builtin_proxy {
            let listen = format!("{}:{}", meta.host_ip, meta.proxy_port);
            let guest_ip: Option<IpAddr> = meta.guest_ip.parse().ok();
            let p_clone = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = p_clone.serve(listen.clone(), guest_ip).await {
                    warn!("built-in proxy {listen} stopped: {e}");
                }
            });
        }
        proxy
    }

    fn proxy_for_name(&self, name: &str) -> Result<SessionProxy> {
        let meta = session::load_meta(&self.cfg, name)?;
        Ok(self.get_or_spawn_proxy(&meta))
    }
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "server token not configured" })),
        ));
    }
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want = format!("Bearer {expected}");
    if got.len() != want.len()
        || got
            .bytes()
            .zip(want.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        ));
    }
    Ok(())
}

fn bad_req(e: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() })))
}

const UI_HTML: &str = include_str!("ui.html");

async fn serve_ui() -> Html<&'static str> {
    Html(UI_HTML)
}

async fn health(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    Ok(Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "builtin_proxy": st.cfg.builtin_proxy,
        "idle_freeze_min": st.idle_freeze_min,
        "mcp_endpoint": "/mcp"
    })))
}

async fn list_sessions(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let sessions = tokio::task::spawn_blocking(move || session::list(&cfg))
        .await
        .map_err(bad_req)?;
    Ok(Json(json!({ "sessions": sessions })))
}

#[derive(Deserialize)]
struct CreateReq {
    name: String,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    start_url: Option<String>,
    #[serde(default)]
    mem_mib: Option<u32>,
    #[serde(default)]
    vcpu: Option<u8>,
    #[serde(default)]
    slot: Option<u16>,
    #[serde(default)]
    auto_start: Option<bool>,
    #[serde(default)]
    allowlist: Option<String>,
    #[serde(default)]
    ask_mode: Option<bool>,
    #[serde(default)]
    proxy_mode: Option<String>,
}

async fn get_routes(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let rc = tokio::task::spawn_blocking(move || routes::load_routes(&cfg))
        .await
        .map_err(bad_req)?;
    Ok(Json(serde_json::to_value(rc).map_err(bad_req)?))
}

async fn set_routes(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RouteConfig>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let saved = tokio::task::spawn_blocking(move || routes::save_routes(&cfg, &req))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(serde_json::to_value(saved).map_err(bad_req)?))
}

async fn list_templates(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let templates = tokio::task::spawn_blocking(move || template::list(&cfg))
        .await
        .map_err(bad_req)?;
    Ok(Json(json!({ "templates": templates })))
}

async fn create_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateReq>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let name = req.name.trim().to_lowercase();
    if !validate_name(&name, 24) {
        return Err(bad_req("invalid session name (lowercase a-z, 0-9, -, _)"));
    }
    let cfg = st.cfg.clone();
    let tmpl = req
        .template
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "chrome".into());
    let url = req.start_url.filter(|s| !s.trim().is_empty());
    let mem = req.mem_mib;
    let vcpu = req.vcpu;
    let auto_start = req.auto_start.unwrap_or(true);
    let slot = req.slot;
    let name_c = name.clone();

    let meta = tokio::task::spawn_blocking(move || {
        session::create(&cfg, &name_c, &tmpl, slot, vcpu, mem, url.as_deref())
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;

    let proxy = st.get_or_spawn_proxy(&meta);
    if let Some(al) = req.allowlist {
        proxy.write_allowlist(&al).map_err(bad_req)?;
    }
    if let Some(mode_str) = req.proxy_mode {
        let mode = ProxyMode::parse(&mode_str).map_err(bad_req)?;
        proxy.set_mode(mode);
    } else if let Some(ask) = req.ask_mode {
        proxy.set_ask_mode(ask);
    }

    let cfg2 = st.cfg.clone();
    let info = tokio::task::spawn_blocking(move || -> Result<session::SessionInspect> {
        if auto_start {
            session::start(&cfg2, &name)?;
        }
        session::inspect(&cfg2, &name)
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;

    Ok((StatusCode::CREATED, Json(json!({ "session": info }))))
}

async fn inspect_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let info = tokio::task::spawn_blocking(move || session::inspect(&cfg, &name))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(serde_json::to_value(info).map_err(bad_req)?))
}

async fn get_vnc_pw(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let pw = tokio::task::spawn_blocking(move || session::get_vnc_password(&cfg, &name))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "password": pw })))
}

#[derive(Deserialize)]
struct SetPwReq {
    password: String,
}

async fn set_vnc_pw(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<SetPwReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let out = tokio::task::spawn_blocking(move || session::set_vnc_password(&cfg, &name, &req.password))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "status": "updated", "output": out })))
}

async fn start_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let _ = st.proxy_for_name(&name);
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = session::start(&cfg, &name)?;
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
}

async fn stop_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = session::stop(&cfg, &name)?;
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
}

#[derive(Deserialize)]
struct SnapReq {
    snap: String,
    #[serde(default)]
    stay_paused: bool,
}

async fn snapshot_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<SnapReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = session::snapshot(&cfg, &name, &req.snap, req.stay_paused)?;
        audit::append(&cfg, &name, "control", "SNAPSHOT", &req.snap);
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
}

#[derive(Deserialize)]
struct RestoreReq {
    snap: String,
}

async fn restore_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<RestoreReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let _ = st.proxy_for_name(&name);
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = session::restore(&cfg, &name, &req.snap)?;
        audit::append(&cfg, &name, "control", "RESTORE", &req.snap);
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
}

async fn get_allowlist(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    Ok(Json(json!({ "name": name, "allowlist": p.read_allowlist() })))
}

#[derive(Deserialize)]
struct AllowlistReq {
    allowlist: String,
}

async fn set_allowlist(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<AllowlistReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    p.write_allowlist(&req.allowlist).map_err(bad_req)?;
    Ok(Json(json!({ "status": "saved", "name": name, "allowlist": p.read_allowlist() })))
}

async fn list_requests(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    Ok(Json(json!({
        "session": name,
        "proxy_mode": p.mode().as_str(),
        "ask_mode": p.ask_mode(),
        "pending": p.pending_requests(),
        "recent_blocked": p.recent_blocked(),
        "recent_audited": p.recent_audited(),
    })))
}

#[derive(Deserialize)]
struct ResolveReq {
    action: String,
    #[serde(default)]
    rule: Option<String>,
}

async fn resolve_request(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((name, id)): AxumPath<(String, String)>,
    Json(req): Json<ResolveReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    let resolved = p
        .resolve_request(&id, &req.action, req.rule.as_deref())
        .map_err(bad_req)?;
    audit::append(
        &st.cfg,
        &name,
        "control",
        "APPROVAL",
        &format!("{} {}:{}", req.action, resolved.host, resolved.port),
    );
    Ok(Json(json!({
        "status": "resolved",
        "request": resolved,
        "action": req.action,
        "pending": p.pending_requests(),
    })))
}

#[derive(Deserialize)]
struct AskModeReq {
    #[serde(default)]
    ask_mode: Option<bool>,
    #[serde(default)]
    proxy_mode: Option<String>,
}

async fn set_ask_mode(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<AskModeReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    if let Some(mode_str) = req.proxy_mode {
        let mode = ProxyMode::parse(&mode_str).map_err(bad_req)?;
        p.set_mode(mode);
    } else if let Some(ask) = req.ask_mode {
        p.set_ask_mode(ask);
    } else {
        return Err(bad_req("provide either proxy_mode (enforce|ask|audit) or ask_mode (bool)"));
    }
    Ok(Json(json!({
        "status": "updated",
        "session": name,
        "proxy_mode": p.mode().as_str(),
        "ask_mode": p.ask_mode(),
    })))
}

#[derive(Deserialize)]
struct ProxyModeReq {
    proxy_mode: String,
}

async fn set_proxy_mode(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ProxyModeReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    let mode = ProxyMode::parse(&req.proxy_mode).map_err(bad_req)?;
    p.set_mode(mode);
    audit::append(
        &st.cfg,
        &name,
        "control",
        "POLICY",
        &format!("proxy_mode={}", p.mode().as_str()),
    );
    Ok(Json(json!({
        "status": "updated",
        "session": name,
        "proxy_mode": p.mode().as_str(),
        "ask_mode": p.ask_mode(),
    })))
}

async fn stream_events(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let p = st.proxy_for_name(&name).map_err(bad_req)?;
    let mut rx = p.subscribe();
    let stream = async_stream::stream! {
        while let Ok(req) = rx.recv().await {
            if let Ok(data) = serde_json::to_string(&req) {
                yield Ok(Event::default().event("domain_request").data(data));
            }
        }
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
struct DiffQuery {
    snap: String,
    #[serde(default)]
    path: Option<String>,
}

async fn diff_session_api(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Query(q): Query<DiffQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let cfg = st.cfg.clone();
    let guest_path = q.path.unwrap_or_else(|| "/home/browser/Downloads".into());
    let report = tokio::task::spawn_blocking(move || diff::diff_session(&cfg, &name, &q.snap, &guest_path))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(serde_json::to_value(report).map_err(bad_req)?))
}

fn thaw_or_start_sync(cfg: &HostConfig, name: &str) -> Result<String> {
    let snaps = session::session_dir(cfg, name).join("snapshots");
    if snaps.join("auto-idle/vmstate.snap").exists() {
        session::restore(cfg, name, "auto-idle")
    } else if snaps.join("clean/vmstate.snap").exists() {
        session::restore(cfg, name, "clean")
    } else {
        session::start(cfg, name)
    }
}

async fn thaw_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let _ = st.proxy_for_name(&name);
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = thaw_or_start_sync(&cfg, &name)?;
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
}

async fn fetch_guest_cdp_http(guest_ip: &str, path: &str) -> Result<(u16, String, Vec<u8>)> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect((guest_ip, 9222u16)),
    )
    .await
    .context("connect to guest CDP timed out")?
    .with_context(|| format!("connect to guest CDP {guest_ip}:9222"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let sep = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                anyhow::bail!("EOF before HTTP headers from guest CDP");
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, anyhow::Error>(pos);
            }
            if raw.len() > 65536 {
                anyhow::bail!("HTTP headers too large from guest CDP");
            }
        }
    })
    .await
    .context("read guest CDP HTTP headers timed out")??;

    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    let mut content_type = "application/json; charset=utf-8".to_string();
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }

    let body_start = sep + 4;
    let mut body = raw[body_start..].to_vec();
    if let Some(expected) = content_length {
        if body.len() < expected {
            let remaining = expected - body.len();
            let mut rest = vec![0u8; remaining];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut rest))
                .await
                .context("read guest CDP HTTP body timed out")??;
            body.extend_from_slice(&rest);
        }
        body.truncate(expected);
    } else {
        let _ = tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut body)).await;
    }

    Ok((status, content_type, body))
}

async fn ensure_cdp_ready(
    st: &Arc<AppState>,
    name: &str,
) -> Result<session::SessionMeta, (StatusCode, Json<Value>)> {
    let meta = session::load_meta(&st.cfg, name).map_err(bad_req)?;
    let _ = st.get_or_spawn_proxy(&meta);

    if !session::pid_alive(meta.pid) {
        let cfg = st.cfg.clone();
        let name_owned = name.to_string();
        info!("cdp-proxy: auto-thawing session {name_owned:?}");
        let out = tokio::task::spawn_blocking(move || {
            let o = thaw_or_start_sync(&cfg, &name_owned)?;
            audit::append(&cfg, &name_owned, "control", "THAW", &o);
            Ok::<String, anyhow::Error>(o)
        })
            .await
            .map_err(bad_req)?
            .map_err(bad_req)?;
        info!("cdp-proxy: {out}");
    }

    let meta = session::load_meta(&st.cfg, name).map_err(bad_req)?;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if let Ok((200, _, _)) = fetch_guest_cdp_http(&meta.guest_ip, "/json/version").await {
            return Ok(meta);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err((
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": format!("guest CDP for session {name:?} did not become ready") })),
    ))
}

fn resolve_browser_ws_path(version_body: &[u8]) -> Result<String> {
    let v: Value = serde_json::from_slice(version_body).context("parse /json/version")?;
    let ws = v
        .get("webSocketDebuggerUrl")
        .and_then(|u| u.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing webSocketDebuggerUrl in /json/version"))?;
    let idx = ws
        .find("/devtools/")
        .ok_or_else(|| anyhow::anyhow!("unexpected webSocketDebuggerUrl: {ws}"))?;
    Ok(ws[idx..].to_string())
}

async fn bridge_cdp_ws(
    client_ws: WebSocket,
    cfg: HostConfig,
    session_name: String,
    guest_ip: String,
    ws_path: String,
) {
    let ws_url = format!("ws://{guest_ip}:9222{ws_path}");
    let mut req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => {
            warn!("cdp-ws bad upstream request {ws_url}: {e}");
            return;
        }
    };
    if let Ok(hv) = "127.0.0.1:9222".parse() {
        req.headers_mut().insert("Host", hv);
    }
    let upstream = match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => ws,
        Err(e) => {
            warn!("cdp-ws connect {ws_url} failed: {e}");
            return;
        }
    };

    let (mut c_tx, mut c_rx) = client_ws.split();
    let (mut u_tx, mut u_rx) = upstream.split();

    let c2u = async {
        while let Some(Ok(msg)) = c_rx.next().await {
            let out = match msg {
                AxumWsMsg::Text(t) => {
                    let s = t.to_string();
                    if let Some((action, detail)) = audit::classify_cdp_command(&s) {
                        audit::append(&cfg, &session_name, "cdp", action, &detail);
                    }
                    TungMsg::Text(s.into())
                }
                AxumWsMsg::Binary(b) => TungMsg::Binary(b),
                AxumWsMsg::Ping(p) => TungMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungMsg::Pong(p),
                AxumWsMsg::Close(_) => break,
            };
            if u_tx.send(out).await.is_err() {
                break;
            }
        }
        let _ = u_tx.close().await;
    };

    let u2c = async {
        while let Some(Ok(msg)) = u_rx.next().await {
            let out = match msg {
                TungMsg::Text(t) => AxumWsMsg::Text(t.to_string().into()),
                TungMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungMsg::Close(_) => break,
                TungMsg::Frame(_) => continue,
            };
            if c_tx.send(out).await.is_err() {
                break;
            }
        }
        let _ = c_tx.close().await;
    };

    tokio::select! {
        _ = c2u => {}
        _ = u2c => {}
    }
}

async fn cdp_ws_root(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let meta = ensure_cdp_ready(&st, &name).await?;
    let (_, _, body) = fetch_guest_cdp_http(&meta.guest_ip, "/json/version")
        .await
        .map_err(bad_req)?;
    let ws_path = resolve_browser_ws_path(&body).map_err(bad_req)?;
    let guest_ip = meta.guest_ip;
    let cfg = st.cfg.clone();
    Ok(ws
        .on_upgrade(move |socket| bridge_cdp_ws(socket, cfg, name, guest_ip, ws_path))
        .into_response())
}

async fn cdp_ws_subpath(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((name, rest)): AxumPath<(String, String)>,
    ws: WebSocketUpgrade,
) -> Result<Response, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let meta = ensure_cdp_ready(&st, &name).await?;
    let clean_rest = rest.trim_start_matches('/');
    let upstream_path = format!("/devtools/{clean_rest}");
    let guest_ip = meta.guest_ip;
    let cfg = st.cfg.clone();
    Ok(ws
        .on_upgrade(move |socket| bridge_cdp_ws(socket, cfg, name, guest_ip, upstream_path))
        .into_response())
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct AuditPostReq {
    #[serde(default = "default_audit_source")]
    source: String,
    action: String,
    detail: String,
}

fn default_audit_source() -> String {
    "mcp".to_string()
}

async fn get_audit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    if !validate_name(&name, 24) {
        return Err(bad_req("invalid session name"));
    }
    let cfg = st.cfg.clone();
    let limit = q.limit.unwrap_or(100);
    let n = name.clone();
    let events = tokio::task::spawn_blocking(move || audit::list_recent(&cfg, &n, limit))
        .await
        .map_err(bad_req)?;
    Ok(Json(json!({ "session": name, "events": events })))
}

async fn post_audit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<AuditPostReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    if !validate_name(&name, 24) {
        return Err(bad_req("invalid session name"));
    }
    let cfg = st.cfg.clone();
    let n = name.clone();
    tokio::task::spawn_blocking(move || {
        audit::append(&cfg, &n, &req.source, &req.action, &req.detail);
    })
    .await
    .map_err(bad_req)?;
    Ok(Json(json!({ "ok": true })))
}

async fn clear_audit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    if !validate_name(&name, 24) {
        return Err(bad_req("invalid session name"));
    }
    let cfg = st.cfg.clone();
    let n = name.clone();
    tokio::task::spawn_blocking(move || audit::clear(&cfg, &n))
        .await
        .map_err(bad_req)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "ok": true, "session": name })))
}

async fn cdp_http_subpath(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((name, rest)): AxumPath<(String, String)>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let meta = ensure_cdp_ready(&st, &name).await?;
    let clean_rest = rest.trim_start_matches('/');
    let upstream_path = format!("/{clean_rest}");

    let (status, content_type, body) = fetch_guest_cdp_http(&meta.guest_ip, &upstream_path)
        .await
        .map_err(bad_req)?;

    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:18085");
    let ws_scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|p| if p.eq_ignore_ascii_case("https") { "wss" } else { "ws" })
        .unwrap_or("ws");

    let rewritten = String::from_utf8_lossy(&body).replace(
        "ws://127.0.0.1:9222/devtools/",
        &format!("{ws_scheme}://{req_host}/sessions/{name}/cdp/devtools/"),
    );

    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    Ok(([(header::CONTENT_TYPE, content_type)], (code, rewritten)).into_response())
}

async fn mcp_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let st_clone = st.clone();
    let resp = tokio::task::spawn_blocking(move || {
        mcp::handle_jsonrpc(
            &st_clone.cfg,
            |name| st_clone.proxy_for_name(name).ok(),
            &req,
        )
    })
    .await
    .map_err(bad_req)?;
    Ok(Json(resp.unwrap_or_else(|| json!({ "ok": true }))))
}

pub async fn serve(cfg: HostConfig, listen: &str, token: String, idle_freeze_min: u64) -> Result<()> {
    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        token,
        idle_freeze_min,
        proxies: Mutex::new(HashMap::new()),
        idle: Mutex::new(HashMap::new()),
    });

    if cfg.builtin_proxy {
        for m in session::all_sessions(&cfg) {
            state.get_or_spawn_proxy(&m);
        }
    }

    if let Err(e) = session::sync_firewall(&cfg) {
        warn!("startup nftables sync failed: {e}");
    }

    // Optional Auto-Idle Freeze supervisor: snapshots + stops idle sessions to 0% CPU / 0 RAM.
    if idle_freeze_min > 0 {
        let st_bg = state.clone();
        tokio::spawn(async move {
            let threshold = Duration::from_secs(idle_freeze_min * 60);
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            loop {
                ticker.tick().await;
                let cfg_c = st_bg.cfg.clone();
                let list = tokio::task::spawn_blocking(move || session::list(&cfg_c))
                    .await
                    .unwrap_or_default();
                let now = Instant::now();
                let mut to_freeze = Vec::new();
                {
                    let mut map = st_bg.idle.lock().unwrap();
                    for s in list {
                        if !s.running {
                            map.remove(&s.name);
                            continue;
                        }
                        let bytes = s.tap_rx_bytes + s.tap_tx_bytes;
                        let entry = map.entry(s.name.clone()).or_insert(IdleTrack {
                            last_bytes: bytes,
                            last_active: now,
                        });
                        if bytes != entry.last_bytes {
                            entry.last_bytes = bytes;
                            entry.last_active = now;
                        } else if now.duration_since(entry.last_active) >= threshold {
                            to_freeze.push(s.name.clone());
                            map.remove(&s.name);
                        }
                    }
                }
                for name in to_freeze {
                    let cfg_f = st_bg.cfg.clone();
                    info!("auto-idle: freezing idle session {name:?} after {idle_freeze_min}m");
                    let _ = tokio::task::spawn_blocking(move || -> Result<()> {
                        session::snapshot(&cfg_f, &name, "auto-idle", true)?;
                        session::stop(&cfg_f, &name)?;
                        Ok(())
                    })
                    .await;
                }
            }
        });
    }

    let app = Router::new()
        .route("/", get(serve_ui))
        .route("/ui", get(serve_ui))
        .route("/health", get(health))
        .route("/mcp", post(mcp_http))
        .route("/templates", get(list_templates))
        .route("/routes", get(get_routes).put(set_routes))
        .route("/sessions", get(list_sessions).post(create_session))
        .route("/sessions/{name}/inspect", get(inspect_session))
        .route("/sessions/{name}/diff", get(diff_session_api))
        .route("/sessions/{name}/vnc-password", get(get_vnc_pw).post(set_vnc_pw))
        .route("/sessions/{name}/start", post(start_session))
        .route("/sessions/{name}/stop", post(stop_session))
        .route("/sessions/{name}/thaw", post(thaw_session))
        .route("/sessions/{name}/snapshot", post(snapshot_session))
        .route("/sessions/{name}/restore", post(restore_session))
        .route("/sessions/{name}/allowlist", get(get_allowlist).put(set_allowlist))
        .route("/sessions/{name}/requests", get(list_requests))
        .route("/sessions/{name}/requests/{id}", post(resolve_request))
        .route("/sessions/{name}/ask-mode", put(set_ask_mode))
        .route("/sessions/{name}/proxy-mode", put(set_proxy_mode))
        .route("/sessions/{name}/events", get(stream_events))
        .route(
            "/sessions/{name}/audit",
            get(get_audit).post(post_audit).delete(clear_audit),
        )
        .route("/sessions/{name}/cdp", get(cdp_ws_root))
        .route("/sessions/{name}/cdp/devtools/{*rest}", get(cdp_ws_subpath))
        .route("/sessions/{name}/cdp/{*rest}", get(cdp_http_subpath))
        .with_state(state);

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind emberbox API on {listen}"))?;
    info!(
        "emberbox API listening on {listen} (ui=http://{listen}/, builtin_proxy={}, idle_freeze_min={}, mcp=/mcp)",
        cfg.builtin_proxy, idle_freeze_min
    );
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ui_contains_expected_shell() {
        assert!(UI_HTML.contains("<title>Emberbox"));
        assert!(UI_HTML.contains("/sessions"));
        assert!(UI_HTML.contains("/proxy-mode"));
    }
}
