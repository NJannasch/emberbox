use crate::config::{validate_name, HostConfig};
use crate::diff;
use crate::mcp;
use crate::proxy::{ProxyMode, SessionProxy};
use crate::session;
use crate::template;
use anyhow::{Context, Result};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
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

async fn thaw_session(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &st.token)?;
    let _ = st.proxy_for_name(&name);
    let cfg = st.cfg.clone();
    let (out, info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let snap_exists = session::session_dir(&cfg, &name)
            .join("snapshots/auto-idle/vmstate.snap")
            .exists();
        let out = if snap_exists {
            session::restore(&cfg, &name, "auto-idle")?
        } else {
            session::start(&cfg, &name)?
        };
        let info = session::inspect(&cfg, &name)?;
        Ok((out, info))
    })
    .await
    .map_err(bad_req)?
    .map_err(bad_req)?;
    Ok(Json(json!({ "output": out, "session": info })))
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
        .route("/health", get(health))
        .route("/mcp", post(mcp_http))
        .route("/templates", get(list_templates))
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
        .with_state(state);

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind emberbox API on {listen}"))?;
    info!(
        "emberbox API listening on {listen} (builtin_proxy={}, idle_freeze_min={}, mcp=/mcp)",
        cfg.builtin_proxy, idle_freeze_min
    );
    axum::serve(listener, app).await?;
    Ok(())
}
