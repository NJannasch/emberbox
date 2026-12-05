use crate::config::{validate_name, HostConfig};
use crate::session;
use anyhow::{Context, Result};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;

#[derive(Clone)]
struct AppState {
    cfg: HostConfig,
    token: String,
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
    // Constant-time-ish length + byte XOR comparison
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
    Ok(Json(json!({ "ok": true })))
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
    start_url: Option<String>,
    #[serde(default)]
    mem_mib: Option<u32>,
    #[serde(default)]
    vcpu: Option<u8>,
    #[serde(default)]
    slot: Option<u16>,
    #[serde(default)]
    auto_start: Option<bool>,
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
    let url = req
        .start_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://example.com".into());
    let mem = req.mem_mib.unwrap_or(2560);
    let vcpu = req.vcpu.unwrap_or(2);
    let auto_start = req.auto_start.unwrap_or(true);
    let slot = req.slot;

    let info = tokio::task::spawn_blocking(move || -> Result<session::SessionInspect> {
        session::create(&cfg, &name, slot, vcpu, mem, &url)?;
        if auto_start {
            session::start(&cfg, &name)?;
        }
        session::inspect(&cfg, &name)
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

pub async fn serve(cfg: HostConfig, listen: &str, token: String) -> Result<()> {
    let state = Arc::new(AppState { cfg, token });
    let app = Router::new()
        .route("/health", get(health))
        .route("/sessions", get(list_sessions).post(create_session))
        .route("/sessions/{name}/inspect", get(inspect_session))
        .route("/sessions/{name}/vnc-password", get(get_vnc_pw).post(set_vnc_pw))
        .route("/sessions/{name}/start", post(start_session))
        .route("/sessions/{name}/stop", post(stop_session))
        .route("/sessions/{name}/snapshot", post(snapshot_session))
        .route("/sessions/{name}/restore", post(restore_session))
        .with_state(state);

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind fc-browser API on {listen}"))?;
    info!("fc-browser API listening on {listen}");
    axum::serve(listener, app).await?;
    Ok(())
}
