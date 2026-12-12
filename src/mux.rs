use crate::audit;
use crate::client::{
    api_get_json, api_post_json, build_mcp_command, load_client_config, parse_host_port,
    resolve_token, ClientConfig, SshTunnelGuard,
};
use crate::routes::RouteConfig;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::process::{Child, ChildStdin, ChildStdout};

const PAGE_STRIDE: u64 = 1000;
const ROUTES_TTL: Duration = Duration::from_secs(5);

struct McpWorker {
    session: String,
    #[allow(dead_code)]
    offset: u64,
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    init_response: Value,
}

impl McpWorker {
    async fn spawn(
        cfg: &ClientConfig,
        ws_base: &str,
        token: &str,
        session: &str,
        offset: u64,
        extra_args: &[String],
        init_params: &Value,
    ) -> Result<Self> {
        let ws_endpoint = format!("{ws_base}/sessions/{session}/cdp");
        let mut std_cmd = build_mcp_command(cfg, &ws_endpoint, token, extra_args)?;
        std_cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = tokio::process::Command::from(std_cmd)
            .spawn()
            .with_context(|| format!("spawn chrome-devtools-mcp worker for session {session:?}"))?;

        let stdin = BufWriter::new(
            child
                .stdin
                .take()
                .ok_or_else(|| anyhow!("missing worker stdin"))?,
        );
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("missing worker stdout"))?,
        );

        let mut worker = Self {
            session: session.to_string(),
            offset,
            child,
            stdin,
            stdout,
            next_id: 1,
            init_response: Value::Null,
        };

        // Replay client initialize + initialized notification once
        let init_resp = worker.request("initialize", init_params.clone()).await?;
        worker.notify("notifications/initialized", None).await?;
        worker.init_response = init_resp;
        Ok(worker)
    }

    async fn write_json(&mut self, val: &Value) -> Result<()> {
        let mut line = serde_json::to_string(val)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) -> Result<()> {
        let mut msg = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.write_json(&msg).await
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.write_json(&req).await?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line).await?;
            if n == 0 {
                anyhow::bail!(
                    "chrome-devtools-mcp worker for {:?} exited unexpectedly",
                    self.session
                );
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if msg.get("id").and_then(|v| v.as_u64()) == Some(id) {
                return Ok(msg);
            }
        }
    }

    async fn kill(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

/// Rewrite a `chrome-devtools-mcp` response text block by shifting every
/// `<local_id>: ...` entry under `## Pages` by `offset` and tagging it with `[session]`.
/// Returns `(rewritten_text, first_selected_virtual_id, first_virtual_id)`.
pub fn rewrite_pages_text(
    text: &str,
    session: &str,
    offset: u64,
    keep_selected_flag: bool,
) -> (String, Option<u64>, Option<u64>) {
    let mut out = Vec::new();
    let mut in_pages = false;
    let mut selected_vpid = None;
    let mut first_vpid = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "## Pages" {
            in_pages = true;
            out.push(line.to_string());
            continue;
        }
        if in_pages && (trimmed.is_empty() || trimmed.starts_with("## ")) {
            in_pages = false;
            out.push(line.to_string());
            continue;
        }
        if in_pages {
            if let Some((id_str, rest)) = trimmed.split_once(": ") {
                if let Ok(local_id) = id_str.parse::<u64>() {
                    let vpid = local_id + offset;
                    if first_vpid.is_none() {
                        first_vpid = Some(vpid);
                    }
                    let is_sel = rest.contains("[selected]");
                    if is_sel && selected_vpid.is_none() {
                        selected_vpid = Some(vpid);
                    }
                    let cleaned_rest = if keep_selected_flag {
                        rest.to_string()
                    } else {
                        rest.replace(" [selected]", "")
                    };
                    out.push(format!("{vpid}: [{session}] {cleaned_rest}"));
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }

    (out.join("\n"), selected_vpid, first_vpid)
}

/// Extract raw rewritten page lines (`<vpid>: [<session>] ...`) from a `list_pages` result text.
pub fn extract_page_lines(text: &str, session: &str, offset: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut in_pages = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "## Pages" {
            in_pages = true;
            continue;
        }
        if in_pages && (trimmed.is_empty() || trimmed.starts_with("## ")) {
            in_pages = false;
            continue;
        }
        if in_pages {
            if let Some((id_str, rest)) = trimmed.split_once(": ") {
                if let Ok(local_id) = id_str.parse::<u64>() {
                    let vpid = local_id + offset;
                    let clean = rest.replace(" [selected]", "");
                    out.push((vpid, format!("{vpid}: [{session}] {clean}")));
                }
            }
        }
    }
    out
}

pub fn rewrite_tool_result(
    resp: &mut Value,
    session: &str,
    offset: u64,
    banner: Option<&str>,
) -> (Option<u64>, Option<u64>) {
    let mut sel = None;
    let mut first = None;
    if let Some(items) = resp
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(|c| c.as_array_mut())
    {
        for item in items.iter_mut() {
            if item.get("type").and_then(|t| t.as_str()) == Some("text") {
                if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
                    let (mut rewritten, s, f) = rewrite_pages_text(txt, session, offset, true);
                    if sel.is_none() {
                        sel = s;
                    }
                    if first.is_none() {
                        first = f;
                    }
                    if let Some(b) = banner {
                        rewritten = format!("{b}\n{rewritten}");
                    }
                    item["text"] = Value::String(rewritten);
                    break;
                }
            }
        }
    }
    (sel, first)
}

fn find_first_local_page_id(resp: &Value) -> Option<u64> {
    let items = resp.get("result")?.get("content")?.as_array()?;
    for item in items {
        if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
            let mut in_pages = false;
            for line in txt.lines() {
                let t = line.trim();
                if t == "## Pages" {
                    in_pages = true;
                    continue;
                }
                if in_pages {
                    if let Some((id_str, _)) = t.split_once(": ") {
                        if let Ok(id) = id_str.parse::<u64>() {
                            return Some(id);
                        }
                    }
                }
            }
        }
    }
    None
}

struct MuxState {
    cfg: ClientConfig,
    api_host: String,
    api_port: u16,
    ws_base: String,
    token: String,
    extra_args: Vec<String>,
    routes: RouteConfig,
    routes_fetched: Instant,
    init_params: Value,
    /// Ordered list of sessions so each gets a deterministic `pageId` offset = idx * PAGE_STRIDE.
    session_order: Vec<String>,
    workers: HashMap<String, McpWorker>,
    selected_vpid: Option<u64>,
}

impl MuxState {
    async fn refresh_routes(&mut self, force: bool) {
        if !force && self.routes_fetched.elapsed() < ROUTES_TTL {
            return;
        }
        if let Ok((200, val)) =
            api_get_json(&self.api_host, self.api_port, "/routes", &self.token).await
        {
            if let Ok(rc) = serde_json::from_value::<RouteConfig>(val) {
                self.routes = rc;
                self.routes_fetched = Instant::now();
            }
        }
    }

    fn offset_for(&mut self, session: &str) -> u64 {
        if let Some(idx) = self.session_order.iter().position(|s| s == session) {
            (idx as u64) * PAGE_STRIDE
        } else {
            let idx = self.session_order.len() as u64;
            self.session_order.push(session.to_string());
            idx * PAGE_STRIDE
        }
    }

    fn session_for_vpid(&self, vpid: u64) -> Option<(String, u64, u64)> {
        if vpid == 0 {
            return None;
        }
        let idx = ((vpid - 1) / PAGE_STRIDE) as usize;
        let session = self.session_order.get(idx)?.clone();
        let offset = (idx as u64) * PAGE_STRIDE;
        let local_id = vpid - offset;
        Some((session, offset, local_id))
    }

    async fn ensure_worker(&mut self, session: &str) -> Result<u64> {
        let offset = self.offset_for(session);
        if !self.workers.contains_key(session) {
            eprintln!("[emberbox-mux] spawning worker for session={session} (pageId offset={offset})");
            let w = McpWorker::spawn(
                &self.cfg,
                &self.ws_base,
                &self.token,
                session,
                offset,
                &self.extra_args,
                &self.init_params,
            )
            .await?;
            self.workers.insert(session.to_string(), w);
        }
        Ok(offset)
    }

    async fn shutdown_all(&mut self) {
        for (_, mut w) in self.workers.drain() {
            w.kill().await;
        }
    }

    fn record_mcp_audit(&self, session: &str, action: &str, detail: String) {
        let host = self.api_host.clone();
        let port = self.api_port;
        let tok = self.token.clone();
        let path = format!("/sessions/{session}/audit");
        let payload = json!({
            "source": "mcp",
            "action": action,
            "detail": detail,
        });
        tokio::spawn(async move {
            let _ = api_post_json(&host, port, &path, &tok, &payload).await;
        });
    }

    async fn handle_tools_call(&mut self, params: Value) -> Result<Value> {
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // 1. Unified list_pages across all active workers (or default session if none yet)
        if name == "list_pages" {
            self.refresh_routes(false).await;
            if self.workers.is_empty() {
                let def = self.routes.default_session.clone();
                self.ensure_worker(&def).await?;
            }
            let active_sessions: Vec<String> = self
                .session_order
                .iter()
                .filter(|s| self.workers.contains_key(*s))
                .cloned()
                .collect();

            let mut all_pages: Vec<(u64, String)> = Vec::new();
            for sess in active_sessions {
                let offset = self.offset_for(&sess);
                if let Some(w) = self.workers.get_mut(&sess) {
                    if let Ok(resp) = w
                        .request("tools/call", json!({ "name": "list_pages", "arguments": {} }))
                        .await
                    {
                        if let Some(txt) = resp
                            .get("result")
                            .and_then(|r| r.get("content"))
                            .and_then(|c| c.as_array())
                            .and_then(|a| a.first())
                            .and_then(|i| i.get("text"))
                            .and_then(|t| t.as_str())
                        {
                            all_pages.extend(extract_page_lines(txt, &sess, offset));
                        }
                    }
                }
            }
            if self.selected_vpid.is_none() || !all_pages.iter().any(|(id, _)| Some(*id) == self.selected_vpid) {
                self.selected_vpid = all_pages.first().map(|(id, _)| *id);
            }
            let mut out = String::from("## Pages\n");
            for (vpid, line) in &all_pages {
                out.push_str(line);
                if Some(*vpid) == self.selected_vpid {
                    out.push_str(" [selected]");
                }
                out.push('\n');
            }
            return Ok(json!({
                "result": {
                    "content": [{ "type": "text", "text": out.trim_end() }]
                }
            }));
        }

        // 2. new_page(url) -> automatically route by URL domain!
        if name == "new_page" {
            self.refresh_routes(false).await;
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let (target_sess, matched) = {
                let (s, m) = self.routes.resolve_url(url);
                (s.to_string(), m.map(|x| x.to_string()))
            };
            let offset = self.ensure_worker(&target_sess).await?;
            let w = self.workers.get_mut(&target_sess).unwrap();
            let mut resp = w.request("tools/call", params).await?;
            let banner = matched.as_deref().map(|pat| {
                format!(
                    "[Emberbox auto-routed {url} ({pat}) -> dedicated microVM {target_sess:?}]"
                )
            });
            if let Some(pat) = matched.as_deref() {
                self.record_mcp_audit(
                    &target_sess,
                    "AUTO_ROUTE",
                    format!("new_page {} (matched {pat})", audit::redact_url(url)),
                );
            } else {
                self.record_mcp_audit(&target_sess, "NEW_TAB", audit::redact_url(url));
            }
            let (sel, first) = rewrite_tool_result(&mut resp, &target_sess, offset, banner.as_deref());
            if let Some(v) = sel.or(first) {
                self.selected_vpid = Some(v);
            }
            return Ok(resp);
        }

        // 3. navigate_page(pageId, url) -> if URL matches a different microVM, seamlessly route there!
        if name == "navigate_page" {
            if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
                self.refresh_routes(false).await;
                let (target_sess, matched) = {
                    let (s, m) = self.routes.resolve_url(url);
                    (s.to_string(), m.map(|x| x.to_string()))
                };
                let current_sess = args
                    .get("pageId")
                    .and_then(|v| v.as_u64())
                    .and_then(|vpid| self.session_for_vpid(vpid))
                    .map(|(s, _, _)| s)
                    .unwrap_or_else(|| self.routes.default_session.clone());

                if target_sess != current_sess {
                    let offset = self.ensure_worker(&target_sess).await?;
                    let w = self.workers.get_mut(&target_sess).unwrap();
                    let pages_resp = w
                        .request("tools/call", json!({ "name": "list_pages", "arguments": {} }))
                        .await?;
                    let mut resp = if let Some(local_id) = find_first_local_page_id(&pages_resp) {
                        let mut new_args = args.clone();
                        new_args["pageId"] = json!(local_id);
                        w.request(
                            "tools/call",
                            json!({ "name": "navigate_page", "arguments": new_args }),
                        )
                        .await?
                    } else {
                        w.request(
                            "tools/call",
                            json!({ "name": "new_page", "arguments": { "url": url } }),
                        )
                        .await?
                    };
                    let pat_note = matched
                        .as_deref()
                        .map(|p| format!(" (matched {p})"))
                        .unwrap_or_default();
                    self.record_mcp_audit(
                        &target_sess,
                        "AUTO_ROUTE",
                        format!("navigate_page {}{pat_note}", audit::redact_url(url)),
                    );
                    let banner = format!(
                        "[Emberbox auto-routed {url}{pat_note} -> dedicated microVM {target_sess:?}; use the pageId below for follow-up actions]"
                    );
                    let (sel, first) =
                        rewrite_tool_result(&mut resp, &target_sess, offset, Some(&banner));
                    if let Some(v) = sel.or(first) {
                        self.selected_vpid = Some(v);
                    }
                    return Ok(resp);
                }
            }
        }

        // 4. All other tools -> route by virtual pageId (or currently selected session)
        let (target_sess, offset, forwarded_params) =
            if let Some(vpid) = args.get("pageId").and_then(|v| v.as_u64()) {
                if let Some((sess, off, local_id)) = self.session_for_vpid(vpid) {
                    let mut p2 = params.clone();
                    if let Some(a) = p2.get_mut("arguments").and_then(|v| v.as_object_mut()) {
                        a.insert("pageId".into(), json!(local_id));
                    }
                    (sess, off, p2)
                } else {
                    let def = self.routes.default_session.clone();
                    let off = self.offset_for(&def);
                    (def, off, params)
                }
            } else if let Some(vpid) = self.selected_vpid {
                if let Some((sess, off, _)) = self.session_for_vpid(vpid) {
                    (sess, off, params)
                } else {
                    let def = self.routes.default_session.clone();
                    let off = self.offset_for(&def);
                    (def, off, params)
                }
            } else {
                let def = self.routes.default_session.clone();
                let off = self.offset_for(&def);
                (def, off, params)
            };

        self.ensure_worker(&target_sess).await?;
        if let Some((act, det)) = summarize_mcp_tool(&name, &args) {
            self.record_mcp_audit(&target_sess, act, det);
        }
        let w = self.workers.get_mut(&target_sess).unwrap();
        let mut resp = w.request("tools/call", forwarded_params).await?;
        let (sel, _) = rewrite_tool_result(&mut resp, &target_sess, offset, None);
        if let Some(v) = sel {
            self.selected_vpid = Some(v);
        }
        Ok(resp)
    }
}

fn summarize_mcp_tool(name: &str, args: &Value) -> Option<(&'static str, String)> {
    match name {
        "navigate_page" => {
            let u = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(audit::redact_url)
                .unwrap_or_else(|| {
                    args.get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("navigate")
                        .to_string()
                });
            Some(("NAVIGATE", u))
        }
        "click" => {
            let uid = args.get("uid").and_then(|v| v.as_str()).unwrap_or("?");
            Some(("CLICK", format!("uid={uid}")))
        }
        "fill" | "fill_form" | "type_text" => {
            let uid = args.get("uid").and_then(|v| v.as_str()).unwrap_or("form");
            Some(("TYPE", format!("{name} on {uid} (value redacted)")))
        }
        "take_screenshot" => {
            let target = args
                .get("filePath")
                .and_then(|v| v.as_str())
                .and_then(|p| std::path::Path::new(p).file_name().and_then(|n| n.to_str()))
                .unwrap_or("inline");
            Some(("SCREENSHOT", target.to_string()))
        }
        "take_snapshot" => Some(("SNAPSHOT_DOM", "accessibility tree".to_string())),
        "evaluate_script" => {
            let fn_str = args.get("function").and_then(|v| v.as_str()).unwrap_or("js");
            Some(("EVAL", fn_str.split_whitespace().collect::<Vec<_>>().join(" ")))
        }
        "upload_file" => {
            let f = args
                .get("filePath")
                .and_then(|v| v.as_str())
                .and_then(|p| std::path::Path::new(p).file_name().and_then(|n| n.to_str()))
                .unwrap_or("file");
            Some(("UPLOAD", f.to_string()))
        }
        _ => None,
    }
}

/// Run the auto-routing multi-VM `chrome_devtools` MCP multiplexer over stdio.
pub async fn run_auto_route_cdp_mcp(
    default_override: Option<String>,
    extra_args: Vec<String>,
) -> Result<()> {
    let cfg = load_client_config()?;
    let token = resolve_token(&cfg)?;
    let (scheme, host, port) = parse_host_port(&cfg.url)?;

    let (_tunnel, api_host, api_port, ws_base) = if let Some(jump) = &cfg.ssh_jump {
        let tunnel = SshTunnelGuard::start(jump, &host, port)?;
        let lp = tunnel.local_port;
        eprintln!(
            "[emberbox-mux] auto-route via ssh-jump={jump} -> {}",
            cfg.url
        );
        (
            Some(tunnel),
            "127.0.0.1".to_string(),
            lp,
            format!("ws://127.0.0.1:{lp}"),
        )
    } else {
        let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
        eprintln!("[emberbox-mux] auto-route direct -> {}", cfg.url);
        (
            None,
            host.clone(),
            port,
            format!("{ws_scheme}://{host}:{port}"),
        )
    };

    let mut routes = RouteConfig {
        default_session: default_override.unwrap_or_else(|| cfg.default_session.clone()),
        rules: Vec::new(),
    };
    if let Ok((200, val)) = api_get_json(&api_host, api_port, "/routes", &token).await {
        if let Ok(rc) = serde_json::from_value::<RouteConfig>(val) {
            routes = rc;
        }
    }

    let initial_default = routes.default_session.clone();
    let mut state = MuxState {
        cfg,
        api_host,
        api_port,
        ws_base,
        token,
        extra_args,
        routes,
        routes_fetched: Instant::now(),
        init_params: json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "emberbox-mux", "version": env!("CARGO_PKG_VERSION") }
        }),
        session_order: vec![initial_default],
        workers: HashMap::new(),
        selected_vpid: None,
    };

    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = BufWriter::new(tokio::io::stdout());
    let mut line = String::new();

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    loop {
        line.clear();
        let read_res = {
            #[cfg(unix)]
            {
                tokio::select! {
                    r = stdin.read_line(&mut line) => r?,
                    _ = sigterm.recv() => break,
                    _ = sigint.recv() => break,
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    r = stdin.read_line(&mut line) => r?,
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
        };
        if read_res == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let req_id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications (no id) -> no response expected
        if req_id.is_none() {
            if method == "notifications/initialized" {
                continue;
            }
            for w in state.workers.values_mut() {
                let _ = w.notify(method, msg.get("params").cloned()).await;
            }
            continue;
        }

        let response_body = match method {
            "initialize" => {
                state.init_params = params;
                let def = state.routes.default_session.clone();
                match state.ensure_worker(&def).await {
                    Ok(_) => {
                        let mut r = state.workers.get(&def).unwrap().init_response.clone();
                        r["id"] = req_id.unwrap();
                        r
                    }
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id.unwrap(),
                        "error": { "code": -32603, "message": e.to_string() }
                    }),
                }
            }
            "tools/call" => match state.handle_tools_call(params).await {
                Ok(mut r) => {
                    r["jsonrpc"] = json!("2.0");
                    r["id"] = req_id.unwrap();
                    r
                }
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id.unwrap(),
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Emberbox auto-route error: {e}") }]
                    }
                }),
            },
            _ => {
                let def = state.routes.default_session.clone();
                match state.ensure_worker(&def).await {
                    Ok(_) => {
                        let w = state.workers.get_mut(&def).unwrap();
                        match w.request(method, params).await {
                            Ok(mut r) => {
                                r["id"] = req_id.unwrap();
                                r
                            }
                            Err(e) => json!({
                                "jsonrpc": "2.0",
                                "id": req_id.unwrap(),
                                "error": { "code": -32603, "message": e.to_string() }
                            }),
                        }
                    }
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id.unwrap(),
                        "error": { "code": -32603, "message": e.to_string() }
                    }),
                }
            }
        };

        let mut out_line = serde_json::to_string(&response_body)?;
        out_line.push('\n');
        stdout.write_all(out_line.as_bytes()).await?;
        stdout.flush().await?;
    }

    state.shutdown_all().await;
    drop(_tunnel);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_pages_block_with_offset_and_session_tag() {
        let raw = "Successfully navigated to https://www.linkedin.com.\n## Pages\n1: LinkedIn (https://www.linkedin.com/) [selected]\n2: Jobs (https://www.linkedin.com/jobs/)";
        let (rewritten, sel, first) = rewrite_pages_text(raw, "linkedin", 1000, true);
        assert_eq!(sel, Some(1001));
        assert_eq!(first, Some(1001));
        assert!(rewritten.contains("1001: [linkedin] LinkedIn (https://www.linkedin.com/) [selected]"));
        assert!(rewritten.contains("1002: [linkedin] Jobs (https://www.linkedin.com/jobs/)"));
    }

    #[test]
    fn extracts_page_lines_without_duplicate_selected_marker() {
        let raw = "## Pages\n1: Example (https://example.com/) [selected]\n";
        let lines = extract_page_lines(raw, "antigravity", 0);
        assert_eq!(lines, vec![(1, "1: [antigravity] Example (https://example.com/)".into())]);
    }
}
