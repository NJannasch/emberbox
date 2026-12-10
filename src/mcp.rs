use crate::config::HostConfig;
use crate::diff;
use crate::proxy::SessionProxy;
use crate::session;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

/// Handle a single MCP JSON-RPC 2.0 request (used by both `emberbox mcp` stdio
/// and `POST /mcp` Streamable HTTP inside `emberbox serve`).
pub fn handle_jsonrpc<F>(cfg: &HostConfig, lookup_proxy: F, req: &Value) -> Option<Value>
where
    F: Fn(&str) -> Option<SessionProxy>,
{
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" || id.is_none() {
        return None;
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "emberbox",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "tools/list" => Ok(json!({ "tools": tool_schemas() })),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(cfg, &lookup_proxy, name, &args) {
                Ok(text) => Ok(json!({
                    "content": [{ "type": "text", "text": text }]
                })),
                Err(e) => Ok(json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": format!("Error: {e}") }]
                })),
            }
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };

    match result {
        Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        })),
    }
}

pub fn tool_schemas() -> Value {
    json!([
        {
            "name": "emberbox_list_sessions",
            "description": "List all Emberbox Firecracker browser sessions with running state, RSS, TAP traffic, noVNC/MCP URLs, and snapshots.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "emberbox_inspect_session",
            "description": "Inspect one Firecracker browser session (PID, RSS, TAP bytes, endpoints, snapshots).",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "emberbox_create_session",
            "description": "Create and optionally start a new isolated Firecracker Chrome session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "start_url": { "type": "string" },
                    "allowlist": { "type": "string", "description": "Newline-separated domains or *.wildcards" },
                    "auto_start": { "type": "boolean" }
                },
                "required": ["name"]
            }
        },
        {
            "name": "emberbox_start_session",
            "description": "Start a stopped Firecracker browser session.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "emberbox_stop_session",
            "description": "Stop a running Firecracker browser session.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "emberbox_snapshot_session",
            "description": "Capture a full memory + disk snapshot of a running Firecracker browser session (can optionally stay paused).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "snap": { "type": "string" },
                    "stay_paused": { "type": "boolean" }
                },
                "required": ["name", "snap"]
            }
        },
        {
            "name": "emberbox_restore_session",
            "description": "Restore a saved memory + disk snapshot in ~5 ms.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "snap": { "type": "string" }
                },
                "required": ["name", "snap"]
            }
        },
        {
            "name": "emberbox_diff_session",
            "description": "Out-of-band host-side diff of files added/modified/removed in a session vs. a snapshot (default: /home/browser/Downloads).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "snap": { "type": "string" },
                    "guest_path": { "type": "string" }
                },
                "required": ["name", "snap"]
            }
        },
        {
            "name": "emberbox_list_domain_requests",
            "description": "List pending Freeze-on-Ask domain approval requests and recently blocked domains for a browser session.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "emberbox_resolve_domain_request",
            "description": "Approve or deny a pending Freeze-on-Ask domain request (allow_once, allow_always, or deny).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "id": { "type": "string" },
                    "action": { "type": "string", "enum": ["allow_once", "allow_always", "deny"] },
                    "rule": { "type": "string", "description": "Optional wildcard rule for allow_always, e.g. *.example.com" }
                },
                "required": ["name", "id", "action"]
            }
        },
        {
            "name": "emberbox_update_allowlist",
            "description": "Replace a session's live-reloading domain allowlist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "allowlist": { "type": "string" }
                },
                "required": ["name", "allowlist"]
            }
        }
    ])
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing required argument `{key}`"))
}

fn call_tool<F>(cfg: &HostConfig, lookup_proxy: &F, tool: &str, args: &Value) -> Result<String>
where
    F: Fn(&str) -> Option<SessionProxy>,
{
    match tool {
        "emberbox_list_sessions" => Ok(serde_json::to_string_pretty(&session::list(cfg))?),
        "emberbox_inspect_session" => {
            let name = req_str(args, "name")?;
            Ok(serde_json::to_string_pretty(&session::inspect(cfg, name)?)?)
        }
        "emberbox_create_session" => {
            let name = req_str(args, "name")?;
            let tmpl = args
                .get("template")
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            let url = args.get("start_url").and_then(|v| v.as_str());
            let auto_start = args
                .get("auto_start")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            session::create(cfg, name, tmpl, None, None, None, url)?;
            if let Some(al) = args.get("allowlist").and_then(|v| v.as_str()) {
                if let Some(p) = lookup_proxy(name) {
                    p.write_allowlist(al)?;
                }
            }
            if auto_start {
                session::start(cfg, name)?;
            }
            Ok(serde_json::to_string_pretty(&session::inspect(cfg, name)?)?)
        }
        "emberbox_start_session" => session::start(cfg, req_str(args, "name")?),
        "emberbox_stop_session" => session::stop(cfg, req_str(args, "name")?),
        "emberbox_snapshot_session" => {
            let name = req_str(args, "name")?;
            let snap = req_str(args, "snap")?;
            let stay_paused = args
                .get("stay_paused")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            session::snapshot(cfg, name, snap, stay_paused)
        }
        "emberbox_restore_session" => {
            let name = req_str(args, "name")?;
            let snap = req_str(args, "snap")?;
            session::restore(cfg, name, snap)
        }
        "emberbox_diff_session" => {
            let name = req_str(args, "name")?;
            let snap = req_str(args, "snap")?;
            let guest_path = args
                .get("guest_path")
                .and_then(|v| v.as_str())
                .unwrap_or("/home/browser/Downloads");
            Ok(serde_json::to_string_pretty(&diff::diff_session(
                cfg, name, snap, guest_path,
            )?)?)
        }
        "emberbox_list_domain_requests" => {
            let name = req_str(args, "name")?;
            let p = lookup_proxy(name)
                .ok_or_else(|| anyhow::anyhow!("no active proxy for session {name:?}"))?;
            Ok(serde_json::to_string_pretty(&json!({
                "session": name,
                "proxy_mode": p.mode().as_str(),
                "ask_mode": p.ask_mode(),
                "pending": p.pending_requests(),
                "recent_blocked": p.recent_blocked(),
                "recent_audited": p.recent_audited(),
            }))?)
        }
        "emberbox_resolve_domain_request" => {
            let name = req_str(args, "name")?;
            let id = req_str(args, "id")?;
            let action = req_str(args, "action")?;
            let rule = args.get("rule").and_then(|v| v.as_str());
            let p = lookup_proxy(name)
                .ok_or_else(|| anyhow::anyhow!("no active proxy for session {name:?}"))?;
            let resolved = p.resolve_request(id, action, rule)?;
            Ok(serde_json::to_string_pretty(&resolved)?)
        }
        "emberbox_update_allowlist" => {
            let name = req_str(args, "name")?;
            let allowlist = req_str(args, "allowlist")?;
            let p = lookup_proxy(name)
                .ok_or_else(|| anyhow::anyhow!("no active proxy for session {name:?}"))?;
            p.write_allowlist(allowlist)?;
            Ok(format!("Updated allowlist for session {name}"))
        }
        other => anyhow::bail!("unknown tool {other:?}"),
    }
}

/// Run the Control-Plane MCP server over stdio (for Claude Code, Cursor, Codex, etc.).
pub fn run_stdio(cfg: &HostConfig) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let lookup = |name: &str| {
            let p = session::session_dir(cfg, name).join("allowlist.txt");
            Some(SessionProxy::new(name.to_string(), p))
        };
        if let Some(resp) = handle_jsonrpc(cfg, lookup, &req) {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_tools_list() {
        let cfg = HostConfig::from_env();
        let init = handle_jsonrpc(&cfg, |_| None, &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}))
            .expect("response");
        assert_eq!(init["result"]["serverInfo"]["name"], "emberbox");

        let list = handle_jsonrpc(&cfg, |_| None, &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .expect("response");
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
    }
}
