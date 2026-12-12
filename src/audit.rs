use crate::config::HostConfig;
use crate::session;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_READ_EVENTS: usize = 200;
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "code",
    "key",
    "api_key",
    "secret",
    "password",
    "passwd",
    "auth",
    "session",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_unix: u64,
    pub session: String,
    pub source: String,
    pub action: String,
    pub detail: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn audit_path(cfg: &HostConfig, name: &str) -> PathBuf {
    session::session_dir(cfg, name).join("audit.jsonl")
}

pub fn append(cfg: &HostConfig, session_name: &str, source: &str, action: &str, detail: &str) {
    let path = audit_path(cfg, session_name);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let entry = AuditEntry {
        ts_unix: now_unix(),
        session: session_name.to_string(),
        source: source.to_string(),
        action: action.to_string(),
        detail: truncate_single_line(detail, 180),
    };
    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn list_recent(cfg: &HostConfig, session_name: &str, limit: usize) -> Vec<AuditEntry> {
    let path = audit_path(cfg, session_name);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let cap = limit.clamp(1, MAX_READ_EVENTS);
    let mut out = Vec::new();
    for line in raw.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(line) {
            out.push(entry);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

pub fn clear(cfg: &HostConfig, session_name: &str) -> Result<()> {
    let path = audit_path(cfg, session_name);
    if path.exists() {
        fs::write(&path, "")?;
    }
    Ok(())
}

pub fn redact_url(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let (q_part, frag) = match query.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query, None),
    };
    let redacted_pairs: Vec<String> = q_part
        .split('&')
        .map(|pair| {
            if let Some((k, _)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if SENSITIVE_QUERY_KEYS.iter().any(|s| kl == *s || kl.ends_with(s)) {
                    return format!("{k}=[REDACTED]");
                }
            }
            pair.to_string()
        })
        .collect();
    let mut out = format!("{base}?{}", redacted_pairs.join("&"));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut t: String = collapsed.chars().take(max_chars.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// Inspect an outgoing CDP JSON-RPC command frame and classify high-signal agent actions
/// while redacting sensitive values (typed text, sensitive URL params).
pub fn classify_cdp_command(frame_text: &str) -> Option<(&'static str, String)> {
    let msg: Value = serde_json::from_str(frame_text).ok()?;
    let method = msg.get("method")?.as_str()?;
    let params = msg.get("params");

    match method {
        "Page.navigate" => {
            let url = params?.get("url")?.as_str()?;
            Some(("NAVIGATE", redact_url(url)))
        }
        "Target.createTarget" => {
            let url = params
                .and_then(|p| p.get("url"))
                .and_then(|u| u.as_str())
                .unwrap_or("about:blank");
            Some(("NEW_TAB", redact_url(url)))
        }
        "Target.closeTarget" => {
            let id = params
                .and_then(|p| p.get("targetId"))
                .and_then(|v| v.as_str())
                .unwrap_or("tab");
            let short = &id[..id.len().min(8)];
            Some(("CLOSE_TAB", format!("target {short}")))
        }
        "Page.captureScreenshot" => Some(("SCREENSHOT", "viewport capture".to_string())),
        "Page.printToPDF" => Some(("PDF", "printToPDF".to_string())),
        "DOM.setFileInputFiles" => {
            let files: Vec<String> = params
                .and_then(|p| p.get("files"))
                .and_then(|f| f.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|p| {
                            std::path::Path::new(p)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(p)
                                .to_string()
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(("UPLOAD", format!("{} file(s): {}", files.len(), files.join(", "))))
        }
        "Input.dispatchMouseEvent" => {
            let ev_type = params?.get("type")?.as_str()?;
            if ev_type != "mousePressed" {
                return None;
            }
            let x = params?.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let y = params?.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let btn = params
                .and_then(|p| p.get("button"))
                .and_then(|v| v.as_str())
                .unwrap_or("left");
            Some(("CLICK", format!("{btn} click at ({x:.0}, {y:.0})")))
        }
        "Input.insertText" => {
            let len = params
                .and_then(|p| p.get("text"))
                .and_then(|v| v.as_str())
                .map(|s| s.chars().count())
                .unwrap_or(0);
            Some(("TYPE", format!("inserted {len} chars (redacted)")))
        }
        "Runtime.evaluate" => {
            let expr = params?.get("expression")?.as_str()?;
            if expr.contains("pptr:") || expr.trim().len() < 4 {
                return None;
            }
            Some(("EVAL", truncate_single_line(expr, 90)))
        }
        "Network.getAllCookies" | "Storage.getCookies" => {
            Some(("COOKIES", method.to_string()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_query_params() {
        let u = "https://example.com/cb?code=secret123&page=2&access_token=abc#frag";
        assert_eq!(
            redact_url(u),
            "https://example.com/cb?code=[REDACTED]&page=2&access_token=[REDACTED]#frag"
        );
    }

    #[test]
    fn classifies_cdp_commands_and_redacts_typing() {
        assert_eq!(
            classify_cdp_command(r#"{"id":1,"method":"Page.navigate","params":{"url":"https://linkedin.com/feed?token=xyz"}}"#),
            Some(("NAVIGATE", "https://linkedin.com/feed?token=[REDACTED]".into()))
        );
        assert_eq!(
            classify_cdp_command(r#"{"id":2,"method":"Input.insertText","params":{"text":"SuperSecretPw"}}"#),
            Some(("TYPE", "inserted 13 chars (redacted)".into()))
        );
        assert_eq!(
            classify_cdp_command(r#"{"id":3,"method":"Input.dispatchMouseEvent","params":{"type":"mousePressed","x":420,"y":180,"button":"left"}}"#),
            Some(("CLICK", "left click at (420, 180)".into()))
        );
        assert_eq!(
            classify_cdp_command(r#"{"id":4,"method":"Input.dispatchMouseEvent","params":{"type":"mouseMoved","x":10,"y":20}}"#),
            None
        );
        assert_eq!(
            classify_cdp_command(r#"{"id":5,"method":"Page.captureScreenshot","params":{}}"#),
            Some(("SCREENSHOT", "viewport capture".into()))
        );
    }
}
