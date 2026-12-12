use crate::config::{validate_name, HostConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRule {
    /// Domain pattern: exact host (`linkedin.com`) or wildcard (`*.linkedin.com`).
    pub pattern: String,
    /// Target Emberbox session name (e.g. `linkedin`).
    pub session: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteConfig {
    #[serde(default = "default_route_session")]
    pub default_session: String,
    #[serde(default)]
    pub rules: Vec<RouteRule>,
}

fn default_route_session() -> String {
    "antigravity".to_string()
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            default_session: default_route_session(),
            rules: Vec::new(),
        }
    }
}

pub fn routes_path(cfg: &HostConfig) -> PathBuf {
    cfg.base_dir.join("routes.json")
}

pub fn load_routes(cfg: &HostConfig) -> RouteConfig {
    let p = routes_path(cfg);
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_routes(cfg: &HostConfig, rc: &RouteConfig) -> Result<RouteConfig> {
    let clean = sanitize_routes(rc)?;
    let p = routes_path(cfg);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&p, serde_json::to_string_pretty(&clean)? + "\n")
        .with_context(|| format!("write routes to {}", p.display()))?;
    Ok(clean)
}

pub fn sanitize_routes(rc: &RouteConfig) -> Result<RouteConfig> {
    let default_session = rc.default_session.trim().to_lowercase();
    if !validate_name(&default_session, 24) {
        bail!("invalid default_session {default_session:?}");
    }
    let mut rules = Vec::new();
    for r in &rc.rules {
        let pat = r.pattern.trim().to_lowercase();
        let sess = r.session.trim().to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if !validate_name(&sess, 24) {
            bail!("invalid route target session {sess:?} for pattern {pat:?}");
        }
        let rule = RouteRule {
            pattern: pat,
            session: sess,
        };
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    Ok(RouteConfig {
        default_session,
        rules,
    })
}

/// Extract normalized lowercase hostname from an HTTP(S) URL or bare host string.
pub fn extract_host(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((scheme, rest)) => {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
            rest
        }
        None => trimmed,
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    // Strip optional userinfo@
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Match a normalized hostname against a pattern (`example.com` or `*.example.com`).
/// Note: `*.linkedin.com` matches both `www.linkedin.com` and apex `linkedin.com`
/// so users don't have to enter two rules for every site.
pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(base) = p.strip_prefix("*.") {
        h == base || h.ends_with(&format!(".{base}"))
    } else {
        h == p
    }
}

impl RouteConfig {
    /// Resolve which Emberbox session owns a URL. Returns `(session, matched_pattern)`.
    pub fn resolve_url(&self, url: &str) -> (&str, Option<&str>) {
        if let Some(host) = extract_host(url) {
            for r in &self.rules {
                if domain_matches(&host, &r.pattern) {
                    return (&r.session, Some(&r.pattern));
                }
            }
        }
        (&self.default_session, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_domains_and_extracts_hosts() {
        assert_eq!(
            extract_host("https://www.LinkedIn.com:443/feed/?trk=1"),
            Some("www.linkedin.com".into())
        );
        assert_eq!(extract_host("chrome://settings"), None);
        assert!(domain_matches("www.linkedin.com", "*.linkedin.com"));
        assert!(domain_matches("linkedin.com", "*.linkedin.com"));
        assert!(!domain_matches("notlinkedin.com", "*.linkedin.com"));
        assert!(domain_matches("github.com", "github.com"));
        assert!(!domain_matches("gist.github.com", "github.com"));
    }

    #[test]
    fn resolves_routes_with_default_fallback() {
        let rc = RouteConfig {
            default_session: "antigravity".into(),
            rules: vec![
                RouteRule {
                    pattern: "*.linkedin.com".into(),
                    session: "linkedin".into(),
                },
                RouteRule {
                    pattern: "github.com".into(),
                    session: "work".into(),
                },
            ],
        };
        assert_eq!(
            rc.resolve_url("https://www.linkedin.com/messaging/"),
            ("linkedin", Some("*.linkedin.com"))
        );
        assert_eq!(
            rc.resolve_url("https://linkedin.com/"),
            ("linkedin", Some("*.linkedin.com"))
        );
        assert_eq!(
            rc.resolve_url("https://github.com/NJannasch/emberbox"),
            ("work", Some("github.com"))
        );
        assert_eq!(
            rc.resolve_url("https://example.com"),
            ("antigravity", None)
        );
    }
}
