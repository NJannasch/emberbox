use crate::config::{validate_name, HostConfig};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_vcpu")]
    pub default_vcpu: u8,
    #[serde(default = "default_mem")]
    pub default_mem_mib: u32,
    #[serde(default = "default_url")]
    pub default_url: String,
    #[serde(default = "default_init")]
    pub init_path: String,
    #[serde(skip)]
    pub rootfs_path: PathBuf,
}

fn default_vcpu() -> u8 {
    2
}
fn default_mem() -> u32 {
    2560
}
fn default_url() -> String {
    "https://example.com".into()
}
fn default_init() -> String {
    "/sbin/fc-init".into()
}

pub fn templates_dir(cfg: &HostConfig) -> PathBuf {
    cfg.base_dir.join("templates")
}

/// Resolve a named template from `<base_dir>/templates/<name>/rootfs.ext4`,
/// falling back to legacy `<base_dir>/base-rootfs.ext4` for `"chrome"`.
pub fn resolve(cfg: &HostConfig, name: &str) -> Result<TemplateSpec> {
    let clean = name.trim().to_lowercase();
    if !validate_name(&clean, 24) {
        bail!("invalid template name {name:?} (lowercase a-z, 0-9, -, _)");
    }

    let tdir = templates_dir(cfg).join(&clean);
    let rootfs = tdir.join("rootfs.ext4");
    if rootfs.exists() {
        let spec_path = tdir.join("template.json");
        let mut spec = if let Ok(raw) = fs::read_to_string(&spec_path) {
            serde_json::from_str::<TemplateSpec>(&raw).unwrap_or_else(|_| fallback_spec(&clean))
        } else {
            fallback_spec(&clean)
        };
        spec.name = clean;
        spec.rootfs_path = rootfs;
        return Ok(spec);
    }

    // Backward-compatible fallback for single base-rootfs.ext4 installations.
    if clean == "chrome" && cfg.base_rootfs().exists() {
        let mut spec = fallback_spec("chrome");
        spec.rootfs_path = cfg.base_rootfs();
        return Ok(spec);
    }

    bail!(
        "template {clean:?} not found (expected {} or run templates/{clean}/build.sh)",
        rootfs.display()
    )
}

fn fallback_spec(name: &str) -> TemplateSpec {
    TemplateSpec {
        name: name.to_string(),
        description: "Ubuntu 24.04 + Google Chrome + Xvfb + noVNC + Playwright MCP".into(),
        default_vcpu: 2,
        default_mem_mib: 2560,
        default_url: "https://example.com".into(),
        init_path: "/sbin/fc-init".into(),
        rootfs_path: PathBuf::new(),
    }
}

pub fn list(cfg: &HostConfig) -> Vec<TemplateSpec> {
    let mut out = Vec::new();
    let mut seen_chrome = false;
    if let Ok(entries) = fs::read_dir(templates_dir(cfg)) {
        for e in entries.flatten() {
            if !e.path().is_dir() {
                continue;
            }
            if let Some(name) = e.file_name().to_str() {
                if let Ok(spec) = resolve(cfg, name) {
                    if spec.name == "chrome" {
                        seen_chrome = true;
                    }
                    out.push(spec);
                }
            }
        }
    }
    if !seen_chrome && cfg.base_rootfs().exists() {
        if let Ok(spec) = resolve(cfg, "chrome") {
            out.push(spec);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_named_template_and_fallback() {
        let tmp = std::env::temp_dir().join("emberbox-tmpl-test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("templates/custom")).unwrap();
        fs::write(tmp.join("templates/custom/rootfs.ext4"), b"").unwrap();
        fs::write(
            tmp.join("templates/custom/template.json"),
            r#"{"name":"custom","description":"Test","default_vcpu":4,"default_mem_mib":1024}"#,
        )
        .unwrap();

        let mut cfg = HostConfig::from_env();
        cfg.base_dir = tmp.clone();

        let spec = resolve(&cfg, "custom").unwrap();
        assert_eq!(spec.default_vcpu, 4);
        assert_eq!(spec.default_mem_mib, 1024);
        assert_eq!(list(&cfg).len(), 1);
        assert!(resolve(&cfg, "missing").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
