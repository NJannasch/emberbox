use crate::config::{validate_name, HostConfig};
use crate::net::run_cmd;
use crate::session;
use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FsEntry {
    pub path: String,
    pub size: u64,
    pub mtime: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsDiffReport {
    pub session: String,
    pub snapshot: String,
    pub base_path: String,
    pub added: Vec<FsEntry>,
    pub modified: Vec<FsEntry>,
    pub removed: Vec<FsEntry>,
}

/// Parse `debugfs -R "ls -l <dir>"` output into a map of relative entry names -> FsEntry.
pub fn parse_debugfs_ls(base_path: &str, raw: &str) -> BTreeMap<String, FsEntry> {
    let mut out = BTreeMap::new();
    let prefix = base_path.trim_end_matches('/');
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // debugfs ls -l format:
        // inode  mode  (links)  uid  gid  size  DD-Mon-YYYY HH:MM  name
        if fields.len() < 9 {
            continue;
        }
        let mode = fields[1];
        // Regular files start with '10' in octal mode (e.g., 100644)
        if !mode.starts_with("10") {
            continue;
        }
        let name = fields[8..].join(" ");
        if name == "." || name == ".." {
            continue;
        }
        let size = fields[5].parse::<u64>().unwrap_or(0);
        let mtime = format!("{} {}", fields[6], fields[7]);
        let full = if prefix.is_empty() {
            format!("/{name}")
        } else {
            format!("{prefix}/{name}")
        };
        out.insert(
            full.clone(),
            FsEntry {
                path: full,
                size,
                mtime,
            },
        );
    }
    out
}

fn list_dir_entries(rootfs: &Path, dir: &str) -> BTreeMap<String, FsEntry> {
    let cmd = format!("ls -l {dir}");
    match run_cmd("debugfs", &["-R", &cmd, &rootfs.to_string_lossy()]) {
        Ok(raw) => parse_debugfs_ls(dir, &raw),
        Err(_) => BTreeMap::new(),
    }
}

pub fn diff_entries(
    before: &BTreeMap<String, FsEntry>,
    after: &BTreeMap<String, FsEntry>,
) -> (Vec<FsEntry>, Vec<FsEntry>, Vec<FsEntry>) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (k, v) in after {
        match before.get(k) {
            None => added.push(v.clone()),
            Some(prev) if prev.size != v.size || prev.mtime != v.mtime => modified.push(v.clone()),
            Some(_) => {}
        }
    }
    for (k, v) in before {
        if !after.contains_key(k) {
            removed.push(v.clone());
        }
    }
    (added, modified, removed)
}

/// Out-of-band, read-only diff of a session's ext4 rootfs against a saved snapshot
/// (defaults to `/home/browser/Downloads`, or any guest directory passed via `guest_path`).
pub fn diff_session(
    cfg: &HostConfig,
    name: &str,
    snap: &str,
    guest_path: &str,
) -> Result<FsDiffReport> {
    if !validate_name(name, 24) {
        bail!("invalid session name {name:?}");
    }
    if !validate_name(snap, 32) {
        bail!("invalid snapshot name {snap:?}");
    }
    let clean_path = if guest_path.trim().is_empty() {
        "/home/browser/Downloads"
    } else {
        guest_path.trim()
    };
    if !clean_path.starts_with('/') || clean_path.contains("..") {
        bail!("guest_path must be an absolute path without '..'");
    }

    let sdir = session::session_dir(cfg, name);
    let cur_rootfs = sdir.join("rootfs.ext4");
    let snap_rootfs = sdir.join("snapshots").join(snap).join("rootfs.ext4");
    if !cur_rootfs.exists() {
        bail!("session {name:?} rootfs not found");
    }
    if !snap_rootfs.exists() {
        bail!("snapshot {snap:?} rootfs not found for session {name:?}");
    }

    let before = list_dir_entries(&snap_rootfs, clean_path);
    let after = list_dir_entries(&cur_rootfs, clean_path);
    let (added, modified, removed) = diff_entries(&before, &after);

    Ok(FsDiffReport {
        session: name.to_string(),
        snapshot: snap.to_string(),
        base_path: clean_path.to_string(),
        added,
        modified,
        removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_diffs_debugfs_output() {
        let before_raw = "\
 1234  40755 (2)   1000   1000    4096  5-Dec-2026 12:00 .\n\
 1235 100644 (1)   1000   1000     120  5-Dec-2026 12:00 keep.txt\n\
 1236 100644 (1)   1000   1000     500  5-Dec-2026 12:00 old.pdf\n";
        let after_raw = "\
 1234  40755 (2)   1000   1000    4096  5-Dec-2026 12:05 .\n\
 1235 100644 (1)   1000   1000     240  5-Dec-2026 12:05 keep.txt\n\
 1237 100644 (1)   1000   1000    4096  5-Dec-2026 12:06 invoice.pdf\n";

        let b = parse_debugfs_ls("/home/browser/Downloads", before_raw);
        let a = parse_debugfs_ls("/home/browser/Downloads", after_raw);
        let (added, modified, removed) = diff_entries(&b, &a);
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].path, "/home/browser/Downloads/invoice.pdf");
        assert_eq!(modified.len(), 1);
        assert_eq!(modified[0].path, "/home/browser/Downloads/keep.txt");
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].path, "/home/browser/Downloads/old.pdf");
    }
}
