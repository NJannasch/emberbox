use crate::config::HostConfig;
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub ok: bool,
    pub required: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<CheckItem>,
}

fn has_bin(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_doctor(cfg: &HostConfig) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. /dev/kvm
    let kvm = Path::new("/dev/kvm");
    let kvm_ok = kvm.exists() && fs::OpenOptions::new().read(true).write(true).open(kvm).is_ok();
    checks.push(CheckItem {
        name: "/dev/kvm".into(),
        ok: kvm_ok,
        required: true,
        detail: if kvm_ok {
            "KVM device accessible".into()
        } else if kvm.exists() {
            "exists but not rw (run as root or add user to kvm group)".into()
        } else {
            "missing (enable virtualization / nested KVM)".into()
        },
    });

    // 2. Host tools
    for bin in ["nft", "ip", "sysctl", "debugfs", "mount", "umount", "chroot"] {
        let ok = has_bin(bin);
        checks.push(CheckItem {
            name: format!("bin:{bin}"),
            ok,
            required: true,
            detail: if ok {
                "found in PATH".into()
            } else {
                format!("install package providing `{bin}`")
            },
        });
    }

    // 3. Firecracker & base image assets
    for (label, path, req) in [
        ("asset:firecracker", cfg.firecracker_bin(), true),
        ("asset:vmlinux", cfg.kernel_path(), true),
        ("asset:base-rootfs.ext4", cfg.base_rootfs(), true),
    ] {
        let ok = path.exists();
        checks.push(CheckItem {
            name: label.into(),
            ok,
            required: req,
            detail: if ok {
                path.display().to_string()
            } else {
                format!("missing at {} (run scripts/build-base-image.sh)", path.display())
            },
        });
    }

    // 4. IP forwarding (advisory — emberbox enables it automatically on start)
    let fwd = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    checks.push(CheckItem {
        name: "sysctl:ip_forward".into(),
        ok: fwd,
        required: false,
        detail: if fwd {
            "enabled (1)".into()
        } else {
            "currently 0 (will be enabled automatically when starting a session)".into()
        },
    });

    let all_ok = checks.iter().filter(|c| c.required).all(|c| c.ok);
    DoctorReport { ok: all_ok, checks }
}
