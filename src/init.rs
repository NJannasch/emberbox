use crate::config::HostConfig;
use crate::doctor;
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

const CHROME_BUILD_SH: &str = include_str!("../templates/chrome/build.sh");
const CHROME_TEMPLATE_JSON: &str = include_str!("../templates/chrome/template.json");
const SERVICE_API: &str = include_str!("../deploy/emberbox-api.service");
const SERVICE_SESSION: &str = include_str!("../deploy/emberbox@.service");

const FIRECRACKER_VERSION: &str = "v1.11.0";
const KERNEL_URL: &str =
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.11/x86_64/vmlinux-6.1.102";

#[allow(clippy::too_many_arguments)]
pub fn run_init(
    yes: bool,
    base_dir_override: Option<String>,
    tz_override: Option<String>,
    locale_override: Option<String>,
    allowed_clients_override: Option<String>,
    idle_freeze_override: Option<u64>,
    skip_rootfs: bool,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            yes,
            base_dir_override,
            tz_override,
            locale_override,
            allowed_clients_override,
            idle_freeze_override,
            skip_rootfs,
        );
        bail!("`emberbox init` sets up a Linux KVM host. On macOS/Windows, use `emberbox login` and `emberbox install-mcp`.");
    }

    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            bail!("Run as root: sudo emberbox init");
        }
        if !Path::new("/dev/kvm").exists() {
            bail!("/dev/kvm not found — enable KVM / nested virtualization on this host first.");
        }

        println!("\n🔥 Emberbox Interactive Host Setup\n");

        let default_base = base_dir_override
            .unwrap_or_else(|| "/opt/firecracker-browser".to_string());
        let base_dir = if yes {
            default_base
        } else {
            prompt("Data directory", &default_base)?
        };

        let host_ip = detect_host_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        let host_ip = if yes {
            host_ip
        } else {
            prompt("Host LAN IP (for Web UI, API & noVNC)", &host_ip)?
        };

        let lan_iface = detect_default_iface().unwrap_or_else(|| "eth0".to_string());
        let default_clients = allowed_clients_override.unwrap_or_else(|| {
            let mut list = vec![host_ip.clone()];
            if let Ok(ssh_client) = std::env::var("SSH_CLIENT") {
                if let Some(ip) = ssh_client.split_whitespace().next() {
                    if !ip.is_empty() && !list.contains(&ip.to_string()) {
                        list.push(ip.to_string());
                    }
                }
            }
            list.join(",")
        });
        let allowed_clients = if yes {
            default_clients
        } else {
            prompt(
                "Allowed client IPs/CIDRs for :18085 & CDP (comma-separated)",
                &default_clients,
            )?
        };

        let default_tz = tz_override.unwrap_or_else(detect_timezone);
        let tz = if yes {
            default_tz
        } else {
            prompt("Guest Chrome timezone", &default_tz)?
        };

        let default_locale = locale_override.unwrap_or_else(|| "en_US.UTF-8".to_string());
        let locale = if yes {
            default_locale
        } else {
            prompt("Guest Chrome locale", &default_locale)?
        };

        let default_idle = idle_freeze_override.unwrap_or(15).to_string();
        let idle_freeze: u64 = if yes {
            default_idle.parse().unwrap_or(15)
        } else {
            prompt("Auto-idle freeze timeout in minutes (0 = off)", &default_idle)?
                .parse()
                .unwrap_or(15)
        };

        // 1. Ensure minimal host packages (Debian/Ubuntu/Proxmox)
        println!("\n==> 1/5 Checking host prerequisites (nftables, iproute2, e2fsprogs, curl)...");
        ensure_host_packages()?;

        // 2. Ensure Firecracker binary + vmlinux kernel
        fs::create_dir_all(&base_dir)?;
        println!("==> 2/5 Ensuring Firecracker {FIRECRACKER_VERSION} and Linux 6.1 kernel...");
        ensure_firecracker_assets(Path::new(&base_dir))?;

        // 3. Build Chrome rootfs template if missing
        let tmpl_img = Path::new(&base_dir).join("templates/chrome/rootfs.ext4");
        let legacy_img = Path::new(&base_dir).join("base-rootfs.ext4");
        if !skip_rootfs && !tmpl_img.exists() && !legacy_img.exists() {
            let do_build = if yes {
                true
            } else {
                prompt_yes_no("Build default Ubuntu 24.04 + Chrome + uBO Lite template now (~3-5 min)?", true)?
            };
            if do_build {
                println!("==> 3/5 Building default 'chrome' Firecracker template...");
                build_embedded_chrome_template(Path::new(&base_dir), &tz, &locale)?;
            } else {
                println!("==> 3/5 Skipped Chrome rootfs build.");
            }
        } else {
            println!("==> 3/5 Chrome rootfs already present (skipping rebuild).");
        }

        // 4. Write /etc/emberbox.env + systemd units
        println!("==> 4/5 Writing /etc/emberbox.env and systemd units...");
        let env_path = Path::new("/etc/emberbox.env");
        let token = read_existing_token(env_path).unwrap_or_else(generate_hex_token);
        let env_body = format!(
            "EMBERBOX_DIR={base_dir}\n\
             EMBERBOX_HOST_LAN_IP={host_ip}\n\
             EMBERBOX_LAN_CIDR=192.168.0.0/16\n\
             EMBERBOX_PROXY_HOST_IP={host_ip}\n\
             EMBERBOX_ALLOWED_CLIENT_IPS={allowed_clients}\n\
             EMBERBOX_LAN_IF={lan_iface}\n\
             EMBERBOX_BUILTIN_PROXY=true\n\
             EMBERBOX_API_PORT=18085\n\
             EMBERBOX_IDLE_FREEZE_MIN={idle_freeze}\n\
             EMBERBOX_API_TOKEN={token}\n"
        );
        fs::write(env_path, env_body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(env_path, fs::Permissions::from_mode(0o600))?;
        }

        fs::write("/etc/systemd/system/emberbox-api.service", SERVICE_API)?;
        fs::write("/etc/systemd/system/emberbox@.service", SERVICE_SESSION)?;
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let _ = Command::new("systemctl")
            .args(["enable", "--now", "emberbox-api.service"])
            .status();

        // 5. Preflight doctor
        println!("==> 5/5 Running emberbox doctor:\n");
        let mut cfg = HostConfig::from_env();
        cfg.base_dir = base_dir.into();
        let report = doctor::run_doctor(&cfg);
        for c in &report.checks {
            let mark = if c.ok {
                "OK  "
            } else if c.required {
                "FAIL"
            } else {
                "WARN"
            };
            println!("  [{mark}] {:24} {}", c.name, c.detail);
        }

        println!("\n✅ Emberbox is ready!");
        println!("  Web UI:     http://{host_ip}:18085/");
        println!("  Token file: /etc/emberbox.env (EMBERBOX_API_TOKEN)");
        println!("\nConnect your laptop / coding agent in 2 commands:");
        println!("  emberbox login --url http://{host_ip}:18085 --token <EMBERBOX_API_TOKEN>");
        println!("  emberbox install-mcp antigravity --auto-route   # or: claude-code | cursor | codex | opencode");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn prompt(label: &str, default: &str) -> Result<String> {
    print!("  {label} [{default}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

#[cfg(target_os = "linux")]
fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    print!("  {label} [{hint}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let t = line.trim().to_ascii_lowercase();
    if t.is_empty() {
        Ok(default_yes)
    } else {
        Ok(matches!(t.as_str(), "y" | "yes"))
    }
}

#[cfg(target_os = "linux")]
fn detect_host_ip() -> Option<String> {
    let out = Command::new("hostname").arg("-I").output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(|s| s.to_string())
}

#[cfg(target_os = "linux")]
fn detect_default_iface() -> Option<String> {
    let out = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let words: Vec<&str> = text.split_whitespace().collect();
    words
        .windows(2)
        .find(|w| w[0] == "dev")
        .map(|w| w[1].to_string())
}

#[cfg(target_os = "linux")]
fn detect_timezone() -> String {
    fs::read_to_string("/etc/timezone")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UTC".to_string())
}

#[cfg(target_os = "linux")]
fn read_existing_token(env_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(env_path).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("EMBERBOX_API_TOKEN=") {
            let tok = rest.trim().trim_matches('"').trim_matches('\'');
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn generate_hex_token() -> String {
    if let Ok(out) = Command::new("openssl").args(["rand", "-hex", "24"]).output() {
        if out.status.success() {
            let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !t.is_empty() {
                return t;
            }
        }
    }
    // Fallback to /dev/urandom
    if let Ok(bytes) = fs::read("/dev/urandom") {
        return bytes.iter().take(24).map(|b| format!("{b:02x}")).collect();
    }
    "change-me-emberbox-token".to_string()
}

#[cfg(target_os = "linux")]
fn ensure_host_packages() -> Result<()> {
    let required = ["nft", "ip", "debugfs", "curl", "tar"];
    let missing = required.iter().any(|bin| {
        Command::new("which")
            .arg(bin)
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
    });
    if !missing {
        return Ok(());
    }
    if Command::new("which")
        .arg("apt-get")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let st = Command::new("apt-get").args(["update", "-qq"]).status()?;
        if !st.success() {
            bail!("apt-get update failed");
        }
        let st = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args([
                "install",
                "-y",
                "-qq",
                "nftables",
                "iproute2",
                "e2fsprogs",
                "curl",
                "ca-certificates",
                "openssl",
            ])
            .status()?;
        if !st.success() {
            bail!("apt-get install prerequisites failed");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_firecracker_assets(base_dir: &Path) -> Result<()> {
    let fc_bin = base_dir.join("firecracker");
    if !fc_bin.exists() {
        let url = format!(
            "https://github.com/firecracker-microvm/firecracker/releases/download/{FIRECRACKER_VERSION}/firecracker-{FIRECRACKER_VERSION}-x86_64.tgz"
        );
        let tmp = base_dir.join(".fc-download");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        let tgz = tmp.join("fc.tgz");
        let st = Command::new("curl")
            .args(["-fsSL", &url, "-o", &tgz.to_string_lossy()])
            .status()
            .context("download firecracker")?;
        if !st.success() {
            bail!("failed to download Firecracker from {url}");
        }
        let st = Command::new("tar")
            .args(["-xzf", &tgz.to_string_lossy(), "-C", &tmp.to_string_lossy()])
            .status()?;
        if !st.success() {
            bail!("failed to extract Firecracker archive");
        }
        let extracted = tmp.join(format!(
            "release-{FIRECRACKER_VERSION}-x86_64/firecracker-{FIRECRACKER_VERSION}-x86_64"
        ));
        fs::copy(&extracted, &fc_bin)
            .with_context(|| format!("copy {} to {}", extracted.display(), fc_bin.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fc_bin, fs::Permissions::from_mode(0o755))?;
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    let kernel = base_dir.join("vmlinux");
    if !kernel.exists() {
        let st = Command::new("curl")
            .args(["-fsSL", KERNEL_URL, "-o", &kernel.to_string_lossy()])
            .status()
            .context("download vmlinux kernel")?;
        if !st.success() {
            bail!("failed to download vmlinux from {KERNEL_URL}");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_embedded_chrome_template(base_dir: &Path, tz: &str, locale: &str) -> Result<()> {
    let tmp = base_dir.join(".template-build");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let script = tmp.join("build.sh");
    fs::write(&script, CHROME_BUILD_SH)?;
    fs::write(tmp.join("template.json"), CHROME_TEMPLATE_JSON)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    }
    let st = Command::new("bash")
        .arg(&script)
        .env("EMBERBOX_DIR", base_dir)
        .env("EMBERBOX_GUEST_TZ", tz)
        .env("EMBERBOX_GUEST_LOCALE", locale)
        .status()
        .context("run embedded templates/chrome/build.sh")?;
    let _ = fs::remove_dir_all(&tmp);
    if !st.success() {
        bail!("Chrome template build failed (exit {st})");
    }
    Ok(())
}
