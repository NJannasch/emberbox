use crate::config::{validate_name, HostConfig};
use crate::fc_api;
use crate::net::{delete_tap, ensure_tap, run_cmd, sync_nftables};
use crate::template;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    pub name: String,
    pub slot: u16,
    pub tap: String,
    pub host_ip: String,
    pub guest_ip: String,
    pub guest_mac: String,
    pub proxy_port: u16,
    pub novnc_port: u16,
    pub mcp_port: u16,
    #[serde(default)]
    pub cdp_port: u16,
    pub vcpu: u8,
    pub mem_mib: u32,
    pub start_url: String,
    #[serde(default = "default_template_name")]
    pub template: String,
    #[serde(default)]
    pub pid: i32,
    #[serde(default)]
    pub bridge_pids: Vec<i32>,
}

fn default_template_name() -> String {
    "chrome".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionInspect {
    pub name: String,
    pub slot: u16,
    pub state: String,
    pub running: bool,
    pub pid: i32,
    pub host_rss_mib: f64,
    pub tap: String,
    pub tap_rx_bytes: u64,
    pub tap_tx_bytes: u64,
    pub novnc: String,
    pub mcp: String,
    pub cdp: String,
    pub proxy: String,
    pub snapshots: Vec<String>,
}

impl SessionMeta {
    pub fn new_for_slot(
        cfg: &HostConfig,
        name: &str,
        slot: u16,
        vcpu: u8,
        mem_mib: u32,
        start_url: &str,
    ) -> Self {
        let host_octet = 4 * slot + 1;
        let guest_octet = 4 * slot + 2;
        Self {
            name: name.to_string(),
            slot,
            tap: format!("fc-br{slot}"),
            host_ip: format!("172.16.10.{host_octet}"),
            guest_ip: format!("172.16.10.{guest_octet}"),
            guest_mac: format!("06:00:ac:10:0a:{:02x}", slot + 2),
            proxy_port: cfg.base_proxy_port + slot,
            novnc_port: cfg.base_novnc_port + slot,
            mcp_port: cfg.base_mcp_port + slot,
            cdp_port: cfg.base_cdp_port + slot,
            vcpu,
            mem_mib,
            start_url: start_url.to_string(),
            template: "chrome".to_string(),
            pid: 0,
            bridge_pids: Vec::new(),
        }
    }

    pub fn effective_cdp_port(&self, cfg: &HostConfig) -> u16 {
        if self.cdp_port != 0 {
            self.cdp_port
        } else {
            cfg.base_cdp_port + self.slot
        }
    }
}

pub fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let cmdline = match fs::read_to_string(format!("/proc/{pid}/cmdline")) {
        Ok(s) => s,
        Err(_) => return false,
    };
    cmdline.contains("firecracker")
}

fn kill_pid(pid: i32, sig: &str) {
    if pid > 0 {
        let _ = Command::new("kill")
            .args([sig, &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn session_dir(cfg: &HostConfig, name: &str) -> PathBuf {
    cfg.sessions_dir().join(name)
}

pub fn load_meta(cfg: &HostConfig, name: &str) -> Result<SessionMeta> {
    if !validate_name(name, 24) {
        bail!("invalid session name {name:?} (use lowercase a-z, 0-9, -, _)");
    }
    let p = session_dir(cfg, name).join("meta.json");
    let raw = fs::read_to_string(&p)
        .with_context(|| format!("session {name:?} does not exist (expected {})", p.display()))?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_meta(cfg: &HostConfig, meta: &SessionMeta) -> Result<()> {
    let p = session_dir(cfg, &meta.name).join("meta.json");
    fs::write(&p, serde_json::to_string_pretty(meta)? + "\n")?;
    Ok(())
}

pub fn all_sessions(cfg: &HostConfig) -> Vec<SessionMeta> {
    let dir = cfg.sessions_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let mpath = entry.path().join("meta.json");
        if let Ok(raw) = fs::read_to_string(&mpath) {
            if let Ok(meta) = serde_json::from_str::<SessionMeta>(&raw) {
                out.push(meta);
            }
        }
    }
    out.sort_by_key(|m| m.slot);
    out
}

fn active_sessions(cfg: &HostConfig) -> Vec<SessionMeta> {
    all_sessions(cfg)
        .into_iter()
        .filter(|m| pid_alive(m.pid))
        .collect()
}

pub fn sync_firewall(cfg: &HostConfig) -> Result<()> {
    sync_nftables(cfg, &active_sessions(cfg))
}

fn stop_bridges(cfg: &HostConfig, meta: &mut SessionMeta) -> Result<()> {
    for bp in &meta.bridge_pids {
        kill_pid(*bp, "-TERM");
    }
    meta.bridge_pids.clear();
    save_meta(cfg, meta)
}

fn start_bridges(cfg: &HostConfig, meta: &mut SessionMeta) -> Result<()> {
    stop_bridges(cfg, meta)?;
    let exe = std::env::current_exe().context("resolve current fc-browser binary path")?;
    let mut pids = Vec::new();
    let allowed = cfg.allowed_clients_csv();
    let rules = [
        (meta.novnc_port, 6080u16, cfg.lan_cidr.clone()),
        (meta.mcp_port, 8931u16, allowed.clone()),
        (meta.effective_cdp_port(cfg), 9222u16, allowed),
    ];
    for (host_port, guest_port, cidr) in rules {
        let listen = format!("{}:{}", cfg.host_lan_ip, host_port);
        let target = format!("{}:{}", meta.guest_ip, guest_port);
        let mut cmd = Command::new(&exe);
        cmd.args(["bridge", &listen, &target, &cidr])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                // Start in its own session so stopping parent doesn't SIGHUP bridge.
                libc_setsid();
                Ok(())
            });
        }
        let child = cmd.spawn().with_context(|| format!("spawn bridge {listen} -> {target}"))?;
        pids.push(child.id() as i32);
    }
    meta.bridge_pids = pids;
    save_meta(cfg, meta)
}

#[cfg(unix)]
fn libc_setsid() {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe {
        setsid();
    }
}

fn spawn_firecracker(cfg: &HostConfig, sock: &Path, log_file: File) -> Result<i32> {
    let mut cmd = Command::new(cfg.firecracker_bin());
    cmd.args(["--api-sock", &sock.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file.try_clone()?))
        .stderr(Stdio::from(log_file));
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            libc_setsid();
            Ok(())
        });
    }
    let child = cmd.spawn().context("spawn firecracker")?;
    Ok(child.id() as i32)
}

fn wait_for_socket(sock: &Path, timeout_ms: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if sock.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(15));
    }
    bail!("Firecracker API socket {} did not appear", sock.display())
}

pub fn create(
    cfg: &HostConfig,
    name: &str,
    template_name: &str,
    slot_opt: Option<u16>,
    vcpu: Option<u8>,
    mem_mib: Option<u32>,
    start_url: Option<&str>,
) -> Result<SessionMeta> {
    if !validate_name(name, 24) {
        bail!("invalid session name {name:?} (lowercase a-z, 0-9, -, _)");
    }
    let sdir = session_dir(cfg, name);
    if sdir.exists() {
        bail!("session {name:?} already exists");
    }
    let tmpl = template::resolve(cfg, template_name)?;
    let used: HashSet<u16> = all_sessions(cfg).into_iter().map(|m| m.slot).collect();
    let slot = match slot_opt {
        Some(s) => {
            if used.contains(&s) {
                bail!("slot {s} is already in use");
            }
            s
        }
        None => (0u16..60)
            .find(|s| !used.contains(s))
            .context("no free session slots available")?,
    };

    fs::create_dir_all(sdir.join("snapshots"))?;
    let rootfs = sdir.join("rootfs.ext4");
    run_cmd(
        "cp",
        &[
            "--sparse=always",
            "--reflink=auto",
            &tmpl.rootfs_path.to_string_lossy(),
            &rootfs.to_string_lossy(),
        ],
    )?;

    let mut meta = SessionMeta::new_for_slot(
        cfg,
        name,
        slot,
        vcpu.unwrap_or(tmpl.default_vcpu),
        mem_mib.unwrap_or(tmpl.default_mem_mib),
        start_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&tmpl.default_url),
    );
    meta.template = tmpl.name;
    save_meta(cfg, &meta)?;
    Ok(meta)
}

pub fn start(cfg: &HostConfig, name: &str) -> Result<String> {
    let mut meta = load_meta(cfg, name)?;
    if pid_alive(meta.pid) {
        return Ok(format!(
            "ALREADY_RUNNING session={} pid={}",
            meta.name, meta.pid
        ));
    }

    let sdir = session_dir(cfg, &meta.name);
    let sock = sdir.join("api.sock");
    let log_path = sdir.join("console.log");
    let _ = fs::remove_file(&sock);

    ensure_tap(&meta)?;
    let log_file = File::create(&log_path)?;
    let pid = spawn_firecracker(cfg, &sock, log_file)?;

    meta.pid = pid;
    save_meta(cfg, &meta)?;
    sync_nftables(cfg, &active_sessions(cfg))?;
    start_bridges(cfg, &mut meta)?;
    wait_for_socket(&sock, 3000)?;

    fc_api::call(
        &sock,
        "PUT",
        "/machine-config",
        Some(&json!({ "vcpu_count": meta.vcpu, "mem_size_mib": meta.mem_mib })),
    )?;
    let proxy_host = if cfg.builtin_proxy {
        meta.host_ip.as_str()
    } else {
        cfg.proxy_host_ip.as_str()
    };
    let boot_args = format!(
        "console=ttyS0 reboot=k panic=1 pci=off init=/sbin/fc-init quiet fc.ip={}/30 fc.gw={} fc.proxy=http://{}:{} fc.session={} fc.starturl={}",
        meta.guest_ip, meta.host_ip, proxy_host, meta.proxy_port, meta.name, meta.start_url
    );
    fc_api::call(
        &sock,
        "PUT",
        "/boot-source",
        Some(&json!({
            "kernel_image_path": cfg.kernel_path(),
            "boot_args": boot_args
        })),
    )?;
    fc_api::call(
        &sock,
        "PUT",
        "/drives/rootfs",
        Some(&json!({
            "drive_id": "rootfs",
            "path_on_host": sdir.join("rootfs.ext4"),
            "is_root_device": true,
            "is_read_only": false
        })),
    )?;
    fc_api::call(
        &sock,
        "PUT",
        "/network-interfaces/eth0",
        Some(&json!({
            "iface_id": "eth0",
            "guest_mac": meta.guest_mac,
            "host_dev_name": meta.tap
        })),
    )?;

    let t0 = Instant::now();
    fc_api::call(
        &sock,
        "PUT",
        "/actions",
        Some(&json!({ "action_type": "InstanceStart" })),
    )?;

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(bytes) = fs::read(&log_path) {
            if bytes
                .windows(b"FC_BROWSER_READY".len())
                .any(|w| w == b"FC_BROWSER_READY")
            {
                ready = true;
                break;
            }
        }
        if !pid_alive(pid) {
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    if !ready {
        bail!(
            "session {} did not become ready (check {})",
            meta.name,
            log_path.display()
        );
    }

    Ok(format!(
        "STARTED session={} pid={} boot_ms={} novnc=http://{}:{}/vnc.html mcp=http://{}:{}/mcp cdp=http://{}:{} proxy=http://{}:{}",
        meta.name,
        pid,
        t0.elapsed().as_millis(),
        cfg.host_lan_ip,
        meta.novnc_port,
        cfg.host_lan_ip,
        meta.mcp_port,
        cfg.host_lan_ip,
        meta.effective_cdp_port(cfg),
        proxy_host,
        meta.proxy_port
    ))
}

pub fn stop(cfg: &HostConfig, name: &str) -> Result<String> {
    let mut meta = load_meta(cfg, name)?;
    if pid_alive(meta.pid) {
        kill_pid(meta.pid, "-TERM");
        for _ in 0..30 {
            if !pid_alive(meta.pid) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if pid_alive(meta.pid) {
            kill_pid(meta.pid, "-KILL");
        }
    }
    stop_bridges(cfg, &mut meta)?;
    meta.pid = 0;
    save_meta(cfg, &meta)?;
    let _ = fs::remove_file(session_dir(cfg, &meta.name).join("api.sock"));
    delete_tap(&meta);
    sync_nftables(cfg, &active_sessions(cfg))?;
    Ok(format!("STOPPED session={}", meta.name))
}

pub fn snapshot(cfg: &HostConfig, name: &str, snap: &str, stay_paused: bool) -> Result<String> {
    if !validate_name(snap, 32) {
        bail!("invalid snapshot name {snap:?}");
    }
    let meta = load_meta(cfg, name)?;
    if !pid_alive(meta.pid) {
        bail!("session {name:?} is not running");
    }
    let sdir = session_dir(cfg, &meta.name);
    let sock = sdir.join("api.sock");
    let snap_dir = sdir.join("snapshots").join(snap);
    fs::create_dir_all(&snap_dir)?;

    let t0 = Instant::now();
    fc_api::call(&sock, "PATCH", "/vm", Some(&json!({ "state": "Paused" })))?;
    let res = (|| -> Result<()> {
        fc_api::call(
            &sock,
            "PUT",
            "/snapshot/create",
            Some(&json!({
                "snapshot_type": "Full",
                "snapshot_path": snap_dir.join("vmstate.snap"),
                "mem_file_path": snap_dir.join("mem.snap")
            })),
        )?;
        run_cmd(
            "cp",
            &[
                "--sparse=always",
                "--reflink=auto",
                &sdir.join("rootfs.ext4").to_string_lossy(),
                &snap_dir.join("rootfs.ext4").to_string_lossy(),
            ],
        )?;
        Ok(())
    })();

    if !stay_paused {
        let _ = fc_api::call(&sock, "PATCH", "/vm", Some(&json!({ "state": "Resumed" })));
    }
    res?;

    Ok(format!(
        "SNAPSHOT_OK session={} snap={} ms={:.1} paused={}",
        meta.name,
        snap,
        t0.elapsed().as_secs_f64() * 1000.0,
        stay_paused
    ))
}

pub fn restore(cfg: &HostConfig, name: &str, snap: &str) -> Result<String> {
    if !validate_name(snap, 32) {
        bail!("invalid snapshot name {snap:?}");
    }
    let mut meta = load_meta(cfg, name)?;
    let sdir = session_dir(cfg, &meta.name);
    let snap_dir = sdir.join("snapshots").join(snap);
    if !snap_dir.join("vmstate.snap").exists() {
        bail!("snapshot {snap:?} not found for session {name:?}");
    }

    if pid_alive(meta.pid) {
        stop(cfg, name)?;
        meta = load_meta(cfg, name)?;
    }

    run_cmd(
        "cp",
        &[
            "--sparse=always",
            "--reflink=auto",
            &snap_dir.join("rootfs.ext4").to_string_lossy(),
            &sdir.join("rootfs.ext4").to_string_lossy(),
        ],
    )?;

    let sock = sdir.join("api.sock");
    let log_path = sdir.join("console.log");
    let _ = fs::remove_file(&sock);

    ensure_tap(&meta)?;
    let log_file = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let pid = spawn_firecracker(cfg, &sock, log_file)?;

    meta.pid = pid;
    save_meta(cfg, &meta)?;
    sync_nftables(cfg, &active_sessions(cfg))?;
    start_bridges(cfg, &mut meta)?;
    wait_for_socket(&sock, 2000)?;

    let t0 = Instant::now();
    fc_api::call(
        &sock,
        "PUT",
        "/snapshot/load",
        Some(&json!({
            "snapshot_path": snap_dir.join("vmstate.snap"),
            "mem_backend": {
                "backend_path": snap_dir.join("mem.snap"),
                "backend_type": "File"
            },
            "resume_vm": true
        })),
    )?;

    Ok(format!(
        "RESTORED session={} snap={} pid={} restore_ms={:.1} novnc=http://{}:{}/vnc.html mcp=http://{}:{}/mcp cdp=http://{}:{}",
        meta.name,
        snap,
        pid,
        t0.elapsed().as_secs_f64() * 1000.0,
        cfg.host_lan_ip,
        meta.novnc_port,
        cfg.host_lan_ip,
        meta.mcp_port,
        cfg.host_lan_ip,
        meta.effective_cdp_port(cfg)
    ))
}

pub fn get_vnc_password(cfg: &HostConfig, name: &str) -> Result<String> {
    let meta = load_meta(cfg, name)?;
    let rootfs = session_dir(cfg, &meta.name).join("rootfs.ext4");
    run_cmd(
        "debugfs",
        &[
            "-R",
            "cat /home/browser/.vnc/vnc-password.txt",
            &rootfs.to_string_lossy(),
        ],
    )
}

pub fn set_vnc_password(cfg: &HostConfig, name: &str, password: &str) -> Result<String> {
    let pw = password.trim();
    if pw.len() < 6 || pw.len() > 32 {
        bail!("VNC password must be 6-32 characters");
    }
    let meta = load_meta(cfg, name)?;
    let was_running = pid_alive(meta.pid);
    if was_running {
        stop(cfg, name)?;
    }

    let rootfs = session_dir(cfg, &meta.name).join("rootfs.ext4");
    let mnt = PathBuf::from(format!("/tmp/fc-pw-{}", meta.name));
    fs::create_dir_all(&mnt)?;

    let res = (|| -> Result<()> {
        run_cmd(
            "mount",
            &["-o", "loop", &rootfs.to_string_lossy(), &mnt.to_string_lossy()],
        )?;
        let vnc_dir = mnt.join("home/browser/.vnc");
        fs::create_dir_all(&vnc_dir)?;
        run_cmd(
            "chroot",
            &[
                &mnt.to_string_lossy(),
                "x11vnc",
                "-storepasswd",
                pw,
                "/home/browser/.vnc/passwd",
            ],
        )?;
        let pw_txt = vnc_dir.join("vnc-password.txt");
        fs::write(&pw_txt, format!("{pw}\n"))?;
        #[cfg(unix)]
        {
            fs::set_permissions(vnc_dir.join("passwd"), fs::Permissions::from_mode(0o600))?;
            fs::set_permissions(&pw_txt, fs::Permissions::from_mode(0o600))?;
        }
        run_cmd(
            "chroot",
            &[
                &mnt.to_string_lossy(),
                "chown",
                "-R",
                "browser:browser",
                "/home/browser/.vnc",
            ],
        )?;
        Ok(())
    })();

    let _ = Command::new("umount").args(["-lf", &mnt.to_string_lossy()]).status();
    let _ = fs::remove_dir(&mnt);
    res?;

    if was_running {
        start(cfg, name)?;
    }
    Ok(format!(
        "VNC_PASSWORD_UPDATED session={} restarted={was_running}",
        meta.name
    ))
}

pub fn inspect(cfg: &HostConfig, name: &str) -> Result<SessionInspect> {
    let meta = load_meta(cfg, name)?;
    Ok(inspect_meta(cfg, &meta))
}

pub fn inspect_meta(cfg: &HostConfig, meta: &SessionMeta) -> SessionInspect {
    let alive = pid_alive(meta.pid);
    let mut rss_mib = 0.0;
    if alive {
        if let Ok(status) = fs::read_to_string(format!("/proc/{}/status", meta.pid)) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()) {
                        rss_mib = (kb / 1024.0 * 10.0).round() / 10.0;
                    }
                }
            }
        }
    }
    let stats_dir = PathBuf::from(format!("/sys/class/net/{}/statistics", meta.tap));
    let rx = fs::read_to_string(stats_dir.join("rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(stats_dir.join("tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    let mut snaps = Vec::new();
    if let Ok(entries) = fs::read_dir(session_dir(cfg, &meta.name).join("snapshots")) {
        for e in entries.flatten() {
            if e.path().is_dir() {
                if let Some(s) = e.file_name().to_str() {
                    snaps.push(s.to_string());
                }
            }
        }
    }
    snaps.sort();

    SessionInspect {
        name: meta.name.clone(),
        slot: meta.slot,
        state: if alive { "running".into() } else { "stopped".into() },
        running: alive,
        pid: if alive { meta.pid } else { 0 },
        host_rss_mib: rss_mib,
        tap: meta.tap.clone(),
        tap_rx_bytes: rx,
        tap_tx_bytes: tx,
        novnc: format!("http://{}:{}/vnc.html", cfg.host_lan_ip, meta.novnc_port),
        mcp: format!("http://{}:{}/mcp", cfg.host_lan_ip, meta.mcp_port),
        cdp: format!("http://{}:{}", cfg.host_lan_ip, meta.effective_cdp_port(cfg)),
        proxy: format!(
            "http://{}:{}",
            if cfg.builtin_proxy {
                &meta.host_ip
            } else {
                &cfg.proxy_host_ip
            },
            meta.proxy_port
        ),
        snapshots: snaps,
    }
}

pub fn list(cfg: &HostConfig) -> Vec<SessionInspect> {
    all_sessions(cfg)
        .iter()
        .map(|m| inspect_meta(cfg, m))
        .collect()
}
