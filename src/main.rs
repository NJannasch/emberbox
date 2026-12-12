mod audit;
mod bridge;
mod client;
mod config;
mod diff;
mod doctor;
mod fc_api;
mod init;
mod mcp;
mod mux;
mod net;
mod proxy;
mod routes;
mod server;
mod session;
mod template;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::HostConfig;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "emberbox",
    version,
    about = "Self-contained Rust Firecracker microVM browser sandbox with built-in Freeze-on-Ask proxy, Control-Plane MCP, noVNC, Playwright MCP, auto-idle freeze, and ~5ms snapshot/restore"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Interactive Linux KVM host setup wizard (fetches Firecracker/kernel, builds Chrome template, writes /etc/emberbox.env & systemd units)
    Init {
        /// Accept defaults without interactive prompts
        #[arg(long, short = 'y')]
        yes: bool,
        /// Data directory (default: /opt/firecracker-browser)
        #[arg(long)]
        base_dir: Option<String>,
        /// Guest Chrome timezone (e.g. Europe/Berlin)
        #[arg(long)]
        tz: Option<String>,
        /// Guest Chrome locale (e.g. de_DE.UTF-8)
        #[arg(long)]
        locale: Option<String>,
        /// Comma-separated allowed client IPs/CIDRs for :18085 & CDP
        #[arg(long)]
        allowed_clients: Option<String>,
        /// Auto-idle freeze timeout in minutes (default: 15, 0 = off)
        #[arg(long)]
        idle_freeze_min: Option<u64>,
        /// Skip building the default Chrome rootfs image
        #[arg(long)]
        skip_rootfs: bool,
    },
    /// Preflight check for /dev/kvm, host tools, and Firecracker assets
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// List installed Firecracker VM templates
    Templates,
    /// Create a new isolated browser session from a template (default: chrome)
    Create {
        name: String,
        #[arg(long, default_value = "chrome")]
        template: String,
        #[arg(long)]
        slot: Option<u16>,
        #[arg(long)]
        vcpu: Option<u8>,
        #[arg(long)]
        mem: Option<u32>,
        #[arg(long)]
        url: Option<String>,
    },
    /// Boot a browser session microVM with isolated TAP, nftables, and bridges
    Start { name: String },
    /// Stop a running browser session microVM and tear down its TAP/bridges
    Stop { name: String },
    /// Pause and capture a full memory + disk snapshot of a running session
    Snapshot {
        name: String,
        snap: String,
        #[arg(long)]
        stay_paused: bool,
    },
    /// Restore a saved memory + disk snapshot in milliseconds
    Restore { name: String, snap: String },
    /// Out-of-band host-side diff of files modified in a session vs. a snapshot
    Diff {
        name: String,
        snap: String,
        #[arg(long, default_value = "/home/browser/Downloads")]
        path: String,
    },
    /// Read a session's VNC password out-of-band via debugfs
    VncPassword { name: String },
    /// Set a session's VNC password safely (preserves Chrome profile)
    SetVncPassword { name: String, password: String },
    /// Host-side inspect (PID, RSS, TAP bytes, endpoints, snapshots)
    Inspect { name: String },
    /// List all browser sessions as JSON
    List,
    /// Run the Control-Plane MCP server over stdio (for Claude Code, Cursor, Codex)
    Mcp,
    /// Run the built-in CIDR-filtered TCP bridge (used internally by start/restore)
    Bridge {
        listen_addr: String,
        target_addr: String,
        allow_cidr: String,
    },
    /// Run a standalone Freeze-on-Ask HTTP/CONNECT allowlist proxy
    Proxy {
        #[arg(long, default_value = "127.0.0.1:8899")]
        listen: String,
        #[arg(long)]
        allowlist: PathBuf,
        #[arg(long)]
        client_ip: Option<IpAddr>,
    },
    /// Run the authenticated Bearer-token HTTP/SSE/MCP control API
    Serve {
        #[arg(long, env = "EMBERBOX_API_LISTEN")]
        listen: Option<String>,
        #[arg(long, env = "EMBERBOX_API_TOKEN")]
        token: Option<String>,
        /// Automatically snapshot ("auto-idle") and stop sessions idle for N minutes (0 = disabled)
        #[arg(long, env = "EMBERBOX_IDLE_FREEZE_MIN", default_value_t = 0)]
        idle_freeze_min: u64,
    },
    /// Save remote Emberbox connection settings (~/.config/emberbox/client.json) for client/MCP commands
    Login {
        /// Emberbox Control API URL (e.g. http://10.0.0.10:18085)
        #[arg(long)]
        url: String,
        /// Bearer API token (optional when fetching from remote env via --ssh-jump)
        #[arg(long, env = "EMBERBOX_API_TOKEN")]
        token: Option<String>,
        /// Optional SSH jump host allowed by Emberbox firewall (e.g. user@jump-host)
        #[arg(long)]
        ssh_jump: Option<String>,
        /// Remote env file on --ssh-jump containing the API token (default: ~/nono-agent/.env)
        #[arg(long)]
        remote_token_env: Option<String>,
        /// Variable name in --remote-token-env (default: FC_BROWSER_API_TOKEN)
        #[arg(long)]
        remote_token_var: Option<String>,
        /// Default Emberbox browser session name
        #[arg(long, default_value = "antigravity")]
        session: String,
        /// Explicit path to Node >= 20 binary (auto-detected if omitted)
        #[arg(long)]
        node_bin: Option<String>,
        /// Explicit path to chrome-devtools-mcp binary (auto-detected if omitted)
        #[arg(long)]
        mcp_bin: Option<String>,
        /// Idle disconnect timeout passed to chrome-devtools-mcp (default: 5m)
        #[arg(long, default_value = "5m")]
        idle_timeout: String,
        /// Save config without verifying /health connectivity
        #[arg(long)]
        skip_verify: bool,
    },
    /// Run chrome-devtools-mcp over stdio backed by a remote Emberbox session (auto-thaws on connect)
    CdpMcp {
        /// Session name (defaults to default_session from ~/.config/emberbox/client.json)
        session: Option<String>,
        /// Automatically route URLs to dedicated Emberbox microVMs based on /routes rules
        #[arg(long)]
        auto_route: bool,
        /// Additional arguments forwarded to chrome-devtools-mcp
        #[arg(last = true)]
        extra_args: Vec<String>,
    },
    /// Expose a local http://127.0.0.1:<port> CDP endpoint backed by a remote Emberbox session
    CdpTunnel {
        /// Session name (defaults to default_session from ~/.config/emberbox/client.json)
        session: Option<String>,
        /// Local port to bind on 127.0.0.1
        #[arg(long, default_value_t = 9222)]
        port: u16,
    },
    /// Install Emberbox MCP config into your coding agent (antigravity, claude-code, cursor, codex, opencode, print)
    InstallMcp {
        #[arg(value_enum)]
        agent: client::AgentKind,
        /// Session name (defaults to default_session from ~/.config/emberbox/client.json)
        #[arg(long)]
        session: Option<String>,
        /// MCP server mode: cdp (chrome_devtools) or control (emberbox)
        #[arg(long, value_enum, default_value_t = client::McpInstallMode::Cdp)]
        mode: client::McpInstallMode,
        /// Route domains automatically to dedicated microVMs via Emberbox /routes
        #[arg(long)]
        auto_route: bool,
        /// Override target agent config file path
        #[arg(long)]
        config_path: Option<PathBuf>,
        /// Print resulting config without modifying disk
        #[arg(long)]
        dry_run: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "emberbox=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = HostConfig::from_env();

    match cli.command {
        Commands::Init {
            yes,
            base_dir,
            tz,
            locale,
            allowed_clients,
            idle_freeze_min,
            skip_rootfs,
        } => {
            init::run_init(
                yes,
                base_dir,
                tz,
                locale,
                allowed_clients,
                idle_freeze_min,
                skip_rootfs,
            )?;
        }
        Commands::Doctor { json: as_json } => {
            let report = doctor::run_doctor(&cfg);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for c in &report.checks {
                    let mark = if c.ok { "OK  " } else if c.required { "FAIL" } else { "WARN" };
                    println!("[{mark}] {:24} {}", c.name, c.detail);
                }
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        Commands::Templates => {
            println!("{}", serde_json::to_string_pretty(&template::list(&cfg))?);
        }
        Commands::Create {
            name,
            template: tmpl,
            slot,
            vcpu,
            mem,
            url,
        } => {
            let meta = session::create(&cfg, &name, &tmpl, slot, vcpu, mem, url.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&meta)?);
        }
        Commands::Start { name } => println!("{}", session::start(&cfg, &name)?),
        Commands::Stop { name } => println!("{}", session::stop(&cfg, &name)?),
        Commands::Snapshot {
            name,
            snap,
            stay_paused,
        } => println!("{}", session::snapshot(&cfg, &name, &snap, stay_paused)?),
        Commands::Restore { name, snap } => println!("{}", session::restore(&cfg, &name, &snap)?),
        Commands::Diff { name, snap, path } => {
            let rep = diff::diff_session(&cfg, &name, &snap, &path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::VncPassword { name } => println!("{}", session::get_vnc_password(&cfg, &name)?),
        Commands::SetVncPassword { name, password } => {
            println!("{}", session::set_vnc_password(&cfg, &name, &password)?)
        }
        Commands::Inspect { name } => {
            let info = session::inspect(&cfg, &name)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Commands::List => {
            let rows = session::list(&cfg);
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        Commands::Mcp => {
            mcp::run_stdio(&cfg)?;
        }
        Commands::Bridge {
            listen_addr,
            target_addr,
            allow_cidr,
        } => {
            bridge::run_bridge(&listen_addr, &target_addr, &allow_cidr).await?;
        }
        Commands::Proxy {
            listen,
            allowlist,
            client_ip,
        } => {
            let p = proxy::SessionProxy::new("standalone".into(), allowlist);
            p.serve(listen, client_ip).await?;
        }
        Commands::Serve {
            listen,
            token,
            idle_freeze_min,
        } => {
            let addr = listen.unwrap_or_else(|| format!("{}:{}", cfg.host_lan_ip, cfg.api_port));
            let tok = token
                .or_else(|| std::env::var("FC_BROWSER_API_TOKEN").ok())
                .unwrap_or_default();
            server::serve(cfg, &addr, tok, idle_freeze_min).await?;
        }
        Commands::Login {
            url,
            token,
            ssh_jump,
            remote_token_env,
            remote_token_var,
            session,
            node_bin,
            mcp_bin,
            idle_timeout,
            skip_verify,
        } => {
            client::run_login(
                url,
                token,
                ssh_jump,
                remote_token_env,
                remote_token_var,
                session,
                node_bin,
                mcp_bin,
                idle_timeout,
                skip_verify,
            )
            .await?;
        }
        Commands::CdpMcp {
            session,
            auto_route,
            extra_args,
        } => {
            if auto_route {
                mux::run_auto_route_cdp_mcp(session, extra_args).await?;
            } else {
                client::run_cdp_mcp(session, extra_args).await?;
            }
        }
        Commands::CdpTunnel { session, port } => {
            client::run_cdp_tunnel(session, port).await?;
        }
        Commands::InstallMcp {
            agent,
            session,
            mode,
            auto_route,
            config_path,
            dry_run,
        } => {
            client::run_install_mcp(agent, session, mode, auto_route, config_path, dry_run)?;
        }
    }

    Ok(())
}
