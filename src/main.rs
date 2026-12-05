mod bridge;
mod config;
mod fc_api;
mod net;
mod proxy;
mod server;
mod session;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::HostConfig;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "emberbox",
    version,
    about = "Self-contained Rust Firecracker microVM browser sandbox with built-in Freeze-on-Ask domain-allowlist proxy, noVNC, Playwright MCP, and ~5ms snapshot/restore"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new isolated browser session (clones sparse ext4 base rootfs)
    Create {
        name: String,
        #[arg(long)]
        slot: Option<u16>,
        #[arg(long, default_value_t = 2)]
        vcpu: u8,
        #[arg(long, default_value_t = 2560)]
        mem: u32,
        #[arg(long, default_value = "https://example.com")]
        url: String,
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
    /// Read a session's VNC password out-of-band via debugfs
    VncPassword { name: String },
    /// Set a session's VNC password safely (preserves Chrome profile)
    SetVncPassword { name: String, password: String },
    /// Host-side inspect (PID, RSS, TAP bytes, endpoints, snapshots)
    Inspect { name: String },
    /// List all browser sessions as JSON
    List,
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
    /// Run the authenticated Bearer-token HTTP/SSE control API
    Serve {
        #[arg(long, env = "EMBERBOX_API_LISTEN")]
        listen: Option<String>,
        #[arg(long, env = "EMBERBOX_API_TOKEN")]
        token: Option<String>,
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
        Commands::Create {
            name,
            slot,
            vcpu,
            mem,
            url,
        } => {
            let meta = session::create(&cfg, &name, slot, vcpu, mem, &url)?;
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
        Commands::Serve { listen, token } => {
            let addr = listen.unwrap_or_else(|| format!("{}:{}", cfg.host_lan_ip, cfg.api_port));
            let tok = token
                .or_else(|| std::env::var("FC_BROWSER_API_TOKEN").ok())
                .unwrap_or_default();
            server::serve(cfg, &addr, tok).await?;
        }
    }

    Ok(())
}
