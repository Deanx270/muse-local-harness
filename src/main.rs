#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;

use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tracing_subscriber::EnvFilter;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{resolve_harness_home, AppConfig};
use muse_local_harness::dns_check::check_agent_host_dns;
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;
use muse_local_harness::tray::{open_url_in_browser, spawn_tray_thread};

fn init_logging(home_dir: &Path, write_file_log: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if write_file_log {
        let log_path = home_dir.join("daemon.log");
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(Mutex::new(file))
                .init();
            return;
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let no_tray = std::env::args().any(|a| a == "--no-tray");
    let open_dashboard = std::env::args().any(|a| a == "--open-dashboard");
    let use_tray = cfg!(windows) && !no_tray;
    let write_file_log = cfg!(all(windows, not(debug_assertions))) && use_tray;

    let home_dir = resolve_harness_home()?;
    init_logging(&home_dir, write_file_log);

    let (config, config_path, config_created) = AppConfig::load_or_create(&home_dir)?;
    let (secrets, secrets_path, initial_creds) = SecretsStore::load_or_create(&home_dir)?;
    let audit = AuditLogger::new(&home_dir, secrets.redactable_secrets())?;

    if config_created {
        tracing::info!(
            "Created default safe-by-default config at {} (read_only=true, approval_mode=strict)",
            config_path.display()
        );
    }

    if let Some(ref creds) = initial_creds {
        if creds.password.is_some() {
            tracing::info!(
                "Generated first-run Agent & Connector credentials in {} (username='{}'). Store them in Muse's Secure Credentials Store / Custom Connector.",
                home_dir.join("initial-credentials.txt").display(),
                secrets.agent_username
            );
        } else if creds.connector_token.is_some() {
            tracing::info!(
                "Generated Custom Connector Bearer token in {}. Store it in Muse's Custom Connector credential prompt.",
                home_dir.join("connector-credentials.txt").display(),
            );
        }
    }

    let agent_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.agent_port).parse()?;
    let admin_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.admin_port).parse()?;
    let tailscale_addr = config
        .parsed_tailscale_bind_addr()
        .filter(|ts| *ts != agent_addr);

    let agent_url = format!("http://{}:{}", config.agent_host_alias, config.agent_port);
    let admin_url = format!("http://127.0.0.1:{}", config.admin_port);

    let agent_listener = match TcpListener::bind(agent_addr).await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            tracing::info!("Muse Local Harness is already running; opening {admin_url}");
            if use_tray {
                open_url_in_browser(&admin_url);
            }
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let admin_listener = match TcpListener::bind(admin_addr).await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            tracing::info!("Admin panel is already running; opening {admin_url}");
            if use_tray {
                open_url_in_browser(&admin_url);
            }
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let tailscale_listener = match tailscale_addr {
        Some(ts_addr) => Some((ts_addr, TcpListener::bind(ts_addr).await?)),
        None => None,
    };

    let dns_warning = check_agent_host_dns(&config.agent_host_alias, config.agent_port);
    if let Some(ref warn_msg) = dns_warning {
        tracing::warn!("{warn_msg}");
    }

    let state = AppState::new(home_dir, config_path, secrets_path, config, secrets, audit);
    *state.dns_warning.write().expect("dns warning lock poisoned") = dns_warning;

    state.audit.log(
        "daemon_start",
        "system",
        "daemon",
        "ok",
        json!({
            "agent_addr": agent_addr.to_string(),
            "tailscale_addr": tailscale_addr.map(|a| a.to_string()),
            "admin_addr": admin_addr.to_string(),
            "read_only": state.config_snapshot().read_only,
            "approval_mode": state.config_snapshot().approval_mode,
            "tray_enabled": use_tray,
        }),
    );

    tracing::info!("Agent Bridge listening on {agent_addr} (Host: {agent_url})");
    if let Some((ts_addr, _)) = &tailscale_listener {
        tracing::info!("Agent API (Tailscale) listening on {ts_addr} (URL: http://{ts_addr})");
    }
    tracing::info!("Admin Control Panel listening on {admin_addr} (Host: {admin_url})");

    let (shutdown_watch_tx, shutdown_watch_rx) = watch::channel(false);
    let (tray_shutdown_tx, tray_shutdown_rx) = oneshot::channel::<()>();

    if use_tray {
        spawn_tray_thread(state.clone(), admin_url.clone(), tray_shutdown_tx);
        if open_dashboard {
            open_url_in_browser(&admin_url);
        }
    } else {
        drop(tray_shutdown_tx);
    }

    let watch_tx_sig = shutdown_watch_tx.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Ctrl+C received; shutting down gracefully");
            }
            _ = tray_shutdown_rx => {
                tracing::info!("Tray quit requested; shutting down gracefully");
            }
        }
        let _ = watch_tx_sig.send(true);
    });

    let agent_router = agent::router(state.clone());
    let admin_router = admin::router(state.clone());
    let tailscale_router = agent_router.clone();

    let rx_agent = shutdown_watch_rx.clone();
    let rx_admin = shutdown_watch_rx.clone();
    let rx_ts = shutdown_watch_rx;

    let tailscale_fut = async move {
        if let Some((_ts_addr, listener)) = tailscale_listener {
            axum::serve(listener, tailscale_router)
                .with_graceful_shutdown(wait_for_shutdown(rx_ts))
                .await
                .map_err(std::io::Error::other)?;
        }
        Ok::<(), std::io::Error>(())
    };

    let serve_res = tokio::try_join!(
        async {
            axum::serve(agent_listener, agent_router)
                .with_graceful_shutdown(wait_for_shutdown(rx_agent))
                .await
                .map_err(std::io::Error::other)
        },
        async {
            axum::serve(admin_listener, admin_router)
                .with_graceful_shutdown(wait_for_shutdown(rx_admin))
                .await
                .map_err(std::io::Error::other)
        },
        tailscale_fut,
    );

    let _ = state.active_job.kill_active();
    let _ = state.bg_servers.stop_all();

    serve_res?;
    Ok(())
}
