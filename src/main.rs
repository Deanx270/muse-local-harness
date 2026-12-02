use std::net::SocketAddr;

use serde_json::json;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{resolve_harness_home, AppConfig};
use muse_local_harness::dns_check::check_agent_host_dns;
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let home_dir = resolve_harness_home()?;
    let (config, config_path, config_created) = AppConfig::load_or_create(&home_dir)?;
    let (secrets, secrets_path, initial_creds) = SecretsStore::load_or_create(&home_dir)?;
    let audit = AuditLogger::new(&home_dir, secrets.redactable_secrets())?;

    if config_created {
        tracing::info!(
            "Created default safe-by-default config at {} (read_only=true, graphify.enabled=false)",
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
            "execution_mode": state.execution_mode(),
            "read_only": state.config_snapshot().read_only,
        }),
    );

    let agent_router = agent::router(state.clone());
    let admin_router = admin::router(state.clone());

    let agent_listener = TcpListener::bind(agent_addr).await?;
    let admin_listener = TcpListener::bind(admin_addr).await?;
    let tailscale_listener = match tailscale_addr {
        Some(ts_addr) => Some((ts_addr, TcpListener::bind(ts_addr).await?)),
        None => None,
    };

    tracing::info!("Agent Bridge listening on {agent_addr} (Host: {agent_url})");
    if let Some((ts_addr, _)) = &tailscale_listener {
        tracing::info!("Agent API (Tailscale) listening on {ts_addr} (URL: http://{ts_addr})");
    }
    tracing::info!("Admin Control Panel listening on {admin_addr} (Host: {admin_url})");

    let tailscale_router = agent_router.clone();
    let tailscale_fut = async move {
        if let Some((_ts_addr, listener)) = tailscale_listener {
            axum::serve(listener, tailscale_router)
                .await
                .map_err(std::io::Error::other)?;
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::try_join!(
        async {
            axum::serve(agent_listener, agent_router)
                .await
                .map_err(std::io::Error::other)
        },
        async {
            axum::serve(admin_listener, admin_router)
                .await
                .map_err(std::io::Error::other)
        },
        tailscale_fut,
    )?;

    Ok(())
}
