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
    let (secrets, secrets_path, initial_password) = SecretsStore::load_or_create(&home_dir)?;
    let audit = AuditLogger::new(&home_dir, secrets.redactable_secrets())?;

    if config_created {
        tracing::info!(
            "Created default safe-by-default config at {} (read_only=true, graphify.enabled=false)",
            config_path.display()
        );
    }

    if let Some(_pw) = initial_password {
        tracing::info!(
            "Generated first-run Agent credentials in {} (username='{}'). Store them in Muse's Secure Credentials Store.",
            home_dir.join("initial-credentials.txt").display(),
            secrets.agent_username
        );
    }

    let agent_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.agent_port).parse()?;
    let admin_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.admin_port).parse()?;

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
            "admin_addr": admin_addr.to_string(),
            "execution_mode": state.execution_mode(),
            "read_only": state.config_snapshot().read_only,
        }),
    );

    let agent_router = agent::router(state.clone());
    let admin_router = admin::router(state.clone());

    let agent_listener = TcpListener::bind(agent_addr).await?;
    let admin_listener = TcpListener::bind(admin_addr).await?;

    tracing::info!("Agent Bridge listening on {agent_addr} (Host: {agent_url})");
    tracing::info!("Admin Control Panel listening on {admin_addr} (Host: {admin_url})");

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
        }
    )?;

    Ok(())
}
