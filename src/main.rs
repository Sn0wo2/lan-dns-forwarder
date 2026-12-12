use std::{env, path::PathBuf};

use lan_dns_forwarder::{config::Config, server::Server, tls};
use tracing::{info, level_filters::LevelFilter};
use tracing_subscriber::{
    Layer, filter::Targets, fmt, layer::SubscriberExt, util::SubscriberInitExt,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let path = env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("config.toml"), PathBuf::from);
    let config = Config::load(&path)?;
    let level = config
        .log_level
        .as_deref()
        .map_or(Ok(LevelFilter::INFO), str::parse::<LevelFilter>)?;
    tracing_subscriber::registry()
        .with(
            fmt::layer().with_filter(
                Targets::new()
                    .with_default(LevelFilter::WARN)
                    .with_target("lan_dns_forwarder", level),
            ),
        )
        .init();

    let roots = config
        .ca_file
        .as_deref()
        .map(tls::load_pem)
        .transpose()?
        .unwrap_or_default();
    let server = Server::bind(&config, &tls::client_config(roots)?).await?;
    tokio::select! {
        result = server.run() => {
            result?;
        }
        result = tokio::signal::ctrl_c() => result?,
    }
    info!("shutting down");
    Ok(())
}
