use openless_cloud_sync::{
    auth::{GithubVerifier, IdentityVerifier, StaticTokenVerifier},
    config::{AuthConfig, Config},
    server::{AppState, router},
    store::Store,
};
use std::{sync::Arc, time::Duration};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .init();
    if let Err(message) = run().await {
        tracing::error!(event = "startup_or_server_failure", reason = message);
        std::process::exit(1);
    }
}

async fn run() -> Result<(), &'static str> {
    let config = Config::from_env()?;
    if let Some(parent) = config.database.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "cannot create database directory")?;
    }
    let auth_mode = config.auth_mode();
    let store = Store::open(&config.database, auth_mode).map_err(|_| "cannot open database")?;
    store
        .maintain()
        .await
        .map_err(|_| "database maintenance failed")?;
    let verifier: Arc<dyn IdentityVerifier> = match &config.auth {
        AuthConfig::Github {
            client_id,
            client_secret,
            ..
        } => Arc::new(
            GithubVerifier::new(client_id.clone(), client_secret.clone())
                .map_err(|_| "cannot initialize GitHub verifier")?,
        ),
        AuthConfig::Token {
            token_sha256,
            user_id,
            login,
        } => Arc::new(StaticTokenVerifier::new(
            token_sha256.clone(),
            user_id.clone(),
            login.clone(),
        )),
    };
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|_| "cannot bind listener")?;
    let maintenance = store.clone();
    let worker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            if maintenance.maintain().await.is_err() {
                tracing::error!(event = "maintenance_failed");
            }
        }
    });
    let state = Arc::new(AppState::new(config, store, verifier));
    tracing::info!(
        event = "service_started",
        version = env!("CARGO_PKG_VERSION"),
        auth_mode = auth_mode.as_str()
    );
    let result = axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await
    .map_err(|_| "HTTP server failed");
    worker.abort();
    result
}

async fn shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
