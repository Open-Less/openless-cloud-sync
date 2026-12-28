use openless_cloud_sync::{
    auth::{AuthVerifier, Broker, Github, Official, Static},
    config::{Config, Mode},
    http::{Service, audit::Audit, router},
    legal::Legal,
    storage::Sqlite,
};
use std::{
    process::ExitCode,
    sync::{Arc, Mutex},
};
use tokio::{net::TcpListener, sync::Semaphore};

#[tokio::main]
async fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}
async fn run() -> Result<(), ()> {
    tracing::subscriber::set_global_default(Audit(Mutex::new(std::io::stderr())))
        .map_err(|_| ())?;
    let cfg = Config::load().map_err(|_| ())?;
    let store = Arc::new(Sqlite::open(&cfg.db, &cfg.key, cfg.quota).map_err(|_| ())?);
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [arg] if arg == "prune" => return store.prune().map_err(|_| ()),
        [] => (),
        _ => return Err(()),
    }
    let verifier: Arc<dyn AuthVerifier> = match cfg.mode {
        Mode::Github { id, secret } => Arc::new(Official {
            provider: Box::new(Github::new(id, secret).map_err(|_| ())?),
            accounts: store.clone(),
        }),
        Mode::Static { tenant, token } => {
            Arc::new(Static::new(&token, tenant, store.as_ref()).map_err(|_| ())?)
        }
    };
    let source = std::fs::read(cfg.source).map_err(|_| ())?;
    if !source.starts_with(&[31, 139]) {
        return Err(());
    }
    let app = router(Service {
        broker: Broker {
            accounts: store.clone(),
            verifier,
            origin: cfg.origin,
            ttl: cfg.ttl,
            pending: Default::default(),
        },
        documents: store,
        legal: Legal {
            revision: cfg.revision,
            source: source.into(),
        },
        max_object: cfg.max_object,
        limit: cfg.limit,
        auth_limit: cfg.auth_limit,
        capacity: Semaphore::new(16),
    });
    let listener = TcpListener::bind(cfg.bind).await.map_err(|_| ())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|_| ())
}
async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {_=terminate.recv()=>(),_=tokio::signal::ctrl_c()=>()}
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}
