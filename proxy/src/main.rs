use std::{error::Error, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use tokio::{net::TcpListener, signal::unix::SignalKind};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};
use tutti_proxy_utils::{
    get_crate_root, handle_connection, install_crypto_provider, load_config,
    load_reloadable_tls_server_config, CertificateReloader, HostRouter, ProxyService,
};

/// Interval at which the TLS certificate and key files are checked for
/// changes, so that a renewed certificate is served without a restart.
const CERT_WATCH_INTERVAL: Duration = Duration::from_secs(60);

/// Main function for the Tutti-Proxy reverse proxy server.
///
/// It will listen for incoming connections on the configured TLS port
/// and forward each HTTP request to the appropriate upstream backend
/// using [`ProxyService`]. A `SIGHUP` handler reloads the TLS certificate
/// and the routing configuration, swapping the live router snapshot
/// without dropping in-flight requests or rebinding the listener, and
/// the TLS certificate is also reloaded whenever its files change.
#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_timer(tracing_subscriber::fmt::time::ChronoLocal::new(
            "%Y-%m-%d %H:%M:%S".to_string(),
        ))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Install the rustls crypto provider before any TLS configuration
    // is built; this is a process-wide one-shot operation
    install_crypto_provider();

    let crate_root = get_crate_root().unwrap_or(PathBuf::from_str(".").unwrap());

    // Load configuration from file
    let config_path = std::env::var("TUTTI_PROXY_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| crate_root.join("config.toml"));

    let config = load_config(&config_path).unwrap_or_else(|error| {
        warn!(
            path = %config_path.display(),
            error = %error,
            "Could not load config, using defaults"
        );
        toml::from_str("[proxy]").unwrap()
    });

    let proxy = &config.proxy;
    let proxy_protocol = proxy.proxy_protocol;

    let cert_path = crate_root.join(&proxy.tls.cert);
    let key_path = crate_root.join(&proxy.tls.key);

    let (tls_config, cert_reloader) =
        load_reloadable_tls_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
            .map_err(|error| {
                error!(
                    cert = %cert_path.display(),
                    key = %key_path.display(),
                    error = %error,
                    "Failed to load TLS configuration"
                );
                error
            })?;
    let tls_config = Arc::new(tls_config);

    let host = std::env::var("HOST").unwrap_or_else(|_| proxy.host.clone());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(proxy.port);
    let listening = format!("{host}:{port}");
    let listener = TcpListener::bind(&listening).await.map_err(|error| {
        error!(address = %listening, error = %error, "Failed to bind TCP listener");
        error
    })?;

    let tls_acceptor = TlsAcceptor::from(tls_config);

    // Build the request router from config and wrap it in an
    // ArcSwap so that SIGHUP can publish a fresh snapshot without
    // disturbing in-flight requests
    let initial_router = HostRouter::from_config(proxy).map_err(|error| {
        error!(error = %error, "Failed to build host router");
        error
    })?;
    let router = Arc::new(ArcSwap::from_pointee(initial_router));

    let service = Arc::new(ProxyService::new(router.clone()));

    info!(
        address = %listening,
        hosts = proxy.routing.hosts.len(),
        proxy_protocol = proxy_protocol,
        "Tutti-Proxy started"
    );

    // Spawn the SIGHUP-driven configuration reloader
    spawn_reload_handler(config_path.clone(), router.clone(), cert_reloader.clone());

    // Spawn the watcher that reloads the TLS certificate when its files
    // change, picking up renewals without a restart
    tokio::spawn(cert_reloader.watch(CERT_WATCH_INTERVAL));

    loop {
        let (stream, addr) = listener.accept().await.map_err(|error| {
            error!(error = %error, "Failed to accept connection");
            error
        })?;
        let tls_acceptor = tls_acceptor.clone();
        let service = service.clone();
        tokio::spawn(async move {
            // Optimize TCP settings, removing the delay and setting the TTL to 64
            if let Err(error) = stream.set_nodelay(true) {
                warn!(peer = %addr, error = %error, "Failed to set TCP_NODELAY");
            }
            if let Err(error) = stream.set_ttl(64) {
                warn!(peer = %addr, error = %error, "Failed to set TTL");
            }

            match handle_connection(stream, tls_acceptor, service, addr, proxy_protocol).await {
                Ok(()) => {}
                Err(error) => {
                    warn!(peer = %addr, error = %error, "Connection error")
                }
            }
        });
    }
}

/// Spawns a background task that listens for `SIGHUP` and reloads the
/// TLS certificate and the routing configuration in place, replacing
/// the live router snapshot referenced by every active [`ProxyService`]
/// handler.
fn spawn_reload_handler(
    config_path: PathBuf,
    router: Arc<ArcSwap<HostRouter>>,
    cert_reloader: Arc<CertificateReloader>,
) {
    tokio::spawn(async move {
        let mut signal = match tokio::signal::unix::signal(SignalKind::hangup()) {
            Ok(stream) => stream,
            Err(error) => {
                error!(error = %error, "Failed to install SIGHUP handler");
                return;
            }
        };
        while signal.recv().await.is_some() {
            // Reload the TLS certificate first, independently of the
            // routing configuration, so that a broken config does not
            // keep a renewed certificate from being served
            match cert_reloader.reload() {
                Ok(()) => info!("TLS certificate reloaded"),
                Err(error) => {
                    error!(error = %error, "Failed to reload TLS certificate; keeping the previous one")
                }
            }

            info!(path = %config_path.display(), "Reloading configuration");
            let config = match load_config(&config_path) {
                Ok(value) => value,
                Err(error) => {
                    error!(error = %error, "Failed to reload config; keeping previous routing");
                    continue;
                }
            };
            let next = match HostRouter::from_config(&config.proxy) {
                Ok(value) => value,
                Err(error) => {
                    error!(error = %error, "Failed to rebuild router; keeping previous routing");
                    continue;
                }
            };
            router.store(Arc::new(next));
            info!(
                hosts = config.proxy.routing.hosts.len(),
                "Routing configuration reloaded"
            );
        }
    });
}
