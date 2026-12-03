//! TLS certificate and key loading for the HTTPS listener.
//!
//! The server terminates TLS on the front-side connection and negotiates
//! either HTTP/2 or HTTP/1.1 via ALPN. This module reads PEM certificate
//! chains and private keys from disk and builds the rustls server
//! configuration used by the listener, optionally through a
//! [`CertificateReloader`] that reads them again while the server runs,
//! so that a renewed certificate is served without a restart.

use std::{
    error::Error,
    fs::File,
    io::BufReader,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use arc_swap::ArcSwap;
use rustls::{
    crypto::CryptoProvider,
    pki_types::{
        pem::{PemObject, SectionKind},
        CertificateDer, PrivateKeyDer,
    },
    server::{ClientHello, ResolvesServerCert, ServerSessionMemoryCache},
    sign::CertifiedKey,
    ServerConfig,
};
use rustls_pemfile::certs;
use tracing::{error, info};

/// The resolved path and modification time of a file, used to detect
/// that a certificate or key file was modified or replaced (a renewal
/// usually points a symbolic link to a new file).
type FileStamp = (PathBuf, SystemTime);

/// Installs the process-wide rustls cryptography provider.
///
/// rustls requires a one-shot global provider registration before any
/// TLS configuration can be built. This helper installs the `ring`
/// provider and is safe to call multiple times.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Loads the TLS configuration from the files and returns a [`ServerConfig`].
///
/// The files should be structured as follows:
/// cert.pem: The certificate file.
/// key.pem: The private key file.
///
/// The returned configuration advertises the `h2` and `http/1.1` ALPN
/// protocols, in this preference order.
pub fn load_tls_server_config(
    cert_path: &str,
    key_path: &str,
) -> Result<ServerConfig, Box<dyn Error>> {
    // Create a new server config with the certificate chain and private key
    let (cert_chain, key) = load_chain_and_key(cert_path, key_path)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    configure_server_config(&mut config);
    Ok(config)
}

/// Loads the TLS configuration from the files and returns a [`ServerConfig`]
/// together with the [`CertificateReloader`] that serves its certificate.
///
/// Unlike [`load_tls_server_config`], the certificate chain and private
/// key can be read again while the server is running, through
/// [`CertificateReloader::reload`] or [`CertificateReloader::watch`],
/// with every new handshake using the latest certificate. The returned
/// configuration advertises the same ALPN protocols.
pub fn load_reloadable_tls_server_config(
    cert_path: &str,
    key_path: &str,
) -> Result<(ServerConfig, Arc<CertificateReloader>), Box<dyn Error>> {
    let reloader = Arc::new(CertificateReloader::new(cert_path, key_path)?);
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(reloader.clone());
    configure_server_config(&mut config);
    Ok((config, reloader))
}

/// Certificate resolver that serves a certificate chain and private key
/// read from disk, and that can read them again while the server runs.
///
/// The loaded key is kept in an [`ArcSwap`], as done for the routing
/// snapshot, so that a reload publishes the new certificate to every new
/// handshake without disturbing the connections already established. If
/// the files cannot be read, or the key does not match the certificate,
/// the certificate in use is kept.
#[derive(Debug)]
pub struct CertificateReloader {
    cert_path: String,
    key_path: String,
    certified_key: ArcSwap<CertifiedKey>,
    stamps: Mutex<(FileStamp, FileStamp)>,
}

impl CertificateReloader {
    /// Creates a new reloader, reading the certificate chain and the
    /// private key from the given files.
    pub fn new(cert_path: &str, key_path: &str) -> Result<Self, Box<dyn Error>> {
        // Stamp the files before reading them, so that a change made in
        // between is detected (and read again) by the next check
        let stamps = file_stamps(cert_path, key_path)?;
        let certified_key = load_certified_key(cert_path, key_path)?;
        Ok(Self {
            cert_path: cert_path.to_string(),
            key_path: key_path.to_string(),
            certified_key: ArcSwap::from_pointee(certified_key),
            stamps: Mutex::new(stamps),
        })
    }

    /// Reads the certificate chain and the private key again and makes
    /// them the ones served to every new handshake, keeping the ones in
    /// use if they cannot be read or do not match each other.
    pub fn reload(&self) -> Result<(), Box<dyn Error>> {
        // Hold the lock for the whole reload, so that concurrent reloads
        // (on SIGHUP and from the watcher) cannot store the key of one
        // load with the stamps of another
        let mut stamps = self.stamps.lock().unwrap();
        let new_stamps = file_stamps(&self.cert_path, &self.key_path)?;
        let certified_key = load_certified_key(&self.cert_path, &self.key_path)?;
        self.certified_key.store(Arc::new(certified_key));
        *stamps = new_stamps;
        Ok(())
    }

    /// Reloads the certificate chain and the private key if either file
    /// was modified or replaced since they were last read, returning
    /// whether they were reloaded.
    pub fn reload_if_changed(&self) -> Result<bool, Box<dyn Error>> {
        let stamps = file_stamps(&self.cert_path, &self.key_path)?;
        if *self.stamps.lock().unwrap() == stamps {
            return Ok(false);
        }
        self.reload()?;
        Ok(true)
    }

    /// Checks the certificate and key files at the given interval,
    /// reloading them when they change, until the task is dropped.
    ///
    /// Every reload and every failure is logged; on failure the
    /// certificate in use is kept and the files are checked again at
    /// the next interval.
    pub async fn watch(self: Arc<Self>, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);

        // Skip the first tick, which completes immediately, as the
        // files have just been read
        ticker.tick().await;

        loop {
            ticker.tick().await;
            match self.reload_if_changed() {
                Ok(true) => info!(cert = %self.cert_path, "TLS certificate reloaded"),
                Ok(false) => {}
                Err(error) => error!(
                    cert = %self.cert_path,
                    error = %error,
                    "Failed to reload TLS certificate; keeping the previous one"
                ),
            }
        }
    }

    /// Returns the certificate chain and private key currently served.
    pub fn certified_key(&self) -> Arc<CertifiedKey> {
        self.certified_key.load_full()
    }
}

impl ResolvesServerCert for CertificateReloader {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified_key())
    }
}

fn configure_server_config(config: &mut ServerConfig) {
    // Advertise HTTP/2 and HTTP/1.1 via ALPN, in preference order
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    // Allow multiple sessions per client, making it possible to
    // re-use the same TLS connection for multiple HTTP requests
    config.session_storage = ServerSessionMemoryCache::new(256);
}

fn load_chain_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn Error>> {
    // Load the certificate chain from the cert file
    let cert_file = &mut BufReader::new(File::open(cert_path)?);
    let cert_chain = certs(cert_file)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|der| CertificateDer::from_pem(SectionKind::Certificate, der.to_vec()).unwrap())
        .collect::<Vec<_>>();

    // Load the private key from the key file
    let key = PrivateKeyDer::from_pem_file(key_path)?;

    Ok((cert_chain, key))
}

fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, Box<dyn Error>> {
    let (cert_chain, key) = load_chain_and_key(cert_path, key_path)?;
    if cert_chain.is_empty() {
        return Err(format!("No certificate found in {cert_path}").into());
    }

    // Parse the private key with the installed crypto provider, checking
    // that it matches the public key of the certificate
    let provider = CryptoProvider::get_default().ok_or("No crypto provider installed")?;
    Ok(CertifiedKey::from_der(cert_chain, key, provider)?)
}

fn file_stamps(cert_path: &str, key_path: &str) -> Result<(FileStamp, FileStamp), Box<dyn Error>> {
    Ok((file_stamp(cert_path)?, file_stamp(key_path)?))
}

fn file_stamp(path: &str) -> Result<FileStamp, Box<dyn Error>> {
    let resolved = std::fs::canonicalize(path)?;
    let modified = std::fs::metadata(&resolved)?.modified()?;
    Ok((resolved, modified))
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        path::{Path, PathBuf},
    };

    use rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{verify_tls12_signature, verify_tls13_signature},
        pki_types::{ServerName, UnixTime},
        ClientConfig, DigitallySignedStruct, SignatureScheme,
    };
    use tempfile::TempDir;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    /// Server certificate verifier that accepts any certificate, so that
    /// the tests can read the certificate served in a real handshake.
    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let provider = CryptoProvider::get_default().unwrap();
            verify_tls12_signature(
                message,
                cert,
                dss,
                &provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let provider = CryptoProvider::get_default().unwrap();
            verify_tls13_signature(
                message,
                cert,
                dss,
                &provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            let provider = CryptoProvider::get_default().unwrap();
            provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn install_crypto_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn generate_test_certs(dir: &Path) -> (PathBuf, PathBuf) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.join("test.cert.pem");
        let key_path = dir.join("test.key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    fn read_cert_chain(path: &Path) -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_file_iter(path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn set_modified_later(path: &Path) {
        // Move the modification time forward, so that a rewrite is seen
        // even on file systems with a coarse timestamp granularity
        let file = File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(60))
            .unwrap();
    }

    fn new_reloader(cert_path: &Path, key_path: &Path) -> CertificateReloader {
        CertificateReloader::new(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap()
    }

    async fn peer_certificate(address: SocketAddr) -> CertificateDer<'static> {
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(address).await.unwrap();
        let stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        let (_, connection) = stream.get_ref();
        connection.peer_certificates().unwrap()[0]
            .clone()
            .into_owned()
    }

    #[test]
    fn test_load_tls_server_config() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let config =
            load_tls_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
                .unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn test_load_tls_server_config_invalid_cert() {
        let result = load_tls_server_config("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_tls_server_config_invalid_key() {
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, _) = generate_test_certs(temp_dir.path());

        let result = load_tls_server_config(cert_path.to_str().unwrap(), "/nonexistent/key.pem");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_reloadable_tls_server_config() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let (config, reloader) = load_reloadable_tls_server_config(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
    }

    #[test]
    fn test_load_reloadable_tls_server_config_invalid_cert() {
        install_crypto_provider();
        let result =
            load_reloadable_tls_server_config("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(result.is_err());
    }

    #[test]
    fn test_certificate_reloader_new() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let reloader = new_reloader(&cert_path, &key_path);
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
    }

    #[test]
    fn test_certificate_reloader_new_key_mismatch() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let other_dir = TempDir::new().unwrap();
        let (cert_path, _) = generate_test_certs(temp_dir.path());
        let (_, other_key_path) = generate_test_certs(other_dir.path());

        let result = CertificateReloader::new(
            cert_path.to_str().unwrap(),
            other_key_path.to_str().unwrap(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_certificate_reloader_reload() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        let before = reloader.certified_key().cert.clone();

        generate_test_certs(temp_dir.path());
        reloader.reload().unwrap();
        assert_ne!(reloader.certified_key().cert, before);
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
    }

    #[test]
    fn test_certificate_reloader_reload_invalid_cert() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        let before = reloader.certified_key().cert.clone();

        std::fs::write(&cert_path, "invalid").unwrap();
        assert!(reloader.reload().is_err());
        assert_eq!(reloader.certified_key().cert, before);
    }

    #[test]
    fn test_certificate_reloader_reload_key_mismatch() {
        // Replace only the certificate, as seen half-way through a renewal
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let other_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let (other_cert_path, _) = generate_test_certs(other_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        let before = reloader.certified_key().cert.clone();

        std::fs::copy(&other_cert_path, &cert_path).unwrap();
        assert!(reloader.reload().is_err());
        assert_eq!(reloader.certified_key().cert, before);
    }

    #[test]
    fn test_certificate_reloader_reload_missing() {
        // Fail with the lock held, then check that a later reload succeeds
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        let before = reloader.certified_key().cert.clone();

        std::fs::remove_file(&cert_path).unwrap();
        assert!(reloader.reload().is_err());
        assert_eq!(reloader.certified_key().cert, before);

        generate_test_certs(temp_dir.path());
        reloader.reload().unwrap();
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
    }

    #[test]
    fn test_certificate_reloader_reload_concurrent() {
        // Renew the files while another reload holds the lock, so that
        // this reload must read them only once that one is done
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = Arc::new(new_reloader(&cert_path, &key_path));

        let stamps = reloader.stamps.lock().unwrap();
        let thread = std::thread::spawn({
            let reloader = reloader.clone();
            move || reloader.reload().is_ok()
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!thread.is_finished());
        generate_test_certs(temp_dir.path());
        drop(stamps);

        assert!(thread.join().unwrap());
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
        assert!(!reloader.reload_if_changed().unwrap());
    }

    #[test]
    fn test_certificate_reloader_reload_if_changed() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        assert!(!reloader.reload_if_changed().unwrap());

        generate_test_certs(temp_dir.path());
        set_modified_later(&cert_path);
        set_modified_later(&key_path);
        assert!(reloader.reload_if_changed().unwrap());
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
        assert!(!reloader.reload_if_changed().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn test_certificate_reloader_reload_if_changed_symlink() {
        // Point the links to new files, as Let's Encrypt does on renewal
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let first_dir = TempDir::new().unwrap();
        let second_dir = TempDir::new().unwrap();
        let (first_cert_path, first_key_path) = generate_test_certs(first_dir.path());
        let (second_cert_path, second_key_path) = generate_test_certs(second_dir.path());
        let cert_link = temp_dir.path().join("cert.pem");
        let key_link = temp_dir.path().join("key.pem");
        std::os::unix::fs::symlink(&first_cert_path, &cert_link).unwrap();
        std::os::unix::fs::symlink(&first_key_path, &key_link).unwrap();
        let reloader = new_reloader(&cert_link, &key_link);

        std::fs::remove_file(&cert_link).unwrap();
        std::fs::remove_file(&key_link).unwrap();
        std::os::unix::fs::symlink(&second_cert_path, &cert_link).unwrap();
        std::os::unix::fs::symlink(&second_key_path, &key_link).unwrap();
        assert!(reloader.reload_if_changed().unwrap());
        assert_eq!(
            reloader.certified_key().cert,
            read_cert_chain(&second_cert_path)
        );
    }

    #[test]
    fn test_certificate_reloader_reload_if_changed_missing() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = new_reloader(&cert_path, &key_path);
        let before = reloader.certified_key().cert.clone();

        std::fs::remove_file(&cert_path).unwrap();
        assert!(reloader.reload_if_changed().is_err());
        assert_eq!(reloader.certified_key().cert, before);
    }

    #[tokio::test]
    async fn test_certificate_reloader_watch() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = Arc::new(new_reloader(&cert_path, &key_path));
        let before = reloader.certified_key().cert.clone();
        let watcher = tokio::spawn(reloader.clone().watch(Duration::from_millis(10)));

        generate_test_certs(temp_dir.path());
        set_modified_later(&cert_path);
        set_modified_later(&key_path);
        let reloaded = tokio::time::timeout(Duration::from_secs(5), async {
            while reloader.certified_key().cert == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        watcher.abort();
        assert!(reloaded.is_ok());
        assert_eq!(reloader.certified_key().cert, read_cert_chain(&cert_path));
    }

    #[tokio::test]
    async fn test_certificate_reloader_watch_invalid_cert() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let reloader = Arc::new(new_reloader(&cert_path, &key_path));
        let before = reloader.certified_key().cert.clone();
        let watcher = tokio::spawn(reloader.clone().watch(Duration::from_millis(10)));

        std::fs::write(&cert_path, "invalid").unwrap();
        set_modified_later(&cert_path);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!watcher.is_finished());
        watcher.abort();
        assert_eq!(reloader.certified_key().cert, before);
    }

    #[tokio::test]
    async fn test_certificate_reloader_resolve() {
        // Serve two real handshakes, reloading the certificate in between
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());
        let (config, reloader) = load_reloadable_tls_server_config(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        let before = peer_certificate(address).await;
        assert_eq!(vec![before.clone()], read_cert_chain(&cert_path));

        generate_test_certs(temp_dir.path());
        reloader.reload().unwrap();
        let after = peer_certificate(address).await;
        server.abort();
        assert_ne!(after, before);
        assert_eq!(vec![after], read_cert_chain(&cert_path));
    }

    #[test]
    fn test_load_chain_and_key() {
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let (chain, _key) =
            load_chain_and_key(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn test_load_chain_and_key_invalid_path() {
        let result = load_chain_and_key("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_certified_key() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let certified_key =
            load_certified_key(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
        assert_eq!(certified_key.cert, read_cert_chain(&cert_path));
        assert!(certified_key.keys_match().is_ok());
    }

    #[test]
    fn test_load_certified_key_invalid_cert() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        std::fs::write(&cert_path, "invalid").unwrap();
        let result = load_certified_key(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert_eq!(
            result.unwrap_err().to_string(),
            format!("No certificate found in {}", cert_path.to_str().unwrap())
        );
    }

    #[test]
    fn test_load_certified_key_invalid_key() {
        install_crypto_provider();
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        std::fs::write(&key_path, "invalid").unwrap();
        let result = load_certified_key(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(result.is_err());
    }

    #[test]
    fn test_file_stamps() {
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, key_path) = generate_test_certs(temp_dir.path());

        let (cert_stamp, key_stamp) =
            file_stamps(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
        assert_eq!(cert_stamp.0, std::fs::canonicalize(&cert_path).unwrap());
        assert_eq!(key_stamp.0, std::fs::canonicalize(&key_path).unwrap());
    }

    #[test]
    fn test_file_stamp() {
        let temp_dir = TempDir::new().unwrap();
        let (cert_path, _) = generate_test_certs(temp_dir.path());
        let before = file_stamp(cert_path.to_str().unwrap()).unwrap();

        set_modified_later(&cert_path);
        let after = file_stamp(cert_path.to_str().unwrap()).unwrap();
        assert_eq!(after.0, before.0);
        assert!(after.1 > before.1);
    }

    #[test]
    fn test_file_stamp_missing() {
        let result = file_stamp("/nonexistent/cert.pem");
        assert!(result.is_err());
    }
}
