//! TLS certificate and key loading for the HTTPS listener.
//!
//! The server terminates TLS on the front-side connection and negotiates
//! either HTTP/2 or HTTP/1.1 via ALPN. This module reads PEM certificate
//! chains and private keys from disk and builds the rustls server
//! configuration used by the listener.

use std::{error::Error, fs::File, io::BufReader};

use rustls::{
    pki_types::{
        pem::{PemObject, SectionKind},
        CertificateDer, PrivateKeyDer,
    },
    server::ServerSessionMemoryCache,
    ServerConfig,
};
use rustls_pemfile::certs;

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

    // Advertise HTTP/2 and HTTP/1.1 via ALPN, in preference order
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    // Allow multiple sessions per client, making it possible to
    // re-use the same TLS connection for multiple HTTP requests
    config.session_storage = ServerSessionMemoryCache::new(256);
    Ok(config)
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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;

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
}
