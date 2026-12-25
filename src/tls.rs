//! Native TLS 1.3 / mTLS configuration helpers powered by `rustls` (ring backend).
//!
//! Shared across Anvil's HTTP/1.1 API, Binary TCP RPC / Replication plane, and
//! PostgreSQL Wire v3 (`SSLRequest`) CDC client.

use crate::error::{BankError, BankResult, ErrorCode};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, OnceLock};

static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// Return the shared `ring` `CryptoProvider` (explicitly passed to `rustls` builders).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PROVIDER.get_or_init(|| {
        #[allow(deprecated)]
        let p = rustls::crypto::ring::default_provider();
        Arc::new(p)
    }))
}

/// Load a PEM certificate chain from disk.
pub fn load_certs_from_pem(path: &Path) -> BankResult<Vec<CertificateDer<'static>>> {
    let f = File::open(path).map_err(|e| {
        BankError::new(
            ErrorCode::StorageIo,
            format!("failed to open TLS certificate '{}': {e}", path.display()),
        )
    })?;
    let mut rd = BufReader::new(f);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut rd)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("failed to parse PEM certificates '{}': {e}", path.display()),
            )
        })?;
    if certs.is_empty() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("no PEM certificates found in '{}'", path.display()),
        ));
    }
    Ok(certs)
}

/// Load a PEM private key (PKCS#8, RSA, or SEC1 EC) from disk.
pub fn load_private_key_from_pem(path: &Path) -> BankResult<PrivateKeyDer<'static>> {
    let f = File::open(path).map_err(|e| {
        BankError::new(
            ErrorCode::StorageIo,
            format!("failed to open TLS private key '{}': {e}", path.display()),
        )
    })?;
    let mut rd = BufReader::new(f);
    rustls_pemfile::private_key(&mut rd)
        .map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("failed to parse PEM private key '{}': {e}", path.display()),
            )
        })?
        .ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("no private key found in '{}'", path.display()),
            )
        })
}

/// Build a `rustls::ServerConfig` from PEM cert & key files, with optional
/// mTLS client certificate CA verification (`client_ca_pem`).
pub fn build_server_tls_config(
    cert_pem: &Path,
    key_pem: &Path,
    client_ca_pem: Option<&Path>,
) -> BankResult<Arc<ServerConfig>> {
    let provider = crypto_provider();
    let certs = load_certs_from_pem(cert_pem)?;
    let key = load_private_key_from_pem(key_pem)?;

    let cfg = if let Some(ca_path) = client_ca_pem {
        let mut roots = RootCertStore::empty();
        for ca in load_certs_from_pem(ca_path)? {
            roots.add(ca).map_err(|e| {
                BankError::new(ErrorCode::InvalidInput, format!("invalid client CA cert: {e}"))
            })?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("failed to build mTLS client verifier: {e}"),
            )
        })?;
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| {
                BankError::new(ErrorCode::InvalidInput, format!("TLS 1.3 protocol config error: {e}"))
            })?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("failed to build mTLS server config: {e}"),
                )
            })?
    } else {
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| {
                BankError::new(ErrorCode::InvalidInput, format!("TLS 1.3 protocol config error: {e}"))
            })?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("failed to build TLS server config: {e}"),
                )
            })?
    };

    Ok(Arc::new(cfg))
}

/// Build a strict TLS 1.3 `rustls::ClientConfig`.
/// When `ca_pem` is provided, trusts ONLY that private CA bundle (strict private CA pinning);
/// otherwise trusts Mozilla's `webpki-roots`. Supports optional mTLS client identity.
pub fn build_client_tls_config(
    ca_pem: Option<&Path>,
    client_cert_key: Option<(&Path, &Path)>,
) -> BankResult<Arc<ClientConfig>> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = ca_pem {
        for ca in load_certs_from_pem(ca_path)? {
            roots.add(ca).map_err(|e| {
                BankError::new(ErrorCode::InvalidInput, format!("invalid CA cert: {e}"))
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            BankError::new(ErrorCode::InvalidInput, format!("TLS 1.3 protocol config error: {e}"))
        })?
        .with_root_certificates(roots);
    let cfg = if let Some((cert_path, key_path)) = client_cert_key {
        let certs = load_certs_from_pem(cert_path)?;
        let key = load_private_key_from_pem(key_path)?;
        builder.with_client_auth_cert(certs, key).map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("failed to configure mTLS client cert: {e}"),
            )
        })?
    } else {
        builder.with_no_client_auth()
    };

    Ok(Arc::new(cfg))
}

/// Convert a hostname or IP string into a `rustls` `ServerName<'static>`.
pub fn parse_server_name(host: &str) -> BankResult<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("invalid TLS server name '{host}'"),
        )
    })
}
