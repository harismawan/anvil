//! Native Post-Quantum TLS 1.3 / mTLS configuration helpers powered by `rustls`
//! (`aws-lc-rs` backend with hybrid `X25519MLKEM768` preferred).
//!
//! Shared across Anvil's HTTP/1.1 API, Binary TCP RPC / Replication plane, and
//! PostgreSQL Wire v3 (`SSLRequest`) CDC client.

use crate::error::{BankError, BankResult, ErrorCode};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::sync::{Arc, OnceLock};

static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// Return the shared `aws-lc-rs` `CryptoProvider` (explicitly passed to `rustls` builders,
/// preferring hybrid post-quantum `X25519MLKEM768` key exchange for TLS 1.3).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PROVIDER.get_or_init(|| {
        let p = rustls::crypto::aws_lc_rs::default_provider();
        Arc::new(p)
    }))
}

fn map_pem_error(kind: &str, path: &Path, err: PemError) -> BankError {
    match err {
        PemError::Io(io_err) => BankError::new(
            ErrorCode::StorageIo,
            format!("failed to read TLS {kind} '{}': {io_err}", path.display()),
        ),
        other => BankError::new(
            ErrorCode::InvalidInput,
            format!("failed to parse PEM {kind} '{}': {other}", path.display()),
        ),
    }
}

/// Load a PEM certificate chain from disk via `rustls-pki-types` (`PemObject`).
pub fn load_certs_from_pem(path: &Path) -> BankResult<Vec<CertificateDer<'static>>> {
    let iter =
        CertificateDer::pem_file_iter(path).map_err(|e| map_pem_error("certificate", path, e))?;
    let certs: Vec<CertificateDer<'static>> = iter
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_pem_error("certificate", path, e))?;
    if certs.is_empty() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("no PEM certificates found in '{}'", path.display()),
        ));
    }
    Ok(certs)
}

/// Load a single PEM private key (PKCS#8, RSA, or SEC1 EC) from disk via `rustls-pki-types` (`PemObject`).
///
/// Scans the entire file so trailing malformed PEM sections or accidental duplicate private keys
/// are rejected rather than silently ignored, while non-key sections (e.g., certificates in a
/// combined bundle) are skipped.
pub fn load_private_key_from_pem(path: &Path) -> BankResult<PrivateKeyDer<'static>> {
    let iter =
        PrivateKeyDer::pem_file_iter(path).map_err(|e| map_pem_error("private key", path, e))?;
    let mut keys = iter
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_pem_error("private key", path, e))?;
    match keys.len() {
        0 => Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("no PEM private key found in '{}'", path.display()),
        )),
        1 => Ok(keys.pop().unwrap()),
        n => Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "expected exactly 1 PEM private key in '{}', found {n}",
                path.display()
            ),
        )),
    }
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

    let base_builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("TLS 1.3 protocol config error: {e}"),
            )
        })?;

    let cfg = if let Some(ca_path) = client_ca_pem {
        let mut roots = RootCertStore::empty();
        for ca in load_certs_from_pem(ca_path)? {
            roots.add(ca).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid client CA cert: {e}"),
                )
            })?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("failed to build mTLS client verifier: {e}"),
                )
            })?;
        base_builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("failed to build mTLS server config: {e}"),
                )
            })?
    } else {
        base_builder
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
            BankError::new(
                ErrorCode::InvalidInput,
                format!("TLS 1.3 protocol config error: {e}"),
            )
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

/// Validated server TLS PEM paths: `(cert_pem, key_pem, optional_client_ca_pem)`.
pub type ValidatedServerTlsPaths<'a> = (&'a Path, &'a Path, Option<&'a Path>);

/// Validated private-CA client TLS PEM paths: `(ca_pem, optional_client_cert_key)`.
pub type ValidatedClientTlsPaths<'a> = (&'a Path, Option<(&'a Path, &'a Path)>);

/// Validate fail-closed server TLS pairing (`cert` + `key` together; `client_ca` requires both).
pub fn validate_server_tls_paths<'a>(
    cert: Option<&'a Path>,
    key: Option<&'a Path>,
    client_ca: Option<&'a Path>,
    label_prefix: &str,
) -> BankResult<Option<ValidatedServerTlsPaths<'a>>> {
    let client_ca_key = if label_prefix.ends_with('-') {
        "client-ca"
    } else {
        "client_ca"
    };
    if client_ca.is_some() && (cert.is_none() || key.is_none()) {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "{label_prefix}{client_ca_key} requires both {label_prefix}cert and {label_prefix}key (refusing cleartext fail-open)"
            ),
        ));
    }
    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some((c, k, client_ca))),
        (None, None) => Ok(None),
        _ => Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("{label_prefix}cert and {label_prefix}key must be provided together"),
        )),
    }
}

/// Validate and build an optional TLS 1.3 / mTLS `ServerConfig`.
pub fn build_optional_server_tls(
    cert: Option<&Path>,
    key: Option<&Path>,
    client_ca: Option<&Path>,
    label_prefix: &str,
) -> BankResult<Option<Arc<ServerConfig>>> {
    match validate_server_tls_paths(cert, key, client_ca, label_prefix)? {
        Some((c, k, ca)) => build_server_tls_config(c, k, ca).map(Some),
        None => Ok(None),
    }
}

/// Validate fail-closed private-CA client TLS options (`cert`/`key` paired, `ca` mandatory
/// whenever `cert`/`key`/`server_name` is set, and upfront SNI `parse_server_name` check).
pub fn validate_private_client_tls<'a>(
    ca: Option<&'a Path>,
    cert: Option<&'a Path>,
    key: Option<&'a Path>,
    server_name: Option<&str>,
    label_prefix: &str,
) -> BankResult<Option<ValidatedClientTlsPaths<'a>>> {
    let client_id = match (cert, key) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("{label_prefix}cert and {label_prefix}key must be provided together"),
            ));
        }
    };
    let server_name_key = if label_prefix.ends_with('-') {
        "server-name"
    } else {
        "server_name"
    };
    if (client_id.is_some() || server_name.is_some()) && ca.is_none() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "{label_prefix}ca is required when configuring {label_prefix}cert, {label_prefix}key, or {label_prefix}{server_name_key} (refusing public WebPKI fallback or silent plaintext)"
            ),
        ));
    }
    if let Some(sni) = server_name {
        parse_server_name(sni).map_err(|e| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid {label_prefix}{server_name_key} '{sni}': {e}"),
            )
        })?;
    }
    Ok(ca.map(|ca_path| (ca_path, client_id)))
}

/// Validate and build an optional private-CA TLS 1.3 / mTLS `ClientConfig`.
pub fn build_optional_private_client_tls(
    ca: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
    server_name: Option<&str>,
    label_prefix: &str,
) -> BankResult<Option<Arc<ClientConfig>>> {
    match validate_private_client_tls(ca, cert, key, server_name, label_prefix)? {
        Some((ca_path, client_id)) => build_client_tls_config(Some(ca_path), client_id).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anvil_tls_pem_test_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    const CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
AQIDBA==\n\
-----END CERTIFICATE-----\n";

    const PKCS8_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
BQYHCA==\n\
-----END PRIVATE KEY-----\n";

    const PKCS1_KEY_PEM: &str = "\
-----BEGIN RSA PRIVATE KEY-----\n\
CQoLDA==\n\
-----END RSA PRIVATE KEY-----\n";

    const SEC1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----\n\
DQ4PEA==\n\
-----END EC PRIVATE KEY-----\n";

    #[test]
    fn test_load_certs_from_pem_valid_and_error_cases() {
        let dir = temp_test_dir("certs");

        // Missing file & directory map to StorageIo
        let missing = dir.join("missing.pem");
        assert_eq!(
            load_certs_from_pem(&missing).unwrap_err().code,
            ErrorCode::StorageIo
        );
        assert_eq!(
            load_certs_from_pem(&dir).unwrap_err().code,
            ErrorCode::StorageIo
        );

        // Empty file & key-only file map to InvalidInput
        let empty = dir.join("empty.pem");
        fs::write(&empty, b"").unwrap();
        assert_eq!(
            load_certs_from_pem(&empty).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let key_only = dir.join("key_only.pem");
        fs::write(&key_only, PKCS8_KEY_PEM).unwrap();
        assert_eq!(
            load_certs_from_pem(&key_only).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Malformed PEM framing & invalid base64 map to InvalidInput
        let malformed = dir.join("malformed.pem");
        fs::write(&malformed, "-----BEGIN CERTIFICATE-----\nAQIDBA==\n").unwrap();
        assert_eq!(
            load_certs_from_pem(&malformed).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let bad_b64 = dir.join("bad_b64.pem");
        fs::write(
            &bad_b64,
            "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert_eq!(
            load_certs_from_pem(&bad_b64).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Multi-cert chain + combined cert/key bundle skip non-cert sections
        let chain = dir.join("chain.pem");
        fs::write(
            &chain,
            format!("comment line\n{CERT_PEM}\n{PKCS8_KEY_PEM}\n{CERT_PEM}"),
        )
        .unwrap();
        let certs = load_certs_from_pem(&chain).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
        assert_eq!(certs[1].as_ref(), &[1, 2, 3, 4]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_private_key_from_pem_formats_and_hardening() {
        let dir = temp_test_dir("keys");

        // Missing file & directory map to StorageIo
        let missing = dir.join("missing.key");
        assert_eq!(
            load_private_key_from_pem(&missing).unwrap_err().code,
            ErrorCode::StorageIo
        );
        assert_eq!(
            load_private_key_from_pem(&dir).unwrap_err().code,
            ErrorCode::StorageIo
        );

        // Empty & cert-only files map to InvalidInput
        let empty = dir.join("empty.key");
        fs::write(&empty, b"").unwrap();
        assert_eq!(
            load_private_key_from_pem(&empty).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let cert_only = dir.join("cert_only.pem");
        fs::write(&cert_only, CERT_PEM).unwrap();
        assert_eq!(
            load_private_key_from_pem(&cert_only).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // PKCS#8, PKCS#1 (RSA), and SEC1 (EC) keys all load cleanly
        let pkcs8 = dir.join("pkcs8.pem");
        fs::write(&pkcs8, PKCS8_KEY_PEM).unwrap();
        assert!(matches!(
            load_private_key_from_pem(&pkcs8).unwrap(),
            PrivateKeyDer::Pkcs8(k) if k.secret_pkcs8_der() == [5, 6, 7, 8]
        ));

        let pkcs1 = dir.join("pkcs1.pem");
        fs::write(&pkcs1, PKCS1_KEY_PEM).unwrap();
        assert!(matches!(
            load_private_key_from_pem(&pkcs1).unwrap(),
            PrivateKeyDer::Pkcs1(k) if k.secret_pkcs1_der() == [9, 10, 11, 12]
        ));

        let sec1 = dir.join("sec1.pem");
        fs::write(&sec1, SEC1_KEY_PEM).unwrap();
        assert!(matches!(
            load_private_key_from_pem(&sec1).unwrap(),
            PrivateKeyDer::Sec1(k) if k.secret_sec1_der() == [13, 14, 15, 16]
        ));

        // Combined cert + single key bundle skips certificate and loads the key
        let bundle = dir.join("bundle.pem");
        fs::write(&bundle, format!("{CERT_PEM}\n{PKCS8_KEY_PEM}\n{CERT_PEM}")).unwrap();
        assert!(matches!(
            load_private_key_from_pem(&bundle).unwrap(),
            PrivateKeyDer::Pkcs8(k) if k.secret_pkcs8_der() == [5, 6, 7, 8]
        ));

        // Duplicate private keys & trailing corrupt PEM section are rejected
        let dup = dir.join("dup.pem");
        fs::write(&dup, format!("{PKCS8_KEY_PEM}\n{PKCS1_KEY_PEM}")).unwrap();
        assert_eq!(
            load_private_key_from_pem(&dup).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let trailing_corrupt = dir.join("trailing_corrupt.pem");
        fs::write(
            &trailing_corrupt,
            format!("{PKCS8_KEY_PEM}\n-----BEGIN PRIVATE KEY-----\ntruncated"),
        )
        .unwrap();
        assert_eq!(
            load_private_key_from_pem(&trailing_corrupt)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_crypto_provider_prefers_post_quantum_x25519_mlkem768() {
        let provider = crypto_provider();
        let first_kx = provider
            .kx_groups
            .first()
            .expect("crypto provider must expose at least one key exchange group");
        assert_eq!(first_kx.name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(
            !provider.cipher_suites.is_empty(),
            "crypto provider must expose TLS 1.3 cipher suites"
        );
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|cs| cs.version() == &rustls::version::TLS13),
            "only TLS 1.3 cipher suites should be compiled in"
        );
    }
}
