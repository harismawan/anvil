//! Zero-dependency pure-Rust strict TOML configuration loader for Anvil.
//!
//! Supports a single unified `anvil.toml` file across all Anvil daemons
//! (`anvil-server`, `anvil-router`, `anvil-cdc`) with strict fail-closed validation:
//! - Rejects unknown sections, unknown keys, duplicate sections, duplicate keys,
//!   type mismatches, malformed escapes, and NUL/control characters.
//! - Forbids inline plaintext secrets (`api_token`, `admin_token`, `replication_token`,
//!   `shard_admin_token`, `auth_token`, `dsn`, `pg_dsn`, `password`) in config files —
//!   secrets must be supplied via `*_file` secret pointers (Kubernetes Secrets / Vault)
//!   or `ANVIL_*` environment variables.
//! - Precedence across all binaries: `CLI flags > Environment Variables > Config file > Defaults`.

use crate::cdc::pg_wire::PgConfig;
use crate::cluster::replication::{NodeRole, validate_replication_quorum};
use crate::cluster::shard::ShardStrategy;
use crate::engine::RetentionMode;
use crate::error::{BankError, BankResult, ErrorCode};
use crate::protocol::NetEndpoint;
use crate::storage::wal::SyncPolicy;
use crate::tls::{validate_private_client_tls, validate_server_tls_paths};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Hard safety limit on config file size (1 MiB) to prevent memory exhaustion.
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
/// Hard safety limit on secret file size (`*_token_file`, `dsn_file`: 64 KiB).
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
/// Maximum array elements allowed in a single TOML array key.
const MAX_ARRAY_ITEMS: usize = 4_096;

/// Valid `PgPool` sizing bounds shared across TOML config, env vars, CLI flags, and router runtime.
pub const MIN_PG_POOL_SIZE: usize = 1;
pub const MAX_PG_POOL_SIZE: usize = 256;
pub const DEFAULT_PG_POOL_SIZE: usize = 16;

/// Unified top-level configuration parsed from one `anvil.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnvilConfig {
    pub server: ServerFileConfig,
    pub router: RouterFileConfig,
    pub cdc: CdcFileConfig,
}

// ============================================================================
// `anvil-server` Configuration Sections (`[server.*]`)
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerFileConfig {
    pub storage: ServerStorageConfig,
    pub network: ServerNetworkConfig,
    pub tls: ServerTlsFileConfig,
    pub replication: ServerReplicationFileConfig,
    pub auth: ServerAuthFileConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerStorageConfig {
    pub data_dir: Option<PathBuf>,
    pub in_memory: Option<bool>,
    pub sync: Option<String>,
    pub retention_mode: Option<String>,
    pub max_hot_transfers: Option<usize>,
    pub hot_retain: Option<usize>,
    pub auto_compact_tables: Option<usize>,
    pub max_group_commit: Option<usize>,
    pub checkpoint_on_exit: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerNetworkConfig {
    pub http_addr: Option<String>,
    pub bin_addr: Option<String>,
    pub admin_http_addr: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerTlsFileConfig {
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerReplicationFileConfig {
    pub role: Option<String>,
    pub term: Option<u64>,
    pub replica_id: Option<u64>,
    pub leader_addr: Option<String>,
    pub leader_tls_ca: Option<PathBuf>,
    pub leader_tls_cert: Option<PathBuf>,
    pub leader_tls_key: Option<PathBuf>,
    pub leader_tls_server_name: Option<String>,
    pub allowed_replicas: Option<Vec<u64>>,
    pub min_sync_replicas: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerAuthFileConfig {
    pub api_token_file: Option<PathBuf>,
    pub admin_token_file: Option<PathBuf>,
    pub replication_token_file: Option<PathBuf>,
}

// ============================================================================
// `anvil-router` Configuration Sections (`[router]`, `[router.*]`)
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterFileConfig {
    pub shards: Option<Vec<String>>,
    pub http_addr: Option<String>,
    pub admin_http_addr: Option<String>,
    pub coord_dir: Option<PathBuf>,
    pub strategy: Option<String>,
    pub virtual_buckets: Option<u16>,
    pub health_interval_ms: Option<u64>,
    pub recovery_interval_ms: Option<u64>,
    pub allowed_shard_ips: Option<Vec<IpAddr>>,
    pub tls: ServerTlsFileConfig,
    pub shard_tls: ClientTlsFileConfig,
    pub postgres: RouterPostgresFileConfig,
    pub auth: RouterAuthFileConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientTlsFileConfig {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterPostgresFileConfig {
    pub dsn_file: Option<PathBuf>,
    pub pool_size: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterAuthFileConfig {
    pub api_token_file: Option<PathBuf>,
    pub admin_token_file: Option<PathBuf>,
    pub shard_admin_token_file: Option<PathBuf>,
}

// ============================================================================
// `anvil-cdc` Configuration Sections (`[cdc]`, `[cdc.*]`)
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdcFileConfig {
    pub anvil_addrs: Option<Vec<String>>,
    pub shard_id: Option<u32>,
    pub consumer_id: Option<u64>,
    pub batch_frames: Option<u32>,
    pub init_schema: Option<bool>,
    pub anvil_tls: ClientTlsFileConfig,
    pub postgres: CdcPostgresFileConfig,
    pub auth: CdcAuthFileConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdcPostgresFileConfig {
    pub dsn_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdcAuthFileConfig {
    pub replication_token_file: Option<PathBuf>,
    pub admin_token_file: Option<PathBuf>,
    pub api_token_file: Option<PathBuf>,
    pub auth_token_file: Option<PathBuf>,
}

// ============================================================================
// Public Loaders & Secret File Helper
// ============================================================================

impl AnvilConfig {
    /// Load and strictly validate an `anvil.toml` file from disk (bounded to 1 MiB).
    pub fn load_file(path: &Path) -> BankResult<Self> {
        let content = read_bounded_utf8(path, MAX_CONFIG_FILE_BYTES, "config file")?;
        Self::parse_toml(&content)
    }

    /// Parse and strictly validate unified `anvil.toml` content.
    pub fn parse_toml(input: &str) -> BankResult<Self> {
        let tables = parse_toml_tables(input)?;
        let mut cfg = Self::default();

        for (section, entries) in tables {
            match section.as_str() {
                "server.storage" => populate_server_storage(&mut cfg.server.storage, entries)?,
                "server.network" => populate_server_network(&mut cfg.server.network, entries)?,
                "server.tls" => populate_server_tls("server.tls", &mut cfg.server.tls, entries)?,
                "server.replication" => {
                    populate_server_replication(&mut cfg.server.replication, entries)?
                }
                "server.auth" => populate_server_auth(&mut cfg.server.auth, entries)?,
                "router" => populate_router_root(&mut cfg.router, entries)?,
                "router.tls" => populate_server_tls("router.tls", &mut cfg.router.tls, entries)?,
                "router.shard_tls" => {
                    populate_client_tls("router.shard_tls", &mut cfg.router.shard_tls, entries)?
                }
                "router.postgres" => populate_router_postgres(&mut cfg.router.postgres, entries)?,
                "router.auth" => populate_router_auth(&mut cfg.router.auth, entries)?,
                "cdc" => populate_cdc_root(&mut cfg.cdc, entries)?,
                "cdc.anvil_tls" => {
                    populate_client_tls("cdc.anvil_tls", &mut cfg.cdc.anvil_tls, entries)?
                }
                "cdc.postgres" => populate_cdc_postgres(&mut cfg.cdc.postgres, entries)?,
                "cdc.auth" => populate_cdc_auth(&mut cfg.cdc.auth, entries)?,
                other => {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("unknown TOML config section '[{other}]'"),
                    ));
                }
            }
        }

        // Cross-field structural validation (catches invalid config values early on any daemon)
        if cfg.server.storage.in_memory == Some(true) && cfg.server.storage.data_dir.is_some() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[server.storage] cannot combine in_memory = true with data_dir (remove data_dir for volatile mode or set in_memory = false)",
            ));
        }
        if let Some(ref sync) = cfg.server.storage.sync {
            SyncPolicy::parse(sync).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("[server.storage].sync invalid: {e}"),
                )
            })?;
        }
        if let Some(ref mode) = cfg.server.storage.retention_mode {
            RetentionMode::parse(mode, 0).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("[server.storage].retention_mode invalid: {e}"),
                )
            })?;
        }
        let mut is_follower = false;
        if let Some(ref role) = cfg.server.replication.role {
            let parsed = NodeRole::parse(role, 1).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("[server.replication].role invalid: {e}"),
                )
            })?;
            is_follower = !parsed.is_primary();
            if cfg.server.storage.in_memory == Some(true) && is_follower {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "[server.replication].role = 'follower' requires durable WAL (cannot combine with in_memory = true)",
                ));
            }
        }
        if cfg.server.storage.in_memory == Some(true)
            && cfg.server.replication.min_sync_replicas.unwrap_or(0) > 0
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[server.replication].min_sync_replicas > 0 requires durable WAL (cannot combine with in_memory = true)",
            ));
        }
        if cfg.server.storage.max_group_commit == Some(0) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[server.storage].max_group_commit must be >= 1",
            ));
        }
        if cfg.server.replication.term == Some(u64::MAX) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[server.replication].term must be < u64::MAX to preserve failover promotion headroom",
            ));
        }
        if cfg.server.replication.replica_id == Some(0) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[server.replication].replica_id must be non-zero",
            ));
        }
        if let Some(ref leader_addr) = cfg.server.replication.leader_addr {
            NetEndpoint::parse(leader_addr).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("[server.replication].leader_addr invalid: {e}"),
                )
            })?;
        }
        if let Some(ref ids) = cfg.server.replication.allowed_replicas {
            validate_replication_quorum(
                ids,
                cfg.server.replication.min_sync_replicas.unwrap_or(0),
                cfg.server.replication.replica_id,
                is_follower,
                "[server.replication].allowed_replicas",
            )?;
        }
        validate_server_tls_paths(
            cfg.server.tls.cert.as_deref(),
            cfg.server.tls.key.as_deref(),
            cfg.server.tls.client_ca.as_deref(),
            "[server.tls].",
        )?;
        validate_private_client_tls(
            cfg.server.replication.leader_tls_ca.as_deref(),
            cfg.server.replication.leader_tls_cert.as_deref(),
            cfg.server.replication.leader_tls_key.as_deref(),
            cfg.server.replication.leader_tls_server_name.as_deref(),
            "[server.replication].leader_tls_",
        )?;
        validate_server_tls_paths(
            cfg.router.tls.cert.as_deref(),
            cfg.router.tls.key.as_deref(),
            cfg.router.tls.client_ca.as_deref(),
            "[router.tls].",
        )?;
        validate_private_client_tls(
            cfg.router.shard_tls.ca.as_deref(),
            cfg.router.shard_tls.cert.as_deref(),
            cfg.router.shard_tls.key.as_deref(),
            cfg.router.shard_tls.server_name.as_deref(),
            "[router.shard_tls].",
        )?;
        validate_private_client_tls(
            cfg.cdc.anvil_tls.ca.as_deref(),
            cfg.cdc.anvil_tls.cert.as_deref(),
            cfg.cdc.anvil_tls.key.as_deref(),
            cfg.cdc.anvil_tls.server_name.as_deref(),
            "[cdc.anvil_tls].",
        )?;

        if let Some(ref strat) = cfg.router.strategy {
            ShardStrategy::parse(strat, 1).map_err(|e| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("[router].strategy invalid: {e}"),
                )
            })?;
        }
        if cfg.router.virtual_buckets == Some(0) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[router].virtual_buckets must be >= 1",
            ));
        }
        if let Some(n) = cfg.router.postgres.pool_size
            && !(MIN_PG_POOL_SIZE..=MAX_PG_POOL_SIZE).contains(&n)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "[router.postgres].pool_size must be in range {MIN_PG_POOL_SIZE}..={MAX_PG_POOL_SIZE}, got {n}"
                ),
            ));
        }
        if let Some(ref shards) = cfg.router.shards {
            if shards.is_empty() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "[router].shards must not be empty",
                ));
            }
            for (idx, group) in shards.iter().enumerate() {
                if group.contains(',') {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "[router].shards[{idx}] must not contain ','; put each shard group as a separate array item (use '+' for HA replicas within one shard)"
                        ),
                    ));
                }
                NetEndpoint::parse_ha_group(group).map_err(|e| {
                    BankError::new(
                        ErrorCode::InvalidInput,
                        format!("[router].shards[{idx}] invalid: {e}"),
                    )
                })?;
            }
        }
        if let Some(ref ips) = cfg.router.allowed_shard_ips
            && ips.is_empty()
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[router].allowed_shard_ips must not be empty",
            ));
        }
        if let Some(ref addrs) = cfg.cdc.anvil_addrs {
            if addrs.is_empty() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "[cdc].anvil_addrs must not be empty",
                ));
            }
            for (idx, addr) in addrs.iter().enumerate() {
                if addr.contains(',') || addr.contains('+') {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "[cdc].anvil_addrs[{idx}] must be a single HOST:PORT endpoint without ',' or '+'"
                        ),
                    ));
                }
                NetEndpoint::parse(addr.trim()).map_err(|e| {
                    BankError::new(
                        ErrorCode::InvalidInput,
                        format!("[cdc].anvil_addrs[{idx}] invalid endpoint '{addr}': {e}"),
                    )
                })?;
            }
        }
        if cfg.cdc.batch_frames == Some(0) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "[cdc].batch_frames must be >= 1",
            ));
        }

        Ok(cfg)
    }
}

/// Return a non-empty environment variable value (`None` if unset or empty).
pub fn env_non_empty(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.is_empty())
}

/// Pre-scan CLI arguments for `--config <PATH>` (skipping values of `value_flags`
/// and rejecting duplicate `--config` flags fail-closed).
pub fn prescan_config_path(args: &[String], value_flags: &[&str]) -> BankResult<Option<PathBuf>> {
    let mut config_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--config" {
            if config_path.is_some() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "--config may only be specified once",
                ));
            }
            idx += 1;
            let val = args.get(idx).ok_or_else(|| {
                BankError::new(ErrorCode::InvalidInput, "--config requires a file path")
            })?;
            config_path = Some(PathBuf::from(val));
            idx += 1;
        } else if value_flags.contains(&arg) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    Ok(config_path)
}

/// Load [`AnvilConfig`] from `--config <PATH>` (takes precedence) or `ANVIL_CONFIG`
/// environment variable, returning `AnvilConfig::default()` if neither is set.
pub fn load_cli_or_env_config(args: &[String], value_flags: &[&str]) -> BankResult<AnvilConfig> {
    let path = prescan_config_path(args, value_flags)?
        .or_else(|| env_non_empty("ANVIL_CONFIG").map(PathBuf::from));
    match path.as_deref() {
        Some(p) => AnvilConfig::load_file(p).map_err(|e| {
            BankError::new(
                e.code,
                format!("failed to load config '{}': {e}", p.display()),
            )
        }),
        None => Ok(AnvilConfig::default()),
    }
}

/// Resolve a single secret with strict `Env > File` precedence.
pub fn resolve_secret(env_name: &str, file_path: Option<&Path>) -> BankResult<Option<String>> {
    if let Some(v) = env_non_empty(env_name) {
        return Ok(Some(v));
    }
    match file_path {
        Some(p) => read_secret_file(p).map(Some),
        None => Ok(None),
    }
}

/// Resolve a secret with strict `all Env candidates > first configured File` precedence
/// (guarantees setting any env var overrides all config secret files without touching disk).
pub fn resolve_secret_chain(
    env_names: &[&str],
    file_paths: &[Option<&Path>],
) -> BankResult<Option<String>> {
    for &name in env_names {
        if let Some(v) = env_non_empty(name) {
            return Ok(Some(v));
        }
    }
    if let Some(p) = file_paths.iter().flatten().next() {
        return read_secret_file(p).map(Some);
    }
    Ok(None)
}

/// Resolve optional PostgreSQL configuration with strict `CLI > ANVIL_PG_DSN > config dsn_file` precedence.
pub fn resolve_pg_config(
    cli_dsn: Option<String>,
    config_dsn_file: Option<&Path>,
) -> BankResult<Option<PgConfig>> {
    let dsn = match cli_dsn {
        Some(d) => Some(d),
        None => resolve_secret("ANVIL_PG_DSN", config_dsn_file)?,
    };
    dsn.map(|d| PgConfig::parse_dsn(&d)).transpose()
}

/// Parse and range-check a `PgPool` connection count (`1..=256`).
pub fn parse_pg_pool_size(raw: &str, source: &str) -> BankResult<usize> {
    let n: usize = raw.trim().parse().map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("invalid {source} (must be {MIN_PG_POOL_SIZE}..={MAX_PG_POOL_SIZE})"),
        )
    })?;
    if !(MIN_PG_POOL_SIZE..=MAX_PG_POOL_SIZE).contains(&n) {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("{source} must be in range {MIN_PG_POOL_SIZE}..={MAX_PG_POOL_SIZE}"),
        ));
    }
    Ok(n)
}

/// Parse a non-empty list of IPv4/IPv6 addresses for shard allowlisting.
pub fn parse_ip_allowlist<'a>(
    items: impl IntoIterator<Item = &'a str>,
    source: &str,
) -> BankResult<Vec<IpAddr>> {
    let mut ips = Vec::new();
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("empty entry in {source}"),
            ));
        }
        let ip: IpAddr = trimmed.parse().map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid IP '{trimmed}' in {source}"),
            )
        })?;
        ips.push(ip);
    }
    if ips.is_empty() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("{source} requires at least one IP address"),
        ));
    }
    Ok(ips)
}

/// Parse a comma-separated list of non-zero replica IDs for `--allowed-replicas`.
pub fn parse_allowed_replicas_csv(raw: &str) -> BankResult<Vec<u64>> {
    let mut ids = Vec::new();
    for tok in raw.split(',') {
        let trimmed = tok.trim();
        let id: u64 = trimmed.parse().map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid replica id '{tok}' in --allowed-replicas"),
            )
        })?;
        if id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "--allowed-replicas must not contain 0",
            ));
        }
        ids.push(id);
    }
    if ids.is_empty() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            "--allowed-replicas requires at least one replica ID",
        ));
    }
    Ok(ids)
}

/// Read a single-value secret file (`*_token_file`, `dsn_file`), bounded to 64 KiB,
/// stripping optional leading UTF-8 BOM, trimming surrounding ASCII space/tab/CRLF,
/// and rejecting empty files, NUL bytes, or embedded/boundary control characters.
pub fn read_secret_file(path: &Path) -> BankResult<String> {
    let raw = read_bounded_utf8(path, MAX_SECRET_FILE_BYTES, "secret file")?;
    if raw.as_bytes().contains(&0) {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "secret file '{}' must not contain NUL bytes",
                path.display()
            ),
        ));
    }
    let no_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let trimmed = no_bom.trim_matches([' ', '\t', '\r', '\n']);
    if trimmed.is_empty() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("secret file '{}' is empty", path.display()),
        ));
    }
    if trimmed.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "secret file '{}' must contain a single-line secret without embedded newlines",
                path.display()
            ),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "secret file '{}' must not contain control characters",
                path.display()
            ),
        ));
    }
    Ok(trimmed.to_string())
}

fn read_bounded_utf8(path: &Path, limit: u64, label: &str) -> BankResult<String> {
    // Reject FIFOs, sockets, device nodes, and directories before opening (prevents
    // blocking indefinitely on a named pipe with no writer; follows Kubernetes Secret/ConfigMap symlinks).
    let meta = fs::metadata(path).map_err(|e| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("failed to stat {label} '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("{label} '{}' must be a regular file", path.display()),
        ));
    }
    let f = File::open(path).map_err(|e| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("failed to open {label} '{}': {e}", path.display()),
        )
    })?;
    let mut buf = Vec::new();
    f.take(limit + 1).read_to_end(&mut buf).map_err(|e| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("failed to read {label} '{}': {e}", path.display()),
        )
    })?;
    if (buf.len() as u64) > limit {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "{label} '{}' exceeds {limit}-byte safety limit",
                path.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("{label} '{}' is not valid UTF-8", path.display()),
        )
    })
}

// ============================================================================
// Section Populators (Strict Schema + Plaintext Secret Rejection)
// ============================================================================

fn reject_plaintext_secret_or_unknown(section: &str, key: &str) -> BankError {
    match key {
        "api_token" | "admin_token" | "replication_token" | "shard_admin_token" | "auth_token" => {
            BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "plaintext secret '[{section}].{key}' is forbidden in TOML config; use '{key}_file' or the corresponding ANVIL_* environment variable"
                ),
            )
        }
        "dsn" | "pg_dsn" | "password" => BankError::new(
            ErrorCode::InvalidInput,
            format!(
                "plaintext secret '[{section}].{key}' is forbidden in TOML config; use 'dsn_file' or ANVIL_PG_DSN environment variable"
            ),
        ),
        _ => BankError::new(
            ErrorCode::InvalidInput,
            format!("unknown TOML key '{key}' in section '[{section}]'"),
        ),
    }
}

fn populate_server_storage(
    out: &mut ServerStorageConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "data_dir" => {
                out.data_dir = Some(PathBuf::from(
                    v.into_non_empty_string("server.storage", &k)?,
                ))
            }
            "in_memory" => out.in_memory = Some(v.into_bool("server.storage", &k)?),
            "sync" => out.sync = Some(v.into_string("server.storage", &k)?),
            "retention_mode" => out.retention_mode = Some(v.into_string("server.storage", &k)?),
            "max_hot_transfers" => {
                out.max_hot_transfers = Some(v.into_usize("server.storage", &k)?)
            }
            "hot_retain" => out.hot_retain = Some(v.into_usize("server.storage", &k)?),
            "auto_compact_tables" => {
                out.auto_compact_tables = Some(v.into_usize("server.storage", &k)?)
            }
            "max_group_commit" => out.max_group_commit = Some(v.into_usize("server.storage", &k)?),
            "checkpoint_on_exit" => {
                out.checkpoint_on_exit = Some(v.into_bool("server.storage", &k)?)
            }
            _ => return Err(reject_plaintext_secret_or_unknown("server.storage", &k)),
        }
    }
    Ok(())
}

fn populate_server_network(
    out: &mut ServerNetworkConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "http_addr" => out.http_addr = Some(v.into_non_empty_string("server.network", &k)?),
            "bin_addr" => out.bin_addr = Some(v.into_non_empty_string("server.network", &k)?),
            "admin_http_addr" => {
                out.admin_http_addr = Some(v.into_non_empty_string("server.network", &k)?)
            }
            _ => return Err(reject_plaintext_secret_or_unknown("server.network", &k)),
        }
    }
    Ok(())
}

fn populate_server_tls(
    section: &str,
    out: &mut ServerTlsFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "cert" => out.cert = Some(PathBuf::from(v.into_non_empty_string(section, &k)?)),
            "key" => out.key = Some(PathBuf::from(v.into_non_empty_string(section, &k)?)),
            "client_ca" => {
                out.client_ca = Some(PathBuf::from(v.into_non_empty_string(section, &k)?))
            }
            _ => return Err(reject_plaintext_secret_or_unknown(section, &k)),
        }
    }
    Ok(())
}

fn populate_client_tls(
    section: &str,
    out: &mut ClientTlsFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "ca" => out.ca = Some(PathBuf::from(v.into_non_empty_string(section, &k)?)),
            "cert" => out.cert = Some(PathBuf::from(v.into_non_empty_string(section, &k)?)),
            "key" => out.key = Some(PathBuf::from(v.into_non_empty_string(section, &k)?)),
            "server_name" => out.server_name = Some(v.into_non_empty_string(section, &k)?),
            _ => return Err(reject_plaintext_secret_or_unknown(section, &k)),
        }
    }
    Ok(())
}

fn populate_server_replication(
    out: &mut ServerReplicationFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "role" => out.role = Some(v.into_string("server.replication", &k)?),
            "term" => out.term = Some(v.into_u64("server.replication", &k)?),
            "replica_id" => out.replica_id = Some(v.into_u64("server.replication", &k)?),
            "leader_addr" => {
                out.leader_addr = Some(v.into_non_empty_string("server.replication", &k)?)
            }
            "leader_tls_ca" => {
                out.leader_tls_ca = Some(PathBuf::from(
                    v.into_non_empty_string("server.replication", &k)?,
                ))
            }
            "leader_tls_cert" => {
                out.leader_tls_cert = Some(PathBuf::from(
                    v.into_non_empty_string("server.replication", &k)?,
                ))
            }
            "leader_tls_key" => {
                out.leader_tls_key = Some(PathBuf::from(
                    v.into_non_empty_string("server.replication", &k)?,
                ))
            }
            "leader_tls_server_name" => {
                out.leader_tls_server_name =
                    Some(v.into_non_empty_string("server.replication", &k)?)
            }
            "allowed_replicas" => {
                out.allowed_replicas = Some(v.into_u64_vec("server.replication", &k)?)
            }
            "min_sync_replicas" => {
                out.min_sync_replicas = Some(v.into_usize("server.replication", &k)?)
            }
            _ => return Err(reject_plaintext_secret_or_unknown("server.replication", &k)),
        }
    }
    Ok(())
}

fn populate_server_auth(
    out: &mut ServerAuthFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "api_token_file" => {
                out.api_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("server.auth", &k)?))
            }
            "admin_token_file" => {
                out.admin_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("server.auth", &k)?))
            }
            "replication_token_file" => {
                out.replication_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("server.auth", &k)?))
            }
            _ => return Err(reject_plaintext_secret_or_unknown("server.auth", &k)),
        }
    }
    Ok(())
}

fn populate_router_root(
    out: &mut RouterFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "shards" => out.shards = Some(v.into_non_empty_string_vec("router", &k)?),
            "http_addr" => out.http_addr = Some(v.into_non_empty_string("router", &k)?),
            "admin_http_addr" => out.admin_http_addr = Some(v.into_non_empty_string("router", &k)?),
            "coord_dir" => {
                out.coord_dir = Some(PathBuf::from(v.into_non_empty_string("router", &k)?))
            }
            "strategy" => out.strategy = Some(v.into_string("router", &k)?),
            "virtual_buckets" => out.virtual_buckets = Some(v.into_u16("router", &k)?),
            "health_interval_ms" => out.health_interval_ms = Some(v.into_u64("router", &k)?),
            "recovery_interval_ms" => out.recovery_interval_ms = Some(v.into_u64("router", &k)?),
            "allowed_shard_ips" => {
                let raw = v.into_non_empty_string_vec("router", &k)?;
                out.allowed_shard_ips = Some(parse_ip_allowlist(
                    raw.iter().map(String::as_str),
                    "[router].allowed_shard_ips",
                )?);
            }
            _ => return Err(reject_plaintext_secret_or_unknown("router", &k)),
        }
    }
    Ok(())
}

fn populate_router_postgres(
    out: &mut RouterPostgresFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "dsn_file" => {
                out.dsn_file = Some(PathBuf::from(
                    v.into_non_empty_string("router.postgres", &k)?,
                ))
            }
            "pool_size" => out.pool_size = Some(v.into_usize("router.postgres", &k)?),
            _ => return Err(reject_plaintext_secret_or_unknown("router.postgres", &k)),
        }
    }
    Ok(())
}

fn populate_router_auth(
    out: &mut RouterAuthFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "api_token_file" => {
                out.api_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("router.auth", &k)?))
            }
            "admin_token_file" => {
                out.admin_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("router.auth", &k)?))
            }
            "shard_admin_token_file" => {
                out.shard_admin_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("router.auth", &k)?))
            }
            _ => return Err(reject_plaintext_secret_or_unknown("router.auth", &k)),
        }
    }
    Ok(())
}

fn populate_cdc_root(
    out: &mut CdcFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "anvil_addrs" => out.anvil_addrs = Some(v.into_non_empty_string_vec("cdc", &k)?),
            "shard_id" => out.shard_id = Some(v.into_u32("cdc", &k)?),
            "consumer_id" => out.consumer_id = Some(v.into_u64("cdc", &k)?),
            "batch_frames" => out.batch_frames = Some(v.into_u32("cdc", &k)?),
            "init_schema" => out.init_schema = Some(v.into_bool("cdc", &k)?),
            _ => return Err(reject_plaintext_secret_or_unknown("cdc", &k)),
        }
    }
    Ok(())
}

fn populate_cdc_postgres(
    out: &mut CdcPostgresFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "dsn_file" => {
                out.dsn_file = Some(PathBuf::from(v.into_non_empty_string("cdc.postgres", &k)?))
            }
            _ => return Err(reject_plaintext_secret_or_unknown("cdc.postgres", &k)),
        }
    }
    Ok(())
}

fn populate_cdc_auth(
    out: &mut CdcAuthFileConfig,
    entries: BTreeMap<String, TomlValue>,
) -> BankResult<()> {
    for (k, v) in entries {
        match k.as_str() {
            "replication_token_file" => {
                out.replication_token_file =
                    Some(PathBuf::from(v.into_non_empty_string("cdc.auth", &k)?))
            }
            "admin_token_file" => {
                out.admin_token_file = Some(PathBuf::from(v.into_non_empty_string("cdc.auth", &k)?))
            }
            "api_token_file" => {
                out.api_token_file = Some(PathBuf::from(v.into_non_empty_string("cdc.auth", &k)?))
            }
            "auth_token_file" => {
                out.auth_token_file = Some(PathBuf::from(v.into_non_empty_string("cdc.auth", &k)?))
            }
            _ => return Err(reject_plaintext_secret_or_unknown("cdc.auth", &k)),
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust Strict TOML 1.0 Subset Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlValue {
    String(String),
    Int(u64),
    Bool(bool),
    Array(Vec<TomlValue>),
}

impl TomlValue {
    fn into_string(self, section: &str, key: &str) -> BankResult<String> {
        match self {
            Self::String(s) => Ok(s),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must be a string"),
            )),
        }
    }

    fn into_non_empty_string(self, section: &str, key: &str) -> BankResult<String> {
        let s = self.into_string(section, key)?;
        if s.trim().is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must not be empty"),
            ));
        }
        Ok(s)
    }

    fn into_bool(self, section: &str, key: &str) -> BankResult<bool> {
        match self {
            Self::Bool(b) => Ok(b),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must be a boolean (true or false)"),
            )),
        }
    }

    fn into_u64(self, section: &str, key: &str) -> BankResult<u64> {
        match self {
            Self::Int(n) => Ok(n),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must be a non-negative integer"),
            )),
        }
    }

    fn into_usize(self, section: &str, key: &str) -> BankResult<usize> {
        let n = self.into_u64(section, key)?;
        usize::try_from(n).map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' overflows usize"),
            )
        })
    }

    fn into_u32(self, section: &str, key: &str) -> BankResult<u32> {
        let n = self.into_u64(section, key)?;
        u32::try_from(n).map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' overflows u32"),
            )
        })
    }

    fn into_u16(self, section: &str, key: &str) -> BankResult<u16> {
        let n = self.into_u64(section, key)?;
        u16::try_from(n).map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' overflows u16"),
            )
        })
    }

    fn into_non_empty_string_vec(self, section: &str, key: &str) -> BankResult<Vec<String>> {
        match self {
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.into_non_empty_string(section, key)?);
                }
                Ok(out)
            }
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must be an array of strings"),
            )),
        }
    }

    fn into_u64_vec(self, section: &str, key: &str) -> BankResult<Vec<u64>> {
        match self {
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.into_u64(section, key)?);
                }
                Ok(out)
            }
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("'[{section}].{key}' must be an array of integers"),
            )),
        }
    }
}

struct TomlParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

fn fmt_byte(b: u8) -> String {
    if b.is_ascii_graphic() || b == b' ' {
        format!("'{}'", b as char)
    } else {
        format!("0x{b:02x}")
    }
}

fn parse_toml_tables(input: &str) -> BankResult<BTreeMap<String, BTreeMap<String, TomlValue>>> {
    // Strip optional leading UTF-8 BOM
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let bytes = input.as_bytes();
    // Reject NUL, disallowed control characters, and any bare CR not paired with LF up-front
    // (closes comment-smuggling via `# comment\rkey = val` and bare CR inside arrays/blank lines).
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("bare CR without LF in TOML at byte {idx}"),
            ));
        }
        if (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("disallowed control character 0x{b:02x} in TOML at byte {idx}"),
            ));
        }
    }
    let mut p = TomlParser {
        bytes,
        pos: 0,
        line: 1,
    };
    p.parse_document()
}

impl<'a> TomlParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn err(&self, msg: impl std::fmt::Display) -> BankError {
        self.err_at(self.line, msg)
    }

    fn err_at(&self, line: usize, msg: impl std::fmt::Display) -> BankError {
        BankError::new(ErrorCode::InvalidInput, format!("TOML line {line}: {msg}"))
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t') => self.pos += 1,
                Some(b'\r') => {
                    // Up-front scan guarantees every '\r' is followed by '\n'.
                    self.pos += 1;
                }
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            self.line += 1;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn expect_eol_or_eof(&mut self) -> BankResult<()> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() != Some(b'\n') {
                    return Err(self.err("bare CR without LF"));
                }
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        self.line += 1;
                        break;
                    }
                }
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected trailing byte {} after statement",
                fmt_byte(other)
            ))),
        }
    }

    fn parse_bare_key_segment(&mut self) -> BankResult<String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected TOML bare key identifier"));
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .to_string())
    }

    fn parse_table_header(&mut self) -> BankResult<String> {
        self.pos += 1; // skip '['
        if self.peek() == Some(b'[') {
            return Err(self.err("array-of-tables '[[...]]' is not supported in anvil.toml"));
        }
        let mut parts = Vec::new();
        loop {
            self.skip_inline_ws();
            parts.push(self.parse_bare_key_segment()?);
            self.skip_inline_ws();
            match self.peek() {
                Some(b'.') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected '.' or ']' in TOML section header")),
            }
        }
        self.expect_eol_or_eof()?;
        Ok(parts.join("."))
    }

    fn read_hex(&mut self, n: usize) -> BankResult<u32> {
        if self.pos + n > self.bytes.len() {
            return Err(self.err("truncated unicode escape in TOML string"));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.err("invalid hex digit in TOML unicode escape"));
        }
        let s = std::str::from_utf8(slice).unwrap();
        let code = u32::from_str_radix(s, 16).map_err(|_| self.err("invalid unicode escape"))?;
        self.pos += n;
        Ok(code)
    }

    fn parse_basic_string(&mut self) -> BankResult<String> {
        self.pos += 1; // skip '"'
        if self.bytes[self.pos..].starts_with(b"\"\"") {
            return Err(
                self.err("multi-line '\"\"\"' strings are not supported; use single-line strings")
            );
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\n' | b'\r' => return Err(self.err("unterminated TOML basic string at newline")),
                b'\\' => {
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape in TOML string"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'b' | b'f' | b'n' | b'r' | b't' => {
                            return Err(self.err(format!(
                                "control escape '\\{}' is forbidden in Anvil TOML string values",
                                esc as char
                            )));
                        }
                        b'u' | b'U' => {
                            let digits = if esc == b'u' { 4 } else { 8 };
                            let code = self.read_hex(digits)?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                self.err(format!(
                                    "invalid unicode scalar in \\{} escape",
                                    esc as char
                                ))
                            })?;
                            if (ch as u32) < 0x20 || ch == '\x7f' {
                                return Err(self.err(format!(
                                    "escaped control character U+{code:04X} is forbidden in TOML string values"
                                )));
                            }
                            out.push(ch);
                        }
                        _ => {
                            return Err(
                                self.err(format!("invalid TOML escape \\{}", fmt_byte(esc)))
                            );
                        }
                    }
                }
                b'\t' => {
                    return Err(
                        self.err("control character 0x09 is forbidden in TOML string values")
                    );
                }
                _ => {
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len()
                        && !matches!(self.bytes[end], b'"' | b'\\' | b'\n' | b'\r' | b'\t')
                    {
                        end += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| self.err("invalid UTF-8 in TOML string"))?;
                    out.push_str(chunk);
                    self.pos = end;
                }
            }
        }
        Err(self.err("unterminated TOML basic string"))
    }

    fn parse_literal_string(&mut self) -> BankResult<String> {
        self.pos += 1; // skip '\''
        if self.bytes[self.pos..].starts_with(b"''") {
            return Err(
                self.err("multi-line ''' strings are not supported; use single-line strings")
            );
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in TOML literal string"))?;
                self.pos += 1;
                return Ok(s.to_string());
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("unterminated TOML literal string at newline"));
            }
            if b < 0x20 || b == 0x7F {
                return Err(self.err(format!(
                    "control character 0x{b:02x} is forbidden in TOML literal string"
                )));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated TOML literal string"))
    }

    fn parse_u64_value(&mut self) -> BankResult<u64> {
        let start = self.pos;
        if self.peek() == Some(b'+') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        let mut prev_underscore = false;
        let mut digits = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'0'..=b'9' => {
                    prev_underscore = false;
                    digits.push(b as char);
                    self.pos += 1;
                }
                b'_' => {
                    if self.pos == digit_start || prev_underscore {
                        return Err(self.err("invalid underscore placement in TOML integer"));
                    }
                    prev_underscore = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        if digits.is_empty() || prev_underscore {
            return Err(self.err("invalid TOML integer"));
        }
        // Reject leading zeros (e.g. `01`, `00`) per TOML 1.0
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(self.err("leading zeros are forbidden in TOML integers"));
        }
        // Reject floats/exponents/suffixes cleanly
        if matches!(
            self.peek(),
            Some(b'.' | b'e' | b'E' | b'x' | b'X' | b'o' | b'O' | b'b' | b'B')
        ) {
            return Err(self.err(format!(
                "only base-10 non-negative integers are supported (near '{}')",
                std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("")
            )));
        }
        digits
            .parse::<u64>()
            .map_err(|_| self.err(format!("TOML integer '{digits}' overflows u64")))
    }

    fn parse_value(&mut self, allow_array: bool) -> BankResult<TomlValue> {
        self.skip_inline_ws();
        let b = self.peek().ok_or_else(|| self.err("expected TOML value"))?;
        match b {
            b'"' => self.parse_basic_string().map(TomlValue::String),
            b'\'' => self.parse_literal_string().map(TomlValue::String),
            b'[' => {
                if !allow_array {
                    return Err(self.err("nested arrays are not supported in anvil.toml"));
                }
                self.parse_array()
            }
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true")
                    && !self
                        .bytes
                        .get(self.pos + 4)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    self.pos += 4;
                    Ok(TomlValue::Bool(true))
                } else {
                    Err(self.err("invalid TOML token starting with 't'"))
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false")
                    && !self
                        .bytes
                        .get(self.pos + 5)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    self.pos += 5;
                    Ok(TomlValue::Bool(false))
                } else {
                    Err(self.err("invalid TOML token starting with 'f'"))
                }
            }
            b'0'..=b'9' | b'+' => self.parse_u64_value().map(TomlValue::Int),
            b'-' => Err(self.err("negative integers are not valid for Anvil config fields")),
            other => Err(self.err(format!("unexpected TOML value byte {}", fmt_byte(other)))),
        }
    }

    fn parse_array(&mut self) -> BankResult<TomlValue> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            if items.len() >= MAX_ARRAY_ITEMS {
                return Err(self.err(format!("TOML array exceeds {MAX_ARRAY_ITEMS} item limit")));
            }
            items.push(self.parse_value(false)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in TOML array")),
            }
        }
    }

    fn parse_document(&mut self) -> BankResult<BTreeMap<String, BTreeMap<String, TomlValue>>> {
        let mut tables: BTreeMap<String, BTreeMap<String, TomlValue>> = BTreeMap::new();
        let mut seen_sections: HashSet<String> = HashSet::new();
        let mut current_section: Option<String> = None;

        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            let stmt_line = self.line;
            if b == b'[' {
                let sec = self.parse_table_header()?;
                if !seen_sections.insert(sec.clone()) {
                    return Err(self.err_at(stmt_line, format!("duplicate TOML section '[{sec}]'")));
                }
                tables.insert(sec.clone(), BTreeMap::new());
                current_section = Some(sec);
                continue;
            }
            let Some(ref sec) = current_section else {
                return Err(self.err(
                    "root-level keys outside a [section] are forbidden (expected e.g. [server.storage], [router], or [cdc])",
                ));
            };
            let key = self.parse_bare_key_segment()?;
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err(format!("expected '=' after key '{key}'")));
            }
            self.pos += 1;
            let val = self.parse_value(true)?;
            self.expect_eol_or_eof()?;

            let map = tables.get_mut(sec).unwrap();
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err_at(
                    stmt_line,
                    format!("duplicate TOML key '{key}' in section '[{sec}]'"),
                ));
            }
        }

        Ok(tables)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_unified_anvil_toml_all_sections() {
        let toml = r#"
# Unified Anvil TOML test
[server.storage]
data_dir = "./data"
in_memory = false
sync = "fdatasync"
retention_mode = "hybrid-cdc"
max_hot_transfers = 100_000
hot_retain = 25_000
auto_compact_tables = 8
max_group_commit = 256
checkpoint_on_exit = true

[server.network]
http_addr = "127.0.0.1:8080"
bin_addr = "127.0.0.1:7000"
admin_http_addr = "127.0.0.1:9090"

[server.tls]
cert = '/etc/anvil/server.crt'
key = '/etc/anvil/server.key'
client_ca = '/etc/anvil/ca.crt'

[server.replication]
role = "primary"
term = 3
replica_id = 2
allowed_replicas = [2, 3,]
min_sync_replicas = 1

[server.auth]
api_token_file = "/run/secrets/api"
admin_token_file = "/run/secrets/admin"
replication_token_file = "/run/secrets/repl"

[router]
shards = [
    # Shard 0 HA group
    "127.0.0.1:7101+127.0.0.1:7102",
    # Shard 1 HA group
    "127.0.0.1:7201+127.0.0.1:7202",
]
http_addr = "0.0.0.0:8080"
admin_http_addr = "127.0.0.1:9090"
coord_dir = "/var/lib/anvil/router"
strategy = "virtual-buckets"
virtual_buckets = 1024
health_interval_ms = 500
recovery_interval_ms = 2_000
allowed_shard_ips = ["127.0.0.1", "10.0.0.10"]

[router.postgres]
dsn_file = "/run/secrets/pg_dsn"
pool_size = 32

[cdc]
anvil_addrs = ["127.0.0.1:7101", "127.0.0.1:7102"]
shard_id = 0
consumer_id = 9001
batch_frames = 512
init_schema = true

[cdc.postgres]
dsn_file = "/run/secrets/pg_dsn"
"#;
        let cfg = AnvilConfig::parse_toml(toml).unwrap();
        assert_eq!(cfg.server.storage.max_hot_transfers, Some(100_000));
        assert_eq!(cfg.server.storage.hot_retain, Some(25_000));
        assert_eq!(cfg.server.replication.allowed_replicas, Some(vec![2, 3]));
        assert_eq!(cfg.router.shards.as_ref().unwrap().len(), 2);
        assert_eq!(cfg.router.postgres.pool_size, Some(32));
        assert_eq!(cfg.cdc.batch_frames, Some(512));
        assert_eq!(cfg.cdc.init_schema, Some(true));
    }

    #[test]
    fn test_toml_rejects_plaintext_secrets_duplicates_and_unknown_keys() {
        // Plaintext secret forbidden
        let err = AnvilConfig::parse_toml("[server.auth]\napi_token = \"secret\"\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.message.contains("plaintext secret"));

        let err = AnvilConfig::parse_toml("[router.postgres]\ndsn = \"postgres://a:b@h/d\"\n")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.message.contains("plaintext secret"));

        // Unknown section & unknown key
        assert!(AnvilConfig::parse_toml("[bogus]\nx = 1\n").is_err());
        assert!(AnvilConfig::parse_toml("[server.storage]\ntypo_key = 1\n").is_err());

        // Duplicate section & duplicate key
        assert!(
            AnvilConfig::parse_toml("[server.storage]\nsync = \"none\"\n[server.storage]\n")
                .is_err()
        );
        assert!(
            AnvilConfig::parse_toml("[server.storage]\nsync = \"none\"\nsync = \"fsync\"\n")
                .is_err()
        );

        // Leading zero, out-of-range pool_size, root-level key
        assert!(AnvilConfig::parse_toml("[server.storage]\nmax_group_commit = 01\n").is_err());
        assert!(AnvilConfig::parse_toml("[router.postgres]\npool_size = 999\n").is_err());
        assert!(AnvilConfig::parse_toml("orphan = true\n").is_err());
    }
}
