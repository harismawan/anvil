//! Dedicated `anvil-router` Cluster Gateway Server (HTTP/1.1 + Native TLS 1.3 + RBAC).
//!
//! Acts as the single unified core-banking entry point in front of N sharded (and
//! optionally HA-replicated) `anvil-server` nodes:
//! - **Security Plane Separation**: External clients authenticate with client `API` tokens;
//!   ONLY the router holds the internal shard `ADMIN` token + mTLS credentials needed for
//!   privileged 2PC (`TRANSIT_GL`), online bucket migrations, and failover promotions.
//! - **Background 2PC & Migration Recovery Sweeper**: Continuously resolves any interrupted
//!   2PC transfers (`CoordinatorLog`) or mid-flight bucket migrations (`cluster-topo.bin`).
//! - **Background Shard Health & Auto-Failover Monitor**: Periodically probes shard primaries
//!   and automatically promotes the highest-LSN Follower upon primary failure.
//! - **Hardened HTTP/1.1 Parser**: Same RFC 9112 anti-smuggling, `431` bounded header line,
//!   Slowloris wall-clock deadline, and `max_connections` DoS protections as `HttpServer`.

use crate::cdc::pg_wire::{PgConfig, PgPool};
use crate::cluster::shard::{
    RemoteShardTemplate, ShardStrategy, ShardedCluster, ShardedTransferResult,
};
use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::interest::generate_loan_schedule;
use crate::engine::{ExecutionOrigin, MAX_TRANSFER_BATCH_SIZE, TransferOutcome};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::hex_encode;
use crate::protocol::http::{
    HttpConnPolicy, HttpRequest, parse_body_json, parse_path_u128, parse_query_u64,
    serve_http_connection, split_path_segments,
};
use crate::protocol::json::{
    JsonValue, JsonWriter, ParsedTransferRequest, encode_customer_json, encode_ledgers_list_json,
    encode_outcomes_json, encode_product_json, encode_products_list_json, encode_schedule_json,
    encode_statement_json, encode_transfer_json, parse_account_flags_opt,
    parse_create_customer_json, parse_create_product_json, parse_disburse_loan_json,
    parse_ledger_input_json, parse_loan_schedule_json, parse_repay_loan_json,
    parse_transfer_request_json, parse_update_account_json, parse_update_customer_json,
};
use crate::protocol::{
    AuthConfig, AuthScope, NetEndpoint, bind_nonblocking_listener, canonical_ip,
    drain_active_connections, spawn_listener_accept_loop,
};
use crate::types::FixedStr;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct RouterServerConfig {
    pub max_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub request_deadline: Duration,
    /// Client-facing RBAC tokens (`API` for banking operations, `ADMIN` for cluster admin).
    pub auth: AuthConfig,
    /// Optional native TLS 1.3 / mTLS server config for incoming HTTPS client traffic.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Allow `/v1/admin/*` routes on this listener (disable on client plane when isolating admin port).
    pub allow_admin_routes: bool,
    /// Periodic background 2PC + bucket-migration recovery interval (`None` disables thread).
    pub recovery_interval: Option<Duration>,
    /// Periodic background shard Primary health probe & auto-failover interval (`None` disables thread).
    pub health_check_interval: Option<Duration>,
    /// Internal TLS client config used when dynamically adding remote shards via `/v1/admin/shards`.
    pub shard_tls: Option<Arc<rustls::ClientConfig>>,
    /// Default TLS SNI server name for dynamically added remote shards.
    pub shard_server_name: Option<String>,
    /// Internal RBAC token used by the router to authenticate against backend shards.
    pub shard_auth_token: Option<String>,
    /// Optional explicit IP allowlist for `POST /v1/admin/shards` (defeats SSRF/token exfil, R2-P1-04).
    pub allowed_shard_ips: Option<Vec<IpAddr>>,
    /// Optional PostgreSQL CDC archive config enabling automatic cluster-wide RYOW Hybrid
    /// Statements (`GET /v1/accounts/{id}/statement`) and evicted transfer lookups (`GET /v1/transfers/{id}`).
    pub pg_config: Option<PgConfig>,
    /// Maximum concurrent PostgreSQL connections held by `PgPool` (clamped `1..=256`, default `16`).
    pub pg_pool_size: usize,
    /// Number of PostgreSQL connections pre-warmed asynchronously at router startup (default `4`,
    /// capped at `pg_pool_size`; set to `0` on low-traffic isolated admin listeners).
    pub pg_pool_warm: usize,
}

impl Default for RouterServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 512,
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(15),
            request_deadline: Duration::from_secs(30),
            auth: AuthConfig::default(),
            tls: None,
            allow_admin_routes: true,
            recovery_interval: Some(Duration::from_secs(2)),
            health_check_interval: Some(Duration::from_millis(500)),
            shard_tls: None,
            shard_server_name: None,
            shard_auth_token: None,
            allowed_shard_ips: None,
            pg_config: None,
            pg_pool_size: 16,
            pg_pool_warm: 4,
        }
    }
}

pub struct RouterServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    accept_handle: Option<JoinHandle<()>>,
    recovery_handle: Option<JoinHandle<()>>,
    health_handle: Option<JoinHandle<()>>,
    pg_warm_handle: Option<JoinHandle<()>>,
}

impl RouterServer {
    pub fn start(
        bind_addr: impl ToSocketAddrs,
        cluster: Arc<ShardedCluster>,
        shutdown: Arc<AtomicBool>,
        cfg: RouterServerConfig,
    ) -> BankResult<Self> {
        let (listener, local_addr) = bind_nonblocking_listener(bind_addr)?;

        // Immediate startup recovery for any interrupted bucket migration or 2PC transfer
        if let Err(e) = cluster.recover_all() {
            eprintln!(
                "[anvil-router] startup recovery incomplete (fenced buckets stay blocked): {e}"
            );
        }

        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::clone(&shutdown);
        let pg_pool_size = cfg.pg_pool_size.clamp(1, 256);
        let pg_pool_warm = cfg.pg_pool_warm.min(pg_pool_size);
        let pg_pool = cfg
            .pg_config
            .clone()
            .map(|pc| Arc::new(PgPool::new(pc, pg_pool_size)));
        let cfg = Arc::new(cfg);

        let pg_warm_handle = if pg_pool_warm > 0 {
            pg_pool.as_ref().map(|pool| {
                let p = Arc::clone(pool);
                let s = Arc::clone(&stop);
                thread::Builder::new()
                    .name("anvil-router-pg-warm".to_string())
                    .spawn(move || {
                        let _ = p.warm_up(pg_pool_warm, &s);
                    })
                    .expect("spawn router pg warm-up thread")
            })
        } else {
            None
        };

        let recovery_handle = cfg.recovery_interval.map(|interval| {
            let c = Arc::clone(&cluster);
            let s = Arc::clone(&stop);
            thread::Builder::new()
                .name("anvil-router-recover".to_string())
                .spawn(move || {
                    let step = Duration::from_millis(50).min(interval);
                    let mut elapsed = Duration::ZERO;
                    while !s.load(Ordering::Relaxed) {
                        thread::sleep(step);
                        elapsed += step;
                        if elapsed >= interval {
                            elapsed = Duration::ZERO;
                            let _ = c.recover_all();
                        }
                    }
                })
                .expect("spawn router recovery thread")
        });

        let health_handle = cfg.health_check_interval.map(|interval| {
            let c = Arc::clone(&cluster);
            let s = Arc::clone(&stop);
            thread::Builder::new()
                .name("anvil-router-health".to_string())
                .spawn(move || {
                    let step = Duration::from_millis(25).min(interval);
                    let mut elapsed = Duration::ZERO;
                    while !s.load(Ordering::Relaxed) {
                        thread::sleep(step);
                        elapsed += step;
                        if elapsed >= interval {
                            elapsed = Duration::ZERO;
                            let _ = c.check_all_shards_health();
                        }
                    }
                })
                .expect("spawn router health monitor thread")
        });

        let max_conns = cfg.max_connections;
        let read_timeout = cfg.read_timeout;
        let write_timeout = cfg.write_timeout;
        let accept_handle = spawn_listener_accept_loop(
            listener,
            "anvil-router-accept",
            "anvil-router-conn",
            Arc::clone(&stop),
            Arc::clone(&active_conns),
            max_conns,
            read_timeout,
            write_timeout,
            move |stream| {
                handle_router_connection(
                    stream,
                    Arc::clone(&cluster),
                    Arc::clone(&stop),
                    Arc::clone(&cfg),
                    pg_pool.clone(),
                );
            },
        )?;

        Ok(Self {
            local_addr,
            shutdown,
            active_conns,
            accept_handle: Some(accept_handle),
            recovery_handle,
            health_handle,
            pg_warm_handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.recovery_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.health_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.pg_warm_handle.take() {
            let _ = h.join();
        }
        drain_active_connections(&self.active_conns, Duration::from_secs(2));
    }
}

impl Drop for RouterServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn handle_router_connection(
    stream: TcpStream,
    cluster: Arc<ShardedCluster>,
    stop: Arc<AtomicBool>,
    cfg: Arc<RouterServerConfig>,
    pg_pool: Option<Arc<PgPool>>,
) {
    let policy = HttpConnPolicy {
        max_body_bytes: MAX_BODY_BYTES,
        read_timeout: cfg.read_timeout,
        write_timeout: cfg.write_timeout,
        request_deadline: cfg.request_deadline,
        auth: &cfg.auth,
        tls: cfg.tls.as_ref(),
        allow_admin_routes: cfg.allow_admin_routes,
        admin_disabled_msg: "cluster admin routes are disabled on this listener",
    };
    serve_http_connection(
        stream,
        &stop,
        &policy,
        route_scope,
        router_error_json,
        |req| route_request(&cluster, &cfg, pg_pool.as_deref(), req),
    );
}

fn route_scope(method: &str, path: &str) -> (AuthScope, bool) {
    let segs = split_path_segments(path);
    match (method, segs.as_slice()) {
        ("GET", ["health"]) => (AuthScope::Public, false),
        ("POST", ["v1", "admin", ..])
        | ("GET", ["v1", "cluster", ..])
        | ("POST", ["v1", "ledgers"])
        | ("POST", ["v1", "products"])
        | ("POST", ["v1", "loans", "disburse"])
        | ("PATCH", ["v1", "accounts", _])
        | ("PATCH", ["v1", "customers", _]) => (AuthScope::Admin, true),
        _ => (AuthScope::Client, false),
    }
}

fn route_request(
    cluster: &ShardedCluster,
    cfg: &RouterServerConfig,
    pg_pool: Option<&PgPool>,
    req: &HttpRequest,
) -> BankResult<(u16, String)> {
    let method = req.method.as_str();
    let path = req.path.as_str();
    let query = req.query.as_str();
    let is_admin_caller = req.is_admin_caller;
    let body = req.body.as_slice();
    let segs = split_path_segments(path);
    match (method, segs.as_slice()) {
        ("GET", ["health"]) => {
            let topo = cluster.topology_snapshot();
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_str("status", "ok", false);
            j.kv_str("service", "anvil-router", true);
            j.kv_u64("epoch", topo.epoch, true);
            j.kv_u64("shard_count", topo.shards.len() as u64, true);
            j.kv_str("strategy", strategy_name(cluster.strategy()), true);
            j.push_char('}');
            Ok((200, j.into_string()))
        }

        ("GET", ["metrics"]) => {
            let topo = cluster.topology_snapshot();
            let shard_metrics = cluster.cluster_metrics()?;
            let mut total_accounts = 0u64;
            let mut total_transfers = 0u64;
            let mut total_hot = 0u64;
            let mut total_cold = 0u64;
            let mut total_evicted = 0u64;
            let mut total_pending = 0u64;
            for (_, m) in &shard_metrics {
                total_accounts = total_accounts.saturating_add(m.account_count);
                total_transfers = total_transfers.saturating_add(m.transfer_count);
                total_hot = total_hot.saturating_add(m.hot_transfer_count);
                total_cold = total_cold.saturating_add(m.cold_transfer_count);
                total_evicted = total_evicted.saturating_add(m.evicted_transfer_count);
                total_pending = total_pending.saturating_add(m.open_pending_count);
            }
            let (ledger_count, customer_count, product_count) = shard_metrics
                .first()
                .map(|(_, m)| (m.ledger_count, m.customer_count, m.product_count))
                .unwrap_or((0, 0, 0));
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_str("service", "anvil-router", false);
            j.kv_u64("epoch", topo.epoch, true);
            j.kv_u64("shard_count", topo.shards.len() as u64, true);
            j.kv_str("strategy", strategy_name(cluster.strategy()), true);
            j.kv_u64("ledger_count", ledger_count, true);
            j.kv_u64("customer_count", customer_count, true);
            j.kv_u64("product_count", product_count, true);
            j.kv_u64("total_accounts", total_accounts, true);
            j.kv_u64("total_transfers", total_transfers, true);
            j.kv_u64("total_hot_transfers", total_hot, true);
            j.kv_u64("total_cold_transfers", total_cold, true);
            j.kv_u64("total_evicted_transfers", total_evicted, true);
            j.kv_u64("total_open_pending", total_pending, true);
            j.push_key("shards", true);
            j.push_char('[');
            for (idx, (sid, m)) in shard_metrics.iter().enumerate() {
                if idx > 0 {
                    j.push_char(',');
                }
                j.push_char('{');
                j.kv_u64("shard_id", *sid as u64, false);
                j.kv_u64("last_lsn", m.last_lsn, true);
                j.kv_str("head_hash", &hex_encode(&m.head_hash), true);
                j.kv_str(
                    "role",
                    if m.role_is_primary {
                        "PRIMARY"
                    } else {
                        "FOLLOWER"
                    },
                    true,
                );
                j.kv_u64("term", m.term, true);
                j.kv_u64("account_count", m.account_count, true);
                j.kv_u64("transfer_count", m.transfer_count, true);
                j.kv_u64("hot_transfer_count", m.hot_transfer_count, true);
                j.kv_u64("cold_transfer_count", m.cold_transfer_count, true);
                j.kv_u64("evicted_transfer_count", m.evicted_transfer_count, true);
                j.kv_u64("open_pending_count", m.open_pending_count, true);
                j.push_char('}');
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
        }

        ("GET", ["v1", "cluster", "topology"]) => {
            let topo = cluster.topology_snapshot();
            let counts = topo.bucket_counts();
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("epoch", topo.epoch, false);
            j.kv_str("strategy", strategy_name(cluster.strategy()), true);
            j.kv_u64("num_buckets", topo.num_buckets as u64, true);
            j.kv_u64("shard_count", topo.shards.len() as u64, true);
            j.push_key("bucket_counts", true);
            j.push_char('[');
            for (idx, &c) in counts.iter().enumerate() {
                if idx > 0 {
                    j.push_char(',');
                }
                j.push_raw(&c.to_string());
            }
            j.push_char(']');
            j.push_key("shards", true);
            j.push_char('[');
            for (idx, s) in topo.shards.iter().enumerate() {
                if idx > 0 {
                    j.push_char(',');
                }
                let ep = cluster.shard(s.shard_id as usize);
                j.push_char('{');
                j.kv_u32("shard_id", s.shard_id, false);
                j.kv_u64("term", s.term, true);
                j.kv_u64("active_primary_idx", ep.active_primary_idx() as u64, true);
                j.kv_str("active_addr", &ep.active_addr_string(), true);
                j.push_key("replicas", true);
                j.push_char('[');
                for (ri, r) in s.replicas.iter().enumerate() {
                    if ri > 0 {
                        j.push_char(',');
                    }
                    j.push_str(r);
                }
                j.push_raw("]}");
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
        }

        ("POST", ["v1", "ledgers"]) => {
            let v = parse_body_json(body)?;
            let (ledger_id, currency) = parse_ledger_input_json(&v)?;
            cluster.register_ledger(ledger_id, currency)?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u32("ledger_id", ledger_id, false);
            j.kv_str("currency", currency.code_str(), true);
            j.kv_u64("shards_provisioned", cluster.shard_count() as u64, true);
            j.push_char('}');
            Ok((201, j.into_string()))
        }

        ("GET", ["v1", "ledgers"]) => {
            let ledgers = cluster.list_ledgers()?;
            Ok((200, encode_ledgers_list_json(&ledgers)))
        }

        ("POST", ["v1", "customers"]) => {
            let v = parse_body_json(body)?;
            let input = parse_create_customer_json(&v, "FULL")?;
            let c = cluster.create_customer(&input)?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u128_str("id", c.id, false);
            j.kv_str("name", c.name.as_str(), true);
            j.kv_str("status", c.status.as_str(), true);
            j.kv_u128_str("daily_debit_limit", c.daily_debit_limit, true);
            j.push_char('}');
            Ok((201, j.into_string()))
        }

        ("GET", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let c = cluster.get_customer(id)?;
            Ok((200, encode_customer_json(&c)))
        }

        ("PATCH", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let v = parse_body_json(body)?;
            let u = parse_update_customer_json(&v)?;
            let c = cluster.update_customer(id, u.status, u.kyc_tier, u.daily_debit_limit)?;
            Ok((200, encode_customer_json(&c)))
        }

        ("POST", ["v1", "products"]) => {
            let v = parse_body_json(body)?;
            let input = parse_create_product_json(&v)?;
            let p = cluster.create_product(&input)?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u32("id", p.id, false);
            j.kv_str("code", p.code.as_str(), true);
            j.kv_str("name", p.name.as_str(), true);
            j.kv_u32("ledger_id", p.ledger_id, true);
            j.push_char('}');
            Ok((201, j.into_string()))
        }

        ("GET", ["v1", "products"]) => {
            let prods = cluster.list_products()?;
            Ok((200, encode_products_list_json(&prods)))
        }

        ("GET", ["v1", "products", id_str]) => {
            let id: u32 = id_str.parse().map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid product id '{id_str}'"),
                )
            })?;
            let p = cluster.get_product(id)?;
            Ok((200, encode_product_json(&p)))
        }

        ("POST", ["v1", "accounts"]) => {
            let v = parse_body_json(body)?;
            let product_id = v.get_u32_or("product_id", 0)?;
            let (default_type, default_flags) = if product_id != 0 {
                if let Ok(p) = cluster.get_product(product_id) {
                    (
                        p.category.default_account_type(),
                        p.category.default_account_flags(),
                    )
                } else {
                    (
                        AccountType::Liability,
                        AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                    )
                }
            } else if is_admin_caller {
                (AccountType::Asset, AccountFlags::NONE)
            } else {
                (
                    AccountType::Liability,
                    AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                )
            };
            let acct_type = match v.get_opt_str("account_type")? {
                Some(s) => AccountType::from_str(s)?,
                None => default_type,
            };
            let flags = parse_account_flags_opt(&v)?.unwrap_or(if product_id != 0 {
                default_flags
            } else {
                match acct_type {
                    AccountType::Liability => AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                    _ => AccountFlags::NONE,
                }
            });
            let input = CreateAccountInput {
                id: v.get_u128("id")?,
                customer_id: v.get_opt_u128("customer_id")?.unwrap_or(0),
                ledger_id: v.get_u32("ledger_id")?,
                product_id,
                account_type: acct_type,
                flags,
                overdraft_limit: v.get_opt_u128("overdraft_limit")?,
                min_balance: v.get_opt_u128("min_balance")?,
                max_single_debit: v.get_opt_u128("max_single_debit")?,
                code: v.get_u16_or("code", 0)?,
                name: FixedStr::from_str_checked(v.get_opt_str("name")?.unwrap_or(""))?,
            };
            let explicit_shard = match v.get_opt_u128("shard_id")? {
                Some(s) => {
                    if !is_admin_caller {
                        return Err(BankError::new(
                            ErrorCode::Forbidden,
                            "explicit shard_id placement is restricted to Admin callers",
                        ));
                    }
                    Some(usize::try_from(s).map_err(|_| {
                        BankError::new(ErrorCode::InvalidInput, "shard_id overflow")
                    })?)
                }
                None => None,
            };
            let origin = if is_admin_caller {
                ExecutionOrigin::System
            } else {
                ExecutionOrigin::Client
            };
            let acct = if let Some(target_shard) = explicit_shard {
                cluster.create_account_on_shard(target_shard, &input)?
            } else {
                cluster.create_account_with_origin(&input, origin)?
            };
            let shard_id = explicit_shard.unwrap_or_else(|| cluster.shard_of(acct.id));
            Ok((
                201,
                encode_account_json(&acct, shard_id, cluster.bucket_of(acct.id))?,
            ))
        }

        ("GET", ["v1", "accounts", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let (acct, shard_id) = cluster.get_account_with_shard(id)?;
            Ok((
                200,
                encode_account_json(&acct, shard_id, cluster.bucket_of(id))?,
            ))
        }

        ("PATCH", ["v1", "accounts", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let v = parse_body_json(body)?;
            let u = parse_update_account_json(&v)?;
            let (acct, shard_id) = cluster.update_account(
                id,
                u.flags,
                u.overdraft_limit,
                u.min_balance,
                u.max_single_debit,
            )?;
            Ok((
                200,
                encode_account_json(&acct, shard_id, cluster.bucket_of(id))?,
            ))
        }

        ("GET", ["v1", "accounts", id_str, "statement"]) => {
            let id = parse_path_u128(id_str)?;
            let from_ts = parse_query_u64(query, "from")?.unwrap_or(0);
            let to_ts = parse_query_u64(query, "to")?.unwrap_or(u64::MAX);
            let stmt = if let Some(pool) = pg_pool {
                cluster.get_hybrid_ryow_statement_pooled(pool, id, from_ts, to_ts)?
            } else {
                cluster.get_account_statement(id, from_ts, to_ts)?
            };
            Ok((200, encode_statement_json(&stmt)))
        }

        ("POST", ["v1", "transfers"]) => {
            let body_str = std::str::from_utf8(body).map_err(|_| {
                BankError::new(ErrorCode::InvalidInput, "request body is not valid UTF-8")
            })?;
            match parse_transfer_request_json(body_str, MAX_TRANSFER_BATCH_SIZE)? {
                ParsedTransferRequest::Batch(inputs) => {
                    let outcomes = cluster.submit_transfers_batch(inputs)?;
                    Ok((200, encode_outcomes_json(&outcomes, None)))
                }
                ParsedTransferRequest::SingleWithFee {
                    principal,
                    fee_transfer_id,
                } => {
                    let (outcomes, fee) =
                        cluster.submit_transfer_with_fee(principal, fee_transfer_id)?;
                    Ok((200, encode_outcomes_json(&outcomes, Some(fee))))
                }
                ParsedTransferRequest::Single(input) => {
                    let res = cluster.submit_transfer(input)?;
                    let mut j = JsonWriter::new();
                    j.push_char('{');
                    match res {
                        ShardedTransferResult::Local(outcome) => {
                            j.kv_str("mode", "local", false);
                            match outcome {
                                TransferOutcome::Committed {
                                    id,
                                    lsn,
                                    amount,
                                    status,
                                } => {
                                    j.kv_str("outcome", "committed", true);
                                    j.kv_u128_str("id", id, true);
                                    j.kv_u64("lsn", lsn, true);
                                    j.kv_u128_str("amount", amount, true);
                                    j.kv_str("status", status.as_str(), true);
                                }
                                TransferOutcome::IdempotentExists {
                                    id,
                                    lsn,
                                    amount,
                                    status,
                                } => {
                                    j.kv_str("outcome", "idempotent_exists", true);
                                    j.kv_u128_str("id", id, true);
                                    j.kv_u64("lsn", lsn, true);
                                    j.kv_u128_str("amount", amount, true);
                                    j.kv_str("status", status.as_str(), true);
                                }
                                TransferOutcome::Rejected { id, code, message } => {
                                    j.kv_str("outcome", "rejected", true);
                                    j.kv_u128_str("id", id, true);
                                    j.kv_u64("error_code", code.as_u16() as u64, true);
                                    j.kv_str("message", &message, true);
                                }
                            }
                        }
                        ShardedTransferResult::CrossShardCommitted {
                            tx_id,
                            debit_shard,
                            credit_shard,
                            amount,
                        } => {
                            j.kv_str("mode", "cross_shard_committed", false);
                            j.kv_u128_str("id", tx_id, true);
                            j.kv_u64("debit_shard", debit_shard as u64, true);
                            j.kv_u64("credit_shard", credit_shard as u64, true);
                            j.kv_u128_str("amount", amount, true);
                        }
                        ShardedTransferResult::CrossShardAborted {
                            tx_id,
                            debit_shard,
                            credit_shard,
                            reason,
                        } => {
                            j.kv_str("mode", "cross_shard_aborted", false);
                            j.kv_u128_str("id", tx_id, true);
                            j.kv_u64("debit_shard", debit_shard as u64, true);
                            j.kv_u64("credit_shard", credit_shard as u64, true);
                            j.kv_str("reason", &reason, true);
                        }
                    }
                    j.push_char('}');
                    Ok((200, j.into_string()))
                }
            }
        }

        ("GET", ["v1", "transfers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let tx = cluster.get_transfer_with_pg_pool(id, pg_pool)?;
            Ok((200, encode_transfer_json(&tx)))
        }

        ("POST", ["v1", "loans", "disburse"]) => {
            let v = parse_body_json(body)?;
            let d = parse_disburse_loan_json(&v)?;
            let outcome = cluster.disburse_loan(
                d.transfer_id,
                d.loan_account_id,
                d.target_account_id,
                d.amount,
                d.memo,
            )?;
            Ok((200, encode_outcomes_json(&[outcome], None)))
        }

        ("POST", ["v1", "loans", "repay"]) => {
            let v = parse_body_json(body)?;
            let r = parse_repay_loan_json(&v)?;
            let outcomes = cluster.repay_loan(
                r.principal_transfer_id,
                r.interest_transfer_id,
                r.source_account_id,
                r.loan_account_id,
                r.principal_amount,
                r.interest_amount,
                r.memo,
            )?;
            Ok((200, encode_outcomes_json(&outcomes, None)))
        }

        ("POST", ["v1", "loans", "schedule"]) => {
            let v = parse_body_json(body)?;
            let (principal, annual_rate_ppm, term_months) = parse_loan_schedule_json(&v)?;
            let sched = generate_loan_schedule(principal, annual_rate_ppm, term_months)?;
            Ok((200, encode_schedule_json(&sched)))
        }

        ("GET", ["v1", "trial-balance"]) => {
            let tb = cluster.consolidated_trial_balance()?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("shard_count", tb.shard_count as u64, false);
            j.kv_bool(
                "all_shards_locally_balanced",
                tb.all_shards_locally_balanced,
                true,
            );
            j.kv_bool("all_globally_balanced", tb.all_globally_balanced, true);
            j.push_key("ledgers", true);
            j.push_char('[');
            for (idx, l) in tb.ledgers.iter().enumerate() {
                if idx > 0 {
                    j.push_char(',');
                }
                j.push_char('{');
                j.kv_u32("ledger_id", l.ledger_id, false);
                j.kv_str("currency", l.currency.code_str(), true);
                j.kv_u64("total_accounts", l.total_accounts, true);
                j.kv_u128_str("total_debits_posted", l.total_debits_posted, true);
                j.kv_u128_str("total_credits_posted", l.total_credits_posted, true);
                j.kv_i128_str("transit_gl_posted_net", l.transit_gl_posted_net, true);
                j.kv_i128_str("transit_gl_pending_net", l.transit_gl_pending_net, true);
                j.kv_bool("balanced", l.is_globally_balanced(), true);
                j.push_char('}');
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
        }

        // ==================== Cluster Admin Endpoints ====================
        ("POST", ["v1", "admin", "shards"]) => {
            let v = parse_body_json(body)?;
            let mut endpoints: Vec<NetEndpoint> = Vec::new();
            if let Some(arr_val) = v.get("replicas") {
                for item in arr_val.as_array()? {
                    let JsonValue::String(s) = item else {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            "replica address must be a string",
                        ));
                    };
                    endpoints.push(NetEndpoint::parse(s)?);
                }
            } else if let Some(single) = v.get_opt_str("addr")? {
                endpoints.push(NetEndpoint::parse(single)?);
            } else {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "expected 'addr' or 'replicas' array in request body",
                ));
            }
            if v.get("tls_server_name").is_some() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "request-supplied tls_server_name override is forbidden; configure router --shard-tls-server-name instead",
                ));
            }
            if let Some(allowed) = &cfg.allowed_shard_ips {
                for ep in &endpoints {
                    if let Some(sa) = ep.socket_addr_literal() {
                        let ip = canonical_ip(sa.ip());
                        if !allowed.iter().any(|&a| canonical_ip(a) == ip) {
                            return Err(BankError::new(
                                ErrorCode::Forbidden,
                                format!("shard IP {ip} is not in allowed_shard_ips allowlist"),
                            ));
                        }
                    } else {
                        let resolved = ep.resolve().map_err(|e| {
                            BankError::new(
                                ErrorCode::InvalidInput,
                                format!("failed to resolve shard endpoint '{ep}': {e}"),
                            )
                        })?;
                        for sa in resolved {
                            let ip = canonical_ip(sa.ip());
                            if !allowed.iter().any(|&a| canonical_ip(a) == ip) {
                                return Err(BankError::new(
                                    ErrorCode::Forbidden,
                                    format!(
                                        "shard endpoint '{ep}' resolved to IP {ip} not in allowed_shard_ips allowlist"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            // Never permit untrusted request body to override TLS SNI (R2-P1-04).
            let ep = RemoteShardTemplate {
                tls: cfg.shard_tls.clone(),
                server_name: cfg.shard_server_name.clone(),
                auth_token: cfg.shard_auth_token.clone(),
                allowed_ips: cfg.allowed_shard_ips.clone(),
            }
            .build_endpoint(endpoints)?;
            let shard_id = cluster.add_shard(ep)?;
            let topo = cluster.topology_snapshot();
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("shard_id", shard_id as u64, false);
            j.kv_u64("shard_count", topo.shards.len() as u64, true);
            j.kv_u64("epoch", topo.epoch, true);
            j.push_char('}');
            Ok((201, j.into_string()))
        }

        ("POST", ["v1", "admin", "rebalance"]) => {
            let rep = cluster.rebalance()?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("moved_buckets", rep.moved_buckets as u64, false);
            j.kv_u64("migrated_accounts", rep.migrated_accounts as u64, true);
            j.kv_u128_str("total_balance_moved", rep.total_balance_moved, true);
            j.kv_u64("epoch", rep.new_topology_epoch, true);
            j.push_key("per_shard_bucket_counts", true);
            j.push_char('[');
            for (idx, &c) in rep.per_shard_bucket_counts.iter().enumerate() {
                if idx > 0 {
                    j.push_char(',');
                }
                j.push_raw(&c.to_string());
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
        }

        ("POST", ["v1", "admin", "migrate-bucket"]) => {
            let v = parse_body_json(body)?;
            let bucket = u16::try_from(v.get_u128("bucket")?)
                .map_err(|_| BankError::new(ErrorCode::InvalidInput, "bucket overflow"))?;
            let target_shard = usize::try_from(v.get_u128("target_shard")?)
                .map_err(|_| BankError::new(ErrorCode::InvalidInput, "target_shard overflow"))?;
            let rep = cluster.migrate_bucket(bucket, target_shard)?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("bucket", rep.bucket as u64, false);
            j.kv_u64("source_shard", rep.source_shard as u64, true);
            j.kv_u64("target_shard", rep.target_shard as u64, true);
            j.kv_u64("migrated_accounts", rep.migrated_accounts as u64, true);
            j.kv_u128_str("total_balance_moved", rep.total_balance_moved, true);
            j.kv_u64("epoch", rep.new_topology_epoch, true);
            j.push_char('}');
            Ok((200, j.into_string()))
        }

        ("POST", ["v1", "admin", "failover"]) => {
            let v = parse_body_json(body)?;
            let shard_id = usize::try_from(v.get_u128("shard_id")?)
                .map_err(|_| BankError::new(ErrorCode::InvalidInput, "shard_id overflow"))?;
            let force = v.get_bool("force", false)?;
            let ev = if force {
                Some(cluster.force_failover_shard(shard_id)?)
            } else {
                cluster.check_and_failover_shard(shard_id)?
            };
            let mut j = JsonWriter::new();
            j.push_char('{');
            match ev {
                Some(e) => {
                    j.kv_bool("changed", true, false);
                    j.kv_u64("shard_id", e.shard_id as u64, true);
                    j.kv_u64("old_primary_idx", e.old_primary_idx as u64, true);
                    j.kv_u64("new_primary_idx", e.new_primary_idx as u64, true);
                    j.kv_u64("new_term", e.new_term, true);
                    j.kv_u64("promoted_lsn", e.promoted_lsn, true);
                    j.kv_u64("epoch", e.topology_epoch, true);
                }
                None => {
                    j.kv_bool("changed", false, false);
                    j.kv_u64("shard_id", shard_id as u64, true);
                }
            }
            j.push_char('}');
            Ok((200, j.into_string()))
        }

        ("POST", ["v1", "admin", "recover-2pc"]) => {
            let (c, a, mig) = cluster.recover_all()?;
            let mut j = JsonWriter::new();
            j.push_char('{');
            j.kv_u64("committed_recovered", c as u64, false);
            j.kv_u64("aborted_recovered", a as u64, true);
            j.kv_bool("migration_recovered", mig.is_some(), true);
            j.push_char('}');
            Ok((200, j.into_string()))
        }

        _ => Err(BankError::new(
            ErrorCode::NotFound,
            format!("route not found: {method} {path}"),
        )),
    }
}

fn strategy_name(s: ShardStrategy) -> &'static str {
    match s {
        ShardStrategy::Modulo => "modulo",
        ShardStrategy::Hash => "hash",
        ShardStrategy::VirtualBuckets { .. } => "virtual_buckets",
    }
}

fn encode_account_json(acct: &Account, shard_id: usize, bucket: Option<u16>) -> BankResult<String> {
    let mut j = JsonWriter::new();
    j.push_char('{');
    j.kv_u128_str("id", acct.id, false);
    j.kv_u64("shard_id", shard_id as u64, true);
    if let Some(b) = bucket {
        j.kv_u64("bucket", b as u64, true);
    }
    j.kv_u32("ledger_id", acct.ledger_id, true);
    j.kv_str("account_type", acct.account_type.as_str(), true);
    j.kv_u32("flags", acct.flags.bits(), true);
    j.kv_i128_str("posted_balance", acct.posted_balance()?, true);
    j.kv_i128_str("available_balance", acct.available_balance()?, true);
    j.kv_str("name", acct.name.as_str(), true);
    j.push_char('}');
    Ok(j.into_string())
}

fn router_error_json(e: &BankError) -> String {
    let mut j = JsonWriter::new();
    j.push_raw(r#"{"error":{"#);
    j.kv_u64("code", e.code.as_u16() as u64, false);
    j.kv_str("message", &e.message, true);
    j.push_raw("}}");
    j.into_string()
}
