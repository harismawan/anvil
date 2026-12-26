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
    RemoteShardConfig, ShardEndpoint, ShardStrategy, ShardedCluster, ShardedTransferResult,
};
use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::customer::{
    CreateCustomerInput, Customer, CustomerStatus, CustomerType, KycTier,
};
use crate::domain::interest::{LoanAmortizationSchedule, generate_loan_schedule};
use crate::domain::product::{CreateProductInput, DayCountConvention, Product, ProductCategory};
use crate::domain::statement::AccountStatement;
use crate::domain::transfer::Transfer;
use crate::engine::{ExecutionOrigin, MAX_TRANSFER_BATCH_SIZE, TransferOutcome};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::hex_encode;
use crate::protocol::json::{
    JsonValue, JsonWriter, ParsedTransferRequest, parse_json, parse_transfer_request_json,
};
use crate::protocol::{
    AuthConfig, AuthScope, ConnectionGuard, NetEndpoint, NetStream, canonical_ip,
    complete_server_tls_handshake, is_valid_http_header_name, read_exact_incremental,
};
use crate::types::{Currency, FixedStr};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 64 * 1024;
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
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        // Immediate startup recovery for any interrupted bucket migration or 2PC transfer
        if let Err(e) = cluster.recover_all() {
            eprintln!(
                "[anvil-router] startup recovery incomplete (fenced buckets stay blocked): {e}"
            );
        }

        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_accept = Arc::clone(&active_conns);
        let stop = Arc::clone(&shutdown);
        let pg_pool_size = cfg.pg_pool_size.clamp(1, 256);
        let pg_pool_warm = cfg.pg_pool_warm.min(pg_pool_size);
        let pg_pool = cfg
            .pg_config
            .clone()
            .map(|pc| Arc::new(PgPool::new(pc, pg_pool_size)));
        let cfg = Arc::new(cfg);

        // One-shot non-blocking PostgreSQL pool warm-up so early RYOW requests avoid
        // cold TCP/TLS/SCRAM-SHA-256 handshake spikes.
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

        // Background 2PC & migration recovery sweeper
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

        // Background shard health & automatic Primary->Follower failover monitor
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

        let accept_cluster = Arc::clone(&cluster);
        let accept_stop = Arc::clone(&stop);
        let accept_cfg = Arc::clone(&cfg);
        let accept_pg_pool = pg_pool.clone();
        let accept_handle = thread::Builder::new()
            .name("anvil-router-accept".to_string())
            .spawn(move || {
                while !accept_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let Some(guard) = ConnectionGuard::try_acquire(
                                &active_accept,
                                accept_cfg.max_connections,
                            ) else {
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(accept_cfg.read_timeout));
                            let _ = stream.set_write_timeout(Some(accept_cfg.write_timeout));
                            let c = Arc::clone(&accept_cluster);
                            let cs = Arc::clone(&accept_stop);
                            let cc = Arc::clone(&accept_cfg);
                            let cp = accept_pg_pool.clone();
                            let _ = thread::Builder::new()
                                .name("anvil-router-conn".to_string())
                                .spawn(move || {
                                    let _guard = guard;
                                    handle_router_connection(stream, c, cs, cc, cp);
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            if accept_stop.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })?;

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
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for RouterServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

// ============================================================================
// Hardened HTTP/1.1 Connection & Request Framing
// ============================================================================

enum LineReadErr {
    Eof,
    TooLarge,
    Timeout,
    Io,
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
    deadline: Instant,
    is_request_line: bool,
) -> Result<(), LineReadErr> {
    buf.clear();
    loop {
        if Instant::now() >= deadline {
            return Err(LineReadErr::Timeout);
        }
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return if is_request_line && buf.is_empty() {
                    Err(LineReadErr::Eof)
                } else {
                    Err(LineReadErr::Timeout)
                };
            }
            Err(_) => return Err(LineReadErr::Io),
        };
        if avail.is_empty() {
            return if buf.is_empty() {
                Err(LineReadErr::Eof)
            } else {
                Err(LineReadErr::Io)
            };
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                return Err(LineReadErr::TooLarge);
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(());
        }
        let n = avail.len();
        if buf.len() + n > max_len {
            return Err(LineReadErr::TooLarge);
        }
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
}

fn handle_router_connection(
    stream: TcpStream,
    cluster: Arc<ShardedCluster>,
    stop: Arc<AtomicBool>,
    cfg: Arc<RouterServerConfig>,
    pg_pool: Option<Arc<PgPool>>,
) {
    let net = if let Some(tls_cfg) = &cfg.tls {
        match complete_server_tls_handshake(
            stream,
            Arc::clone(tls_cfg),
            &stop,
            Duration::from_secs(10),
            cfg.read_timeout,
            cfg.write_timeout,
        ) {
            Ok(n) => n,
            Err(_) => return,
        }
    } else {
        NetStream::plain(stream)
    };

    let mut reader = BufReader::with_capacity(16 * 1024, net);
    let mut line_buf = Vec::with_capacity(256);
    let mut resp_buf = Vec::with_capacity(4096);

    while !stop.load(Ordering::Relaxed) {
        let req_deadline = Instant::now() + cfg.request_deadline;
        reader.get_mut().set_read_deadline(Some(req_deadline));
        match read_line_bounded(
            &mut reader,
            &mut line_buf,
            MAX_HEADER_BYTES,
            req_deadline,
            true,
        ) {
            Ok(()) => {}
            Err(LineReadErr::Eof) | Err(LineReadErr::Io) => break,
            Err(LineReadErr::Timeout) => {
                let _ = write_http_response(
                    reader.get_mut(),
                    &mut resp_buf,
                    408,
                    r#"{"error":{"code":1800,"message":"request line deadline exceeded"}}"#,
                    false,
                    cfg.write_timeout,
                );
                break;
            }
            Err(LineReadErr::TooLarge) => {
                let _ = write_http_response(
                    reader.get_mut(),
                    &mut resp_buf,
                    431,
                    r#"{"error":{"code":1800,"message":"request line exceeds maximum size"}}"#,
                    false,
                    cfg.write_timeout,
                );
                break;
            }
        }
        let Ok(req_line_raw) = std::str::from_utf8(&line_buf) else {
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                400,
                r#"{"error":{"code":1800,"message":"non-UTF8 request line"}}"#,
                false,
                cfg.write_timeout,
            );
            break;
        };
        let req_line = req_line_raw
            .strip_suffix("\r\n")
            .or_else(|| req_line_raw.strip_suffix('\n'))
            .unwrap_or(req_line_raw);
        // Reject empty request lines (prevents infinite `\r\n` Slowloris pinning, R2-P1-12)
        // and reject embedded bare `\r` or CTL bytes (R2-P2-05).
        if req_line.is_empty()
            || req_line
                .bytes()
                .any(|b| b == b'\r' || b < 0x20 || b == 0x7F)
        {
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                400,
                r#"{"error":{"code":1800,"message":"malformed HTTP request line"}}"#,
                false,
                cfg.write_timeout,
            );
            break;
        }
        let mut parts = req_line.split(' ');
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let version = parts.next().unwrap_or("").to_string();
        if method.is_empty()
            || target.is_empty()
            || (version != "HTTP/1.1" && version != "HTTP/1.0")
            || parts.next().is_some()
        {
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                400,
                r#"{"error":{"code":1800,"message":"malformed HTTP request line"}}"#,
                false,
                cfg.write_timeout,
            );
            break;
        }

        let mut content_length: Option<usize> = None;
        let mut keep_alive = version == "HTTP/1.1";
        let mut force_close = false;
        let mut total_hdr_bytes = line_buf.len();
        let mut auth_header: Option<String> = None;
        let mut hdr_error: Option<(u16, &'static str)> = None;

        loop {
            if Instant::now() >= req_deadline {
                hdr_error = Some((408, "request header deadline exceeded"));
                break;
            }
            let remaining = MAX_HEADER_BYTES.saturating_sub(total_hdr_bytes);
            if remaining < 2 {
                hdr_error = Some((431, "headers exceed 64 KiB limit"));
                break;
            }
            match read_line_bounded(&mut reader, &mut line_buf, remaining, req_deadline, false) {
                Ok(()) => {}
                Err(LineReadErr::TooLarge) => {
                    hdr_error = Some((431, "header line exceeds 64 KiB limit"));
                    break;
                }
                Err(LineReadErr::Timeout) => {
                    hdr_error = Some((408, "request header deadline exceeded"));
                    break;
                }
                Err(_) => return,
            }
            total_hdr_bytes += line_buf.len();
            if line_buf == b"\r\n" || line_buf == b"\n" {
                break;
            }
            let Ok(h_str) = std::str::from_utf8(&line_buf) else {
                hdr_error = Some((400, "non-UTF8 header"));
                break;
            };
            let trimmed = h_str
                .strip_suffix("\r\n")
                .or_else(|| h_str.strip_suffix('\n'))
                .unwrap_or(h_str);
            if trimmed
                .bytes()
                .any(|b| b == b'\r' || (b < 0x20 && b != b'\t') || b == 0x7F)
            {
                hdr_error = Some((400, "illegal control byte or bare CR in header"));
                break;
            }
            let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
                hdr_error = Some((400, "malformed header line"));
                break;
            };
            if !is_valid_http_header_name(raw_k) {
                hdr_error = Some((400, "invalid header field name"));
                break;
            }
            let v = raw_v.trim();
            if raw_k.eq_ignore_ascii_case("Transfer-Encoding") {
                hdr_error = Some((501, "Transfer-Encoding is not supported"));
                break;
            } else if raw_k.eq_ignore_ascii_case("Content-Length") {
                if content_length.is_some()
                    || v.is_empty()
                    || !v.bytes().all(|b| b.is_ascii_digit())
                {
                    hdr_error = Some((400, "invalid or duplicate Content-Length"));
                    break;
                }
                match v.parse::<usize>() {
                    Ok(n) => content_length = Some(n),
                    Err(_) => {
                        hdr_error = Some((400, "Content-Length overflow"));
                        break;
                    }
                }
            } else if raw_k.eq_ignore_ascii_case("Connection") {
                if v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                    force_close = true;
                    keep_alive = false;
                } else if !force_close
                    && v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
                {
                    keep_alive = true;
                }
            } else if raw_k.eq_ignore_ascii_case("Authorization") {
                if auth_header.is_some() {
                    hdr_error = Some((400, "duplicate Authorization header forbidden"));
                    break;
                }
                auth_header = Some(v.to_string());
            }
        }

        if let Some((status, msg)) = hdr_error {
            let mut j = JsonWriter::new();
            j.push_raw(r#"{"error":{"#);
            j.kv_u64("code", 1800, false);
            j.kv_str("message", msg, true);
            j.push_raw("}}");
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                status,
                &j.into_string(),
                false,
                cfg.write_timeout,
            );
            break;
        }

        let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
        if path.contains("//") || path.contains("..") {
            let (st, j) = error_response(BankError::new(
                ErrorCode::InvalidInput,
                "malformed path containing '//' or '..'",
            ));
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                st,
                &j,
                false,
                cfg.write_timeout,
            );
            break;
        }
        // CRITICAL (NW-P1-03): Enforce admin-listener isolation, RBAC auth, and GET-without-body
        // BEFORE buffering up to 4 MiB of request body bytes (defeats unauth 2 GiB body OOM)!
        let (scope, is_admin) = route_scope(&method, path);
        if is_admin && !cfg.allow_admin_routes {
            let (st, j) = error_response(BankError::new(
                ErrorCode::Forbidden,
                "cluster admin routes are disabled on this listener",
            ));
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                st,
                &j,
                false,
                cfg.write_timeout,
            );
            break;
        }
        let token = extract_bearer_token(auth_header.as_deref());
        if let Err(e) = cfg.auth.authorize(scope, token) {
            let (st, j) = error_response(e);
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                st,
                &j,
                false,
                cfg.write_timeout,
            );
            break;
        }

        let body_len = content_length.unwrap_or(0);
        if method == "GET" && body_len > 0 {
            let (st, j) = error_response(BankError::new(
                ErrorCode::InvalidInput,
                "GET requests must not include a non-empty request body",
            ));
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                st,
                &j,
                false,
                cfg.write_timeout,
            );
            break;
        }
        if body_len > MAX_BODY_BYTES {
            let _ = write_http_response(
                reader.get_mut(),
                &mut resp_buf,
                413,
                r#"{"error":{"code":1005,"message":"request body exceeds 4 MiB limit"}}"#,
                false,
                cfg.write_timeout,
            );
            break;
        }

        let body = if body_len > 0 {
            match read_exact_incremental(&mut reader, body_len, req_deadline) {
                Ok(b) => b,
                Err(e) => {
                    let status = if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) {
                        408
                    } else {
                        400
                    };
                    let _ = write_http_response(
                        reader.get_mut(),
                        &mut resp_buf,
                        status,
                        r#"{"error":{"code":1800,"message":"incomplete request body or deadline exceeded"}}"#,
                        false,
                        cfg.write_timeout,
                    );
                    break;
                }
            }
        } else {
            Vec::new()
        };
        reader.get_mut().set_read_deadline(None);

        let (status, json_body) = dispatch_router_http(
            &cluster,
            &cfg,
            pg_pool.as_deref(),
            &method,
            path,
            query,
            auth_header.as_deref(),
            &body,
        );

        if write_http_response(
            reader.get_mut(),
            &mut resp_buf,
            status,
            &json_body,
            keep_alive,
            cfg.write_timeout,
        )
        .is_err()
            || !keep_alive
        {
            break;
        }
    }
}

fn route_scope(method: &str, path: &str) -> (AuthScope, bool) {
    let segs: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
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

fn extract_bearer_token(auth_header: Option<&str>) -> Option<&str> {
    let raw = auth_header?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("Bearer") {
        let t = token.trim();
        if !t.is_empty() {
            return Some(t);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn dispatch_router_http(
    cluster: &ShardedCluster,
    cfg: &RouterServerConfig,
    pg_pool: Option<&PgPool>,
    method: &str,
    path: &str,
    query: &str,
    auth_header: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let (scope, is_admin) = route_scope(method, path);
    if is_admin && !cfg.allow_admin_routes {
        return error_response(BankError::new(
            ErrorCode::Forbidden,
            "cluster admin routes are disabled on this listener",
        ));
    }
    let token = extract_bearer_token(auth_header);
    if let Err(e) = cfg.auth.authorize(scope, token) {
        return error_response(e);
    }
    // CRITICAL (N-P1-05): Gate admin caller elevation by `cfg.allow_admin_routes`!
    let is_admin_caller = cfg.allow_admin_routes
        && (!cfg.auth.is_enabled() || cfg.auth.authorize(AuthScope::Admin, token).is_ok());

    match route_request(
        cluster,
        cfg,
        pg_pool,
        method,
        path,
        query,
        is_admin_caller,
        body,
    ) {
        Ok((status, json)) => (status, json),
        Err(e) => error_response(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn route_request(
    cluster: &ShardedCluster,
    cfg: &RouterServerConfig,
    pg_pool: Option<&PgPool>,
    method: &str,
    path: &str,
    query: &str,
    is_admin_caller: bool,
    body: &[u8],
) -> BankResult<(u16, String)> {
    if path.contains("//") || path.contains("..") {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            "malformed path containing '//' or '..'",
        ));
    }
    let segs: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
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
            let ledger_id = v.get_u32("ledger_id")?;
            let code = v.get_str("currency")?;
            let currency = if let Some(num) = v.get_opt_u128("numeric")? {
                let num_u16 = u16::try_from(num).map_err(|_| {
                    BankError::new(
                        ErrorCode::InvalidInput,
                        "currency numeric code overflows u16",
                    )
                })?;
                let dec = v.get_u8_or("decimals", 2)?;
                Currency::new(code, num_u16, dec)?
            } else {
                Currency::from_code(code)?
            };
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
            let mut j = JsonWriter::new();
            j.push_raw("{\"ledgers\":[");
            for (i, (id, c)) in ledgers.iter().enumerate() {
                if i > 0 {
                    j.push_char(',');
                }
                j.push_char('{');
                j.kv_u32("ledger_id", *id, false);
                j.kv_str("currency", c.code_str(), true);
                j.kv_u32("numeric", c.numeric as u32, true);
                j.kv_u32("decimals", c.decimals as u32, true);
                j.push_char('}');
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
        }

        ("POST", ["v1", "customers"]) => {
            let v = parse_body_json(body)?;
            let input = CreateCustomerInput {
                id: v.get_u128("id")?,
                customer_type: CustomerType::from_str(
                    v.get_opt_str("customer_type")?.unwrap_or("INDIVIDUAL"),
                )?,
                kyc_tier: KycTier::from_str(v.get_opt_str("kyc_tier")?.unwrap_or("FULL"))?,
                name: FixedStr::from_str_checked(v.get_str("name")?)?,
                external_ref: FixedStr::from_str_checked(
                    v.get_opt_str("external_ref")?.unwrap_or(""),
                )?,
                daily_debit_limit: v.get_opt_u128("daily_debit_limit")?.unwrap_or(0),
            };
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
            let status = match v.get_opt_str("status")? {
                Some(s) => Some(CustomerStatus::from_str(s)?),
                None => None,
            };
            let kyc_tier = match v.get_opt_str("kyc_tier")? {
                Some(s) => Some(KycTier::from_str(s)?),
                None => None,
            };
            let daily_debit_limit = v.get_opt_u128("daily_debit_limit")?;
            let c = cluster.update_customer(id, status, kyc_tier, daily_debit_limit)?;
            Ok((200, encode_customer_json(&c)))
        }

        ("POST", ["v1", "products"]) => {
            let v = parse_body_json(body)?;
            let input = CreateProductInput {
                id: v.get_u32("id")?,
                code: FixedStr::from_str_checked(v.get_str("code")?)?,
                name: FixedStr::from_str_checked(v.get_str("name")?)?,
                category: ProductCategory::from_str(v.get_str("category")?)?,
                ledger_id: v.get_u32("ledger_id")?,
                annual_interest_rate_ppm: v.get_u32_or("annual_interest_rate_ppm", 0)?,
                day_count: DayCountConvention::from_str(
                    v.get_opt_str("day_count")?.unwrap_or("ACT_365"),
                )?,
                min_balance_for_interest: v.get_opt_u128("min_balance_for_interest")?.unwrap_or(0),
                monthly_maintenance_fee: v.get_opt_u128("monthly_maintenance_fee")?.unwrap_or(0),
                transfer_fee_flat: v.get_opt_u128("transfer_fee_flat")?.unwrap_or(0),
                transfer_fee_bps: v.get_u32_or("transfer_fee_bps", 0)?,
                transfer_fee_min: v.get_opt_u128("transfer_fee_min")?.unwrap_or(0),
                transfer_fee_max: v.get_opt_u128("transfer_fee_max")?.unwrap_or(0),
                default_overdraft_limit: v.get_opt_u128("default_overdraft_limit")?.unwrap_or(0),
                min_balance: v.get_opt_u128("min_balance")?.unwrap_or(0),
                max_single_debit: v.get_opt_u128("max_single_debit")?.unwrap_or(0),
                interest_gl_account_id: v.get_opt_u128("interest_gl_account_id")?.unwrap_or(0),
                fee_income_gl_account_id: v.get_opt_u128("fee_income_gl_account_id")?.unwrap_or(0),
            };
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
            let mut j = JsonWriter::new();
            j.push_raw("{\"products\":[");
            for (i, p) in prods.iter().enumerate() {
                if i > 0 {
                    j.push_char(',');
                }
                j.push_raw(&encode_product_json(p));
            }
            j.push_raw("]}");
            Ok((200, j.into_string()))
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
            let flags = match v.get_opt_u128("flags")? {
                Some(bits) => AccountFlags::from_bits(
                    u32::try_from(bits)
                        .map_err(|_| BankError::new(ErrorCode::InvalidInput, "flags overflow"))?,
                ),
                None => {
                    if product_id != 0 {
                        default_flags
                    } else {
                        match acct_type {
                            AccountType::Liability => AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                            _ => AccountFlags::NONE,
                        }
                    }
                }
            };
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
            let flags = match v.get_opt_u128("flags")? {
                Some(bits) => {
                    let b32 = u32::try_from(bits).map_err(|_| {
                        BankError::new(ErrorCode::InvalidInput, "account flags overflow u32")
                    })?;
                    Some(AccountFlags::from_bits(b32))
                }
                None => None,
            };
            let (acct, shard_id) = cluster.update_account(
                id,
                flags,
                v.get_opt_u128("overdraft_limit")?,
                v.get_opt_u128("min_balance")?,
                v.get_opt_u128("max_single_debit")?,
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
            let outcome = cluster.disburse_loan(
                v.get_u128("transfer_id")?,
                v.get_u128("loan_account_id")?,
                v.get_u128("target_account_id")?,
                v.get_u128("amount")?,
                FixedStr::from_str_checked(v.get_opt_str("memo")?.unwrap_or("LOAN DISBURSEMENT"))?,
            )?;
            Ok((200, encode_outcomes_json(&[outcome], None)))
        }

        ("POST", ["v1", "loans", "repay"]) => {
            let v = parse_body_json(body)?;
            let outcomes = cluster.repay_loan(
                v.get_opt_u128("principal_transfer_id")?.unwrap_or(0),
                v.get_opt_u128("interest_transfer_id")?.unwrap_or(0),
                v.get_u128("source_account_id")?,
                v.get_u128("loan_account_id")?,
                v.get_opt_u128("principal_amount")?.unwrap_or(0),
                v.get_opt_u128("interest_amount")?.unwrap_or(0),
                FixedStr::from_str_checked(v.get_opt_str("memo")?.unwrap_or("LOAN REPAYMENT"))?,
            )?;
            Ok((200, encode_outcomes_json(&outcomes, None)))
        }

        ("POST", ["v1", "loans", "schedule"]) => {
            let v = parse_body_json(body)?;
            let sched = generate_loan_schedule(
                v.get_u128("principal")?,
                v.get_u32("annual_rate_ppm")?,
                v.get_u32("term_months")?,
            )?;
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
            let mut rcfg = RemoteShardConfig::ha_endpoints(endpoints)
                .with_allowed_ips(cfg.allowed_shard_ips.clone());
            if let Some(tls) = &cfg.shard_tls {
                // CRITICAL (R2-P1-04): Never permit untrusted request body to override TLS SNI!
                rcfg = rcfg.with_tls_opt_sni(Arc::clone(tls), cfg.shard_server_name.clone());
            }
            if let Some(tok) = &cfg.shard_auth_token {
                rcfg = rcfg.with_auth_token(tok.clone());
            }
            let ep = ShardEndpoint::remote_with_config(rcfg)?;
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

fn parse_path_u128(s: &str) -> BankResult<u128> {
    s.parse::<u128>().map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("invalid u128 path id '{s}'"),
        )
    })
}

fn parse_query_u64(query: &str, key: &str) -> BankResult<Option<u64>> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            let parsed = v.parse::<u64>().map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidTimestamp,
                    format!("invalid u64 query parameter '{key}': '{v}'"),
                )
            })?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn encode_customer_json(c: &Customer) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u128_str("id", c.id, false);
    w.kv_str("customer_type", c.customer_type.as_str(), true);
    w.kv_str("kyc_tier", c.kyc_tier.as_str(), true);
    w.kv_str("status", c.status.as_str(), true);
    w.kv_str("name", c.name.as_str(), true);
    w.kv_str("external_ref", c.external_ref.as_str(), true);
    w.kv_u128_str("daily_debit_limit", c.daily_debit_limit, true);
    w.kv_u64("created_at_ns", c.created_at_ns, true);
    w.kv_u64("updated_at_ns", c.updated_at_ns, true);
    w.push_char('}');
    w.into_string()
}

fn encode_product_json(p: &Product) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u32("id", p.id, false);
    w.kv_str("code", p.code.as_str(), true);
    w.kv_str("name", p.name.as_str(), true);
    w.kv_str("category", p.category.as_str(), true);
    w.kv_u32("ledger_id", p.ledger_id, true);
    w.kv_str("status", p.status.as_str(), true);
    w.kv_u32("annual_interest_rate_ppm", p.annual_interest_rate_ppm, true);
    w.kv_str("day_count", p.day_count.as_str(), true);
    w.kv_u128_str("min_balance_for_interest", p.min_balance_for_interest, true);
    w.kv_u128_str("monthly_maintenance_fee", p.monthly_maintenance_fee, true);
    w.kv_u128_str("transfer_fee_flat", p.transfer_fee_flat, true);
    w.kv_u32("transfer_fee_bps", p.transfer_fee_bps, true);
    w.kv_u128_str("transfer_fee_min", p.transfer_fee_min, true);
    w.kv_u128_str("transfer_fee_max", p.transfer_fee_max, true);
    w.kv_u128_str("default_overdraft_limit", p.default_overdraft_limit, true);
    w.kv_u128_str("min_balance", p.min_balance, true);
    w.kv_u128_str("max_single_debit", p.max_single_debit, true);
    w.kv_u128_str("interest_gl_account_id", p.interest_gl_account_id, true);
    w.kv_u128_str("fee_income_gl_account_id", p.fee_income_gl_account_id, true);
    w.push_char('}');
    w.into_string()
}

fn encode_transfer_json(t: &Transfer) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u128_str("id", t.id, false);
    w.kv_u128_str("debit_account_id", t.debit_account_id, true);
    w.kv_u128_str("credit_account_id", t.credit_account_id, true);
    w.kv_u32("ledger_id", t.ledger_id, true);
    w.kv_u128_str("amount", t.amount, true);
    w.kv_u128_str("pending_id", t.pending_id, true);
    w.kv_u32("code", t.code as u32, true);
    w.kv_u32("flags", t.flags.bits(), true);
    w.kv_str("status", t.status.as_str(), true);
    w.kv_u64("lsn", t.lsn, true);
    w.kv_u64("timestamp_ns", t.timestamp_ns, true);
    w.kv_str("memo", t.memo.as_str(), true);
    w.push_char('}');
    w.into_string()
}

fn encode_outcomes_json(outcomes: &[TransferOutcome], fee: Option<u128>) -> String {
    let mut w = JsonWriter::with_capacity(outcomes.len().saturating_mul(96).saturating_add(64));
    w.push_char('{');
    if let Some(f) = fee {
        w.kv_u128_str("computed_fee", f, false);
        w.push_key("results", true);
    } else {
        w.push_key("results", false);
    }
    w.push_char('[');
    for (i, o) in outcomes.iter().enumerate() {
        if i > 0 {
            w.push_char(',');
        }
        w.push_char('{');
        match o {
            TransferOutcome::Committed {
                id,
                lsn,
                amount,
                status,
            } => {
                w.kv_str("outcome", "COMMITTED", false);
                w.kv_u128_str("id", *id, true);
                w.kv_u64("lsn", *lsn, true);
                w.kv_u128_str("amount", *amount, true);
                w.kv_str("status", status.as_str(), true);
            }
            TransferOutcome::IdempotentExists {
                id,
                lsn,
                amount,
                status,
            } => {
                w.kv_str("outcome", "IDEMPOTENT_EXISTS", false);
                w.kv_u128_str("id", *id, true);
                w.kv_u64("lsn", *lsn, true);
                w.kv_u128_str("amount", *amount, true);
                w.kv_str("status", status.as_str(), true);
            }
            TransferOutcome::Rejected { id, code, message } => {
                w.kv_str("outcome", "REJECTED", false);
                w.kv_u128_str("id", *id, true);
                w.kv_u32("error_code", code.as_u16() as u32, true);
                w.kv_str("error", &format!("{code:?}"), true);
                w.kv_str("message", message, true);
            }
        }
        w.push_char('}');
    }
    w.push_raw("]}");
    w.into_string()
}

fn encode_statement_json(s: &AccountStatement) -> String {
    let mut w = JsonWriter::with_capacity(s.entries.len().saturating_mul(192).saturating_add(256));
    w.push_char('{');
    w.kv_u128_str("account_id", s.account_id, false);
    w.kv_u32("ledger_id", s.ledger_id, true);
    w.kv_str("currency", s.currency.code_str(), true);
    w.kv_i128_str("opening_balance", s.opening_balance, true);
    w.kv_i128_str("closing_balance", s.closing_balance, true);
    w.kv_u128_str("total_debits", s.total_debits, true);
    w.kv_u128_str("total_credits", s.total_credits, true);
    w.kv_str("sha256_digest", &hex_encode(&s.sha256_digest), true);
    w.push_key("entries", true);
    w.push_char('[');
    for (i, e) in s.entries.iter().enumerate() {
        if i > 0 {
            w.push_char(',');
        }
        w.push_char('{');
        w.kv_u128_str("transfer_id", e.transfer_id, false);
        w.kv_u64("lsn", e.lsn, true);
        w.kv_u64("timestamp_ns", e.timestamp_ns, true);
        w.kv_str("direction", e.direction.as_str(), true);
        w.kv_u128_str("counterparty_account_id", e.counterparty_account_id, true);
        w.kv_u128_str("amount", e.amount, true);
        w.kv_i128_str("running_balance", e.running_balance, true);
        w.kv_u32("code", e.code as u32, true);
        w.kv_str("memo", e.memo.as_str(), true);
        w.push_char('}');
    }
    w.push_raw("]}");
    w.into_string()
}

fn encode_schedule_json(s: &LoanAmortizationSchedule) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u128_str("principal", s.principal, false);
    w.kv_u32("annual_rate_ppm", s.annual_rate_ppm, true);
    w.kv_u32("term_months", s.term_months, true);
    w.kv_u128_str("total_payment", s.total_payment, true);
    w.kv_u128_str("total_interest", s.total_interest, true);
    w.push_key("installments", true);
    w.push_char('[');
    for (i, row) in s.installments.iter().enumerate() {
        if i > 0 {
            w.push_char(',');
        }
        w.push_char('{');
        w.kv_u32("installment_no", row.installment_no, false);
        w.kv_u128_str("opening_principal", row.opening_principal, true);
        w.kv_u128_str("payment_amount", row.payment_amount, true);
        w.kv_u128_str("principal_component", row.principal_component, true);
        w.kv_u128_str("interest_component", row.interest_component, true);
        w.kv_u128_str("closing_principal", row.closing_principal, true);
        w.push_char('}');
    }
    w.push_raw("]}");
    w.into_string()
}

fn strategy_name(s: ShardStrategy) -> &'static str {
    match s {
        ShardStrategy::Modulo => "modulo",
        ShardStrategy::Hash => "hash",
        ShardStrategy::VirtualBuckets { .. } => "virtual_buckets",
    }
}

fn parse_body_json(body: &[u8]) -> BankResult<JsonValue> {
    let s = std::str::from_utf8(body)
        .map_err(|_| BankError::new(ErrorCode::InvalidInput, "request body is not valid UTF-8"))?;
    parse_json(s)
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

fn error_response(e: BankError) -> (u16, String) {
    let mut j = JsonWriter::new();
    j.push_raw(r#"{"error":{"#);
    j.kv_u64("code", e.code.as_u16() as u64, false);
    j.kv_str("message", &e.message, true);
    j.push_raw("}}");
    (e.code.http_status(), j.into_string())
}

fn write_http_response(
    w: &mut NetStream,
    resp_buf: &mut Vec<u8>,
    status: u16,
    body: &str,
    keep_alive: bool,
    write_timeout: Duration,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    resp_buf.clear();
    let _ = write!(
        resp_buf,
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\r\n",
        body.len()
    );
    w.set_write_deadline(Some(Instant::now() + write_timeout));
    let res = if body.len() <= 16 * 1024 {
        // Coalesce small/medium responses (<= 16 KiB, matching TLS 1.3 max record size)
        // into ONE single write_all syscall / TCP packet / TLS record without copying large bodies!
        resp_buf.extend_from_slice(body.as_bytes());
        w.write_all(resp_buf).and_then(|()| w.flush())
    } else {
        w.write_all(resp_buf)
            .and_then(|()| w.write_all(body.as_bytes()))
            .and_then(|()| w.flush())
    };
    w.set_write_deadline(None);
    res
}
