//! Pure-Rust zero-dependency HTTP/1.1 REST API Server for Retail Core Banking.
//!
//! Features keep-alive connections, bounded headers/body sizes, exact 128-bit
//! JSON encoding, and full retail core banking endpoints (`/v1/...`).

use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::eod::{EodOptions, EodReport, TrialBalanceReport};
use crate::engine::{
    BankClient, EngineMetrics, ExecutionOrigin, IntegrityReport, MAX_TRANSFER_BATCH_SIZE,
};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::hex_encode;
use crate::protocol::json::{
    JsonValue, JsonWriter, ParsedTransferRequest, encode_customer_json, encode_ledgers_list_json,
    encode_outcomes_json, encode_product_json, encode_products_list_json, encode_schedule_json,
    encode_statement_json, encode_transfer_json, parse_account_flags_opt,
    parse_create_customer_json, parse_create_product_json, parse_disburse_loan_json, parse_json,
    parse_ledger_input_json, parse_loan_schedule_json, parse_repay_loan_json,
    parse_transfer_request_json, parse_update_account_json, parse_update_customer_json,
};
use crate::protocol::{
    AuthConfig, AuthScope, NetStream, accept_server_stream, drain_active_connections,
    is_valid_http_header_name, read_exact_incremental, spawn_tcp_accept_loop,
};
use crate::types::{FixedStr, now_ns, timestamp_to_business_day};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpServerConfig {
    pub max_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub request_deadline: Duration,
    pub auth: AuthConfig,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub allow_admin_routes: bool,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 512,
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(15),
            request_deadline: Duration::from_secs(30),
            auth: AuthConfig::default(),
            tls: None,
            allow_admin_routes: true,
        }
    }
}

pub struct HttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    accept_handle: Option<JoinHandle<()>>,
}

impl HttpServer {
    pub fn start(
        bind_addr: impl ToSocketAddrs,
        bank: BankClient,
        shutdown: Arc<AtomicBool>,
    ) -> BankResult<Self> {
        Self::start_with_config(bind_addr, bank, shutdown, HttpServerConfig::default())
    }

    pub fn start_with_config(
        bind_addr: impl ToSocketAddrs,
        bank: BankClient,
        shutdown: Arc<AtomicBool>,
        cfg: HttpServerConfig,
    ) -> BankResult<Self> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::clone(&shutdown);
        let cfg = Arc::new(cfg);
        let max_conns = cfg.max_connections;
        let read_timeout = cfg.read_timeout;
        let write_timeout = cfg.write_timeout;

        let (local_addr, handle) = spawn_tcp_accept_loop(
            bind_addr,
            "anvil-http-accept",
            "anvil-http-conn",
            Arc::clone(&stop),
            Arc::clone(&active_conns),
            max_conns,
            read_timeout,
            write_timeout,
            move |stream| {
                handle_http_connection(stream, bank.clone(), Arc::clone(&stop), Arc::clone(&cfg));
            },
        )?;

        Ok(Self {
            local_addr,
            shutdown,
            active_conns,
            accept_handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::SeqCst)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        drain_active_connections(&self.active_conns, Duration::from_millis(500));
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
    }
}

pub(crate) struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
    pub keep_alive: bool,
    pub is_admin_caller: bool,
}

pub(crate) struct HttpConnPolicy<'a> {
    pub max_body_bytes: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub request_deadline: Duration,
    pub auth: &'a AuthConfig,
    pub tls: Option<&'a Arc<rustls::ServerConfig>>,
    pub allow_admin_routes: bool,
    pub admin_disabled_msg: &'static str,
}

enum HttpParseError {
    Status(u16, BankError),
}

pub(crate) fn split_path_segments(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn serve_http_connection<S, E, H>(
    stream: TcpStream,
    stop: &AtomicBool,
    policy: &HttpConnPolicy<'_>,
    resolve_scope: S,
    format_error: E,
    handle: H,
) where
    S: Fn(&str, &str) -> (AuthScope, bool),
    E: Fn(&BankError) -> String,
    H: Fn(&HttpRequest) -> BankResult<(u16, String)>,
{
    let Ok(net) = accept_server_stream(
        stream,
        policy.tls,
        stop,
        policy.read_timeout,
        policy.write_timeout,
    ) else {
        return;
    };
    let mut reader = BufReader::with_capacity(16 * 1024, net);
    let mut line_buf = Vec::with_capacity(256);
    let mut resp_buf = Vec::with_capacity(4096);

    while !stop.load(Ordering::Relaxed) {
        let req = match read_http_request(&mut reader, &mut line_buf, policy, &resolve_scope) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(HttpParseError::Status(status, err)) => {
                let body = format_error(&err);
                let _ = write_http_response(
                    reader.get_mut(),
                    &mut resp_buf,
                    status,
                    &body,
                    false,
                    policy.write_timeout,
                );
                break;
            }
        };

        let keep_alive = req.keep_alive && !stop.load(Ordering::Relaxed);
        let (status, body) = match handle(&req) {
            Ok((st, json)) => (st, json),
            Err(err) => (err.code.http_status(), format_error(&err)),
        };

        if write_http_response(
            reader.get_mut(),
            &mut resp_buf,
            status,
            &body,
            keep_alive,
            policy.write_timeout,
        )
        .is_err()
            || !keep_alive
        {
            break;
        }
    }
}

fn handle_http_connection(
    stream: TcpStream,
    bank: BankClient,
    stop: Arc<AtomicBool>,
    cfg: Arc<HttpServerConfig>,
) {
    let policy = HttpConnPolicy {
        max_body_bytes: MAX_BODY_BYTES,
        read_timeout: cfg.read_timeout,
        write_timeout: cfg.write_timeout,
        request_deadline: cfg.request_deadline,
        auth: &cfg.auth,
        tls: cfg.tls.as_ref(),
        allow_admin_routes: cfg.allow_admin_routes,
        admin_disabled_msg: "admin routes are disabled on this HTTP listener",
    };
    serve_http_connection(
        stream,
        &stop,
        &policy,
        resolve_http_route_scope,
        error_json,
        |req| route_request(&bank, req),
    );
}

/// Hard byte-bounded line reader using `fill_buf()` / `consume()` (N-02).
/// Never reads or allocates past `max_bytes`, reusing `out` across keep-alive requests.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    deadline: Instant,
    is_request_line: bool,
) -> Result<bool, HttpParseError> {
    out.clear();
    loop {
        if Instant::now() > deadline {
            return Err(HttpParseError::Status(
                408,
                BankError::new(ErrorCode::ProtocolError, "HTTP header deadline exceeded"),
            ));
        }
        let avail = match reader.fill_buf() {
            Ok([]) => {
                return if out.is_empty() {
                    Ok(false)
                } else {
                    Err(HttpParseError::Status(
                        400,
                        BankError::new(ErrorCode::ProtocolError, "premature EOF mid-header"),
                    ))
                };
            }
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if is_request_line && out.is_empty() {
                    return Ok(false);
                }
                return Err(HttpParseError::Status(
                    408,
                    BankError::new(ErrorCode::ProtocolError, "HTTP header read timed out"),
                ));
            }
            Err(e) => return Err(HttpParseError::Status(400, BankError::io(e))),
        };

        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take_len = nl + 1;
            if out.len() + take_len > max_bytes {
                return Err(HttpParseError::Status(
                    431,
                    BankError::new(ErrorCode::ProtocolError, "HTTP header exceeds 64 KiB limit"),
                ));
            }
            out.extend_from_slice(&avail[..take_len]);
            reader.consume(take_len);
            return Ok(true);
        }

        let take_len = avail.len();
        if out.len() + take_len > max_bytes {
            return Err(HttpParseError::Status(
                431,
                BankError::new(ErrorCode::ProtocolError, "HTTP header exceeds 64 KiB limit"),
            ));
        }
        out.extend_from_slice(avail);
        reader.consume(take_len);
    }
}

fn resolve_http_route_scope(method: &str, path: &str) -> (AuthScope, bool) {
    let segs = split_path_segments(path);
    match (method, segs.as_slice()) {
        ("GET", ["health"]) => (AuthScope::Public, false),
        ("POST", ["v1", "admin", ..])
        | ("POST", ["v1", "eod"])
        | ("POST", ["v1", "snapshots"])
        | ("POST", ["v1", "ledgers"])
        | ("POST", ["v1", "products"])
        | ("POST", ["v1", "loans", "disburse"])
        | ("PATCH", ["v1", "accounts", _])
        | ("PATCH", ["v1", "customers", _])
        | ("GET", ["v1", "integrity"])
        | ("GET", ["v1", "cluster", ..]) => (AuthScope::Admin, true),
        _ => (AuthScope::Client, false),
    }
}

fn read_http_request<S>(
    reader: &mut BufReader<NetStream>,
    line_buf: &mut Vec<u8>,
    policy: &HttpConnPolicy<'_>,
    resolve_scope: &S,
) -> Result<Option<HttpRequest>, HttpParseError>
where
    S: Fn(&str, &str) -> (AuthScope, bool),
{
    let deadline = Instant::now() + policy.request_deadline;
    reader.get_mut().set_read_deadline(Some(deadline));
    let res = read_http_request_inner(reader, line_buf, policy, resolve_scope, deadline);
    reader.get_mut().set_read_deadline(None);
    res
}

fn read_http_request_inner<S>(
    reader: &mut BufReader<NetStream>,
    line_buf: &mut Vec<u8>,
    policy: &HttpConnPolicy<'_>,
    resolve_scope: &S,
    deadline: Instant,
) -> Result<Option<HttpRequest>, HttpParseError>
where
    S: Fn(&str, &str) -> (AuthScope, bool),
{
    if !read_line_bounded(reader, line_buf, MAX_HEADER_BYTES, deadline, true)? {
        return Ok(None);
    }
    let mut header_bytes = line_buf.len();
    let req_line_str = std::str::from_utf8(line_buf).map_err(|_| {
        HttpParseError::Status(
            400,
            BankError::new(ErrorCode::ProtocolError, "non-UTF8 HTTP request line"),
        )
    })?;
    let req_line = req_line_str
        .strip_suffix("\r\n")
        .or_else(|| req_line_str.strip_suffix('\n'))
        .unwrap_or(req_line_str);
    // Strict RFC 9112 request-line check: reject empty lines, trailing double CR, bare `\r`, or CTL bytes.
    if req_line.is_empty()
        || req_line
            .bytes()
            .any(|b| b == b'\r' || b < 0x20 || b == 0x7F)
    {
        return Err(HttpParseError::Status(
            400,
            BankError::new(ErrorCode::ProtocolError, "malformed HTTP/1.1 request line"),
        ));
    }
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || version.is_empty() || parts.next().is_some() {
        return Err(HttpParseError::Status(
            400,
            BankError::new(ErrorCode::ProtocolError, "malformed HTTP/1.1 request line"),
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpParseError::Status(
            505,
            BankError::new(
                ErrorCode::ProtocolError,
                format!("unsupported HTTP version '{version}'"),
            ),
        ));
    }
    let method = method.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut content_length: Option<usize> = None;
    let mut bearer_token: Option<String> = None;
    let mut seen_authorization = false;
    let mut keep_alive = version == "HTTP/1.1";
    let mut force_close = false;

    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(HttpParseError::Status(
                431,
                BankError::new(ErrorCode::ProtocolError, "HTTP headers exceed 64 KiB limit"),
            ));
        }
        // Premature EOF before empty `\r\n` terminator MUST abort (N-04).
        if !read_line_bounded(reader, line_buf, remaining, deadline, false)? {
            return Err(HttpParseError::Status(
                400,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "premature EOF before end of HTTP headers",
                ),
            ));
        }
        header_bytes += line_buf.len();
        let line_str = std::str::from_utf8(line_buf).map_err(|_| {
            HttpParseError::Status(
                400,
                BankError::new(ErrorCode::ProtocolError, "non-UTF8 HTTP header"),
            )
        })?;
        let trimmed = line_str
            .strip_suffix("\r\n")
            .or_else(|| line_str.strip_suffix('\n'))
            .unwrap_or(line_str);
        if trimmed.is_empty() {
            break;
        }
        if trimmed
            .bytes()
            .any(|b| b == b'\r' || (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(HttpParseError::Status(
                400,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "illegal control character or bare CR in HTTP header",
                ),
            ));
        }
        // Strict RFC 9112 header syntax (no obs-fold / whitespace before ':').
        let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
            return Err(HttpParseError::Status(
                400,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "malformed HTTP header missing ':'",
                ),
            ));
        };
        if !is_valid_http_header_name(raw_k) {
            return Err(HttpParseError::Status(
                400,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "invalid character in HTTP header name",
                ),
            ));
        }
        let v = raw_v.trim_matches([' ', '\t']);
        if raw_k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpParseError::Status(
                501,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "Transfer-Encoding is not supported",
                ),
            ));
        } else if raw_k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpParseError::Status(
                    400,
                    BankError::new(
                        ErrorCode::ProtocolError,
                        "duplicate Content-Length header forbidden",
                    ),
                ));
            }
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpParseError::Status(
                    400,
                    BankError::new(ErrorCode::ProtocolError, "invalid Content-Length header"),
                ));
            }
            let cl = v.parse::<usize>().map_err(|_| {
                HttpParseError::Status(
                    400,
                    BankError::new(ErrorCode::ProtocolError, "invalid Content-Length header"),
                )
            })?;
            content_length = Some(cl);
        } else if raw_k.eq_ignore_ascii_case("connection") {
            if v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                force_close = true;
                keep_alive = false;
            } else if !force_close
                && v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
            {
                keep_alive = true;
            }
        } else if raw_k.eq_ignore_ascii_case("authorization") {
            // Reject ANY duplicate Authorization header even if the first was non-Bearer/empty (N-P2-07).
            if seen_authorization {
                return Err(HttpParseError::Status(
                    400,
                    BankError::new(
                        ErrorCode::ProtocolError,
                        "duplicate Authorization header forbidden",
                    ),
                ));
            }
            seen_authorization = true;
            if let Some((scheme, tok)) = v.split_once(' ')
                && scheme.eq_ignore_ascii_case("Bearer")
            {
                let t = tok.trim();
                if !t.is_empty() {
                    bearer_token = Some(t.to_string());
                }
            }
        }
    }

    // Enforce path hygiene, admin-listener isolation, RBAC auth, and body limits BEFORE
    // buffering request body bytes (defeats unauth body OOM, NW-P1-03).
    if path.contains("//") || path.contains("..") {
        let e = BankError::new(
            ErrorCode::InvalidInput,
            "malformed path containing '//' or '..'",
        );
        return Err(HttpParseError::Status(e.code.http_status(), e));
    }
    let (scope, is_admin_route) = resolve_scope(&method, &path);
    if is_admin_route && !policy.allow_admin_routes {
        let e = BankError::new(ErrorCode::Forbidden, policy.admin_disabled_msg);
        return Err(HttpParseError::Status(e.code.http_status(), e));
    }
    if let Err(e) = policy.auth.authorize(scope, bearer_token.as_deref()) {
        return Err(HttpParseError::Status(e.code.http_status(), e));
    }
    // Gate admin caller elevation by `policy.allow_admin_routes` so client-only listeners
    // never elevate callers to `ExecutionOrigin::System` (N-P1-05).
    let is_admin_caller = policy.allow_admin_routes
        && (!policy.auth.is_enabled()
            || policy
                .auth
                .authorize(AuthScope::Admin, bearer_token.as_deref())
                .is_ok());

    let cl = content_length.unwrap_or(0);
    if method == "GET" && cl > 0 {
        return Err(HttpParseError::Status(
            400,
            BankError::new(
                ErrorCode::InvalidInput,
                "GET requests must not include a non-empty request body",
            ),
        ));
    }
    if cl > policy.max_body_bytes {
        return Err(HttpParseError::Status(
            413,
            BankError::new(
                ErrorCode::ProtocolError,
                format!(
                    "HTTP body exceeds {} MiB limit",
                    policy.max_body_bytes / (1024 * 1024)
                ),
            ),
        ));
    }
    let body = if cl > 0 {
        read_exact_incremental(reader, cl, deadline).map_err(|e| {
            let status = if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                408
            } else {
                400
            };
            HttpParseError::Status(status, BankError::io(e))
        })?
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        body,
        keep_alive,
        is_admin_caller,
    }))
}

pub(crate) fn write_http_response(
    stream: &mut NetStream,
    resp_buf: &mut Vec<u8>,
    status: u16,
    json_body: &str,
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
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    resp_buf.clear();
    let _ = write!(
        resp_buf,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        json_body.len()
    );
    stream.set_write_deadline(Some(Instant::now() + write_timeout));
    let res = if json_body.len() <= 16 * 1024 {
        // Coalesce responses <= 16 KiB (matching TLS 1.3 max record size) into one syscall.
        resp_buf.extend_from_slice(json_body.as_bytes());
        stream.write_all(resp_buf).and_then(|()| stream.flush())
    } else {
        stream
            .write_all(resp_buf)
            .and_then(|()| stream.write_all(json_body.as_bytes()))
            .and_then(|()| stream.flush())
    };
    stream.set_write_deadline(None);
    res
}

pub(crate) fn parse_body_json(body: &[u8]) -> BankResult<JsonValue> {
    let s = std::str::from_utf8(body)
        .map_err(|_| BankError::new(ErrorCode::InvalidInput, "request body must be valid UTF-8"))?;
    parse_json(s)
}

fn route_request(bank: &BankClient, req: &HttpRequest) -> BankResult<(u16, String)> {
    let segs = split_path_segments(&req.path);
    let is_admin_caller = req.is_admin_caller;

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["health"]) => {
            let m = bank.metrics()?;
            Ok(format_health_response(&m))
        }
        ("GET", ["metrics"]) => {
            let m = bank.metrics()?;
            Ok((200, metrics_to_json(&m)))
        }
        ("POST", ["v1", "ledgers"]) => {
            let v = parse_body_json(&req.body)?;
            let (ledger_id, currency) = parse_ledger_input_json(&v)?;
            bank.register_ledger(ledger_id, currency)?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_u32("ledger_id", ledger_id, false);
            w.kv_str("currency", currency.code_str(), true);
            w.kv_u32("decimals", currency.decimals as u32, true);
            w.push_char('}');
            Ok((201, w.into_string()))
        }
        ("GET", ["v1", "ledgers"]) => {
            let ledgers = bank.list_ledgers()?;
            Ok((200, encode_ledgers_list_json(&ledgers)))
        }
        ("POST", ["v1", "customers"]) => {
            let v = parse_body_json(&req.body)?;
            let input = parse_create_customer_json(&v, "BASIC")?;
            let c = bank.create_customer(input)?;
            Ok((201, encode_customer_json(&c)))
        }
        ("GET", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let c = bank.get_customer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::CustomerNotFound,
                    format!("customer {id} not found"),
                )
            })?;
            Ok((200, encode_customer_json(&c)))
        }
        ("PATCH", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let v = parse_body_json(&req.body)?;
            let u = parse_update_customer_json(&v)?;
            let c = bank.update_customer(id, u.status, u.kyc_tier, u.daily_debit_limit)?;
            Ok((200, encode_customer_json(&c)))
        }
        ("POST", ["v1", "products"]) => {
            let v = parse_body_json(&req.body)?;
            let input = parse_create_product_json(&v)?;
            let p = bank.create_product(input)?;
            Ok((201, encode_product_json(&p)))
        }
        ("GET", ["v1", "products"]) => {
            let prods = bank.list_products()?;
            Ok((200, encode_products_list_json(&prods)))
        }
        ("GET", ["v1", "products", id_str]) => {
            let id: u32 = id_str.parse().map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid product id '{id_str}'"),
                )
            })?;
            let p = bank.get_product(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::ProductNotFound,
                    format!("product {id} not found"),
                )
            })?;
            Ok((200, encode_product_json(&p)))
        }
        ("POST", ["v1", "accounts"]) => {
            let v = parse_body_json(&req.body)?;
            let product_id = v.get_u32_or("product_id", 0)?;
            let (default_type, default_flags) = if product_id != 0 {
                if let Some(p) = bank.get_product(product_id)? {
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
                // Safe non-admin default matches R3-P0-01 client deposit account policy
                (
                    AccountType::Liability,
                    AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                )
            };

            let account_type = match v.get_opt_str("account_type")? {
                Some(s) => AccountType::from_str(s)?,
                None => default_type,
            };
            let flags = parse_account_flags_opt(&v)?.unwrap_or(default_flags);

            let input = CreateAccountInput {
                id: v.get_u128("id")?,
                customer_id: v.get_opt_u128("customer_id")?.unwrap_or(0),
                ledger_id: v.get_u32("ledger_id")?,
                product_id,
                account_type,
                flags,
                overdraft_limit: v.get_opt_u128("overdraft_limit")?,
                min_balance: v.get_opt_u128("min_balance")?,
                max_single_debit: v.get_opt_u128("max_single_debit")?,
                code: v.get_u16_or("code", 0)?,
                name: FixedStr::from_str_checked(v.get_opt_str("name")?.unwrap_or(""))?,
            };
            let origin = if is_admin_caller {
                ExecutionOrigin::System
            } else {
                ExecutionOrigin::Client
            };
            let a = bank.create_account_with_origin(input, origin)?;
            Ok((201, account_to_json(&a)?))
        }
        ("GET", ["v1", "accounts", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let a = bank.get_account(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("account {id} not found"),
                )
            })?;
            Ok((200, account_to_json(&a)?))
        }
        ("PATCH", ["v1", "accounts", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let v = parse_body_json(&req.body)?;
            let u = parse_update_account_json(&v)?;
            let a = bank.update_account(
                id,
                u.flags,
                u.overdraft_limit,
                u.min_balance,
                u.max_single_debit,
            )?;
            Ok((200, account_to_json(&a)?))
        }
        ("GET", ["v1", "accounts", id_str, "statement"]) => {
            let id = parse_path_u128(id_str)?;
            let from_ts = parse_query_u64(&req.query, "from")?.unwrap_or(0);
            let to_ts = parse_query_u64(&req.query, "to")?.unwrap_or(u64::MAX);
            let stmt = bank.get_statement(id, from_ts, to_ts)?;
            Ok((200, encode_statement_json(&stmt)))
        }
        ("POST", ["v1", "transfers"]) => {
            let body_str = std::str::from_utf8(&req.body).map_err(|_| {
                BankError::new(ErrorCode::InvalidInput, "request body must be valid UTF-8")
            })?;
            match parse_transfer_request_json(body_str, MAX_TRANSFER_BATCH_SIZE)? {
                ParsedTransferRequest::Batch(inputs) => {
                    let outcomes = bank.submit_transfers(inputs)?;
                    Ok((200, encode_outcomes_json(&outcomes, None)))
                }
                ParsedTransferRequest::SingleWithFee {
                    principal,
                    fee_transfer_id,
                } => {
                    let (outcomes, fee) =
                        bank.submit_transfer_with_fee(principal, fee_transfer_id)?;
                    Ok((200, encode_outcomes_json(&outcomes, Some(fee))))
                }
                ParsedTransferRequest::Single(input) => {
                    let outcomes = bank.submit_transfers(vec![input])?;
                    Ok((200, encode_outcomes_json(&outcomes, None)))
                }
            }
        }
        ("GET", ["v1", "transfers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let tx = bank.get_transfer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::TransferNotFound,
                    format!("transfer {id} not found"),
                )
            })?;
            Ok((200, encode_transfer_json(&tx)))
        }
        ("POST", ["v1", "loans", "disburse"]) => {
            let v = parse_body_json(&req.body)?;
            let d = parse_disburse_loan_json(&v)?;
            let outcome = bank.disburse_loan(
                d.transfer_id,
                d.loan_account_id,
                d.target_account_id,
                d.amount,
                d.memo,
            )?;
            Ok((200, encode_outcomes_json(&[outcome], None)))
        }
        ("POST", ["v1", "loans", "repay"]) => {
            let v = parse_body_json(&req.body)?;
            let r = parse_repay_loan_json(&v)?;
            let outcomes = bank.repay_loan(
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
            let v = parse_body_json(&req.body)?;
            let (principal, annual_rate_ppm, term_months) = parse_loan_schedule_json(&v)?;
            let sched = bank.loan_schedule(principal, annual_rate_ppm, term_months)?;
            Ok((200, encode_schedule_json(&sched)))
        }
        ("GET", ["v1", "trial-balance"]) => {
            let tb = bank.trial_balance()?;
            Ok((200, trial_balance_to_json(&tb)))
        }
        ("POST", ["v1", "eod"]) => {
            let v = if req.body.is_empty() {
                JsonValue::Object(Vec::new())
            } else {
                parse_body_json(&req.body)?
            };
            let today = timestamp_to_business_day(now_ns());
            let opts = EodOptions {
                business_day: v.get_u32_or("business_day", today)?,
                expire_pending_holds: v.get_bool("expire_pending_holds", true)?,
                accrue_interest: v.get_bool("accrue_interest", true)?,
                capitalize_interest: v.get_bool("capitalize_interest", false)?,
                collect_maintenance_fees: v.get_bool("collect_maintenance_fees", false)?,
                create_snapshot: v.get_bool("create_snapshot", true)?,
                as_of_ts_ns: v.get_u64_or("as_of_ts_ns", 0)?,
            };
            let report = bank.run_eod(opts)?;
            Ok((200, eod_report_to_json(&report)))
        }
        ("POST", ["v1", "snapshots"]) => {
            let path = bank.create_snapshot()?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_str("snapshot_path", &path.to_string_lossy(), false);
            w.push_char('}');
            Ok((201, w.into_string()))
        }
        ("GET", ["v1", "integrity"]) => {
            let rep = bank.verify_integrity()?;
            Ok((200, integrity_to_json(&rep)))
        }
        ("POST", ["v1", "admin", "spill"]) => {
            let v = if req.body.is_empty() {
                JsonValue::Object(Vec::new())
            } else {
                parse_body_json(&req.body)?
            };
            let retain = v.get_u64_or("retain_recent", 0)? as usize;
            let spilled = bank.spill_cold_storage(retain)?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_u64("spilled_transfers", spilled, false);
            w.push_char('}');
            Ok((200, w.into_string()))
        }
        ("POST", ["v1", "admin", "compact"]) => {
            let tid = bank.compact_cold_storage()?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_bool("compacted", tid.is_some(), false);
            if let Some(id) = tid {
                w.kv_u64("new_table_id", id, true);
            }
            w.push_char('}');
            Ok((200, w.into_string()))
        }
        ("POST", ["v1", "admin", "prune-wal"]) => {
            let pruned = bank.prune_wal()? as u64;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_u64("pruned_segments", pruned, false);
            w.push_char('}');
            Ok((200, w.into_string()))
        }
        ("POST", ["v1", "admin", "cdc-ack"]) => {
            let v = parse_body_json(&req.body)?;
            let lsn = v.get_u64_or("lsn", 0)?;
            let evicted = bank.ack_cdc_lsn(lsn)?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_u64("cdc_acked_lsn", lsn, false);
            w.kv_u64("evicted_hot_transfers", evicted, true);
            w.push_char('}');
            Ok((200, w.into_string()))
        }
        ("POST", ["v1", "admin", "promote"]) => {
            let v = parse_body_json(&req.body)?;
            let new_term = v.get_u64_or("term", 0)?;
            bank.promote_to_primary(new_term)?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_str("role", "PRIMARY", false);
            w.kv_u64("term", new_term, true);
            w.push_char('}');
            Ok((200, w.into_string()))
        }
        ("GET", ["v1", "cluster", "replicas"]) => {
            let progress = bank.replication_hub().replica_progress();
            let m = bank.metrics()?;
            let mut w = JsonWriter::new();
            w.push_char('{');
            w.kv_str(
                "role",
                if m.role_is_primary {
                    "PRIMARY"
                } else {
                    "FOLLOWER"
                },
                false,
            );
            w.kv_u64("term", m.term, true);
            w.kv_u64("last_lsn", m.last_lsn, true);
            w.push_key("replicas", true);
            w.push_char('[');
            for (i, (rid, ack)) in progress.iter().enumerate() {
                if i > 0 {
                    w.push_char(',');
                }
                w.push_char('{');
                w.kv_u64("replica_id", *rid, false);
                w.kv_u64("acked_lsn", *ack, true);
                w.kv_u64("lag_lsn", m.last_lsn.saturating_sub(*ack), true);
                w.push_char('}');
            }
            w.push_raw("]}");
            Ok((200, w.into_string()))
        }
        _ => Err(BankError::new(
            ErrorCode::NotFound,
            format!("no route for {} {}", req.method, req.path),
        )),
    }
}

pub(crate) fn parse_path_u128(s: &str) -> BankResult<u128> {
    s.parse::<u128>().map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("invalid u128 path id '{s}'"),
        )
    })
}

pub(crate) fn parse_query_u64(query: &str, key: &str) -> BankResult<Option<u64>> {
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

fn error_json(err: &BankError) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u32("error_code", err.code.as_u16() as u32, false);
    w.kv_str("error", &format!("{:?}", err.code), true);
    w.kv_str("message", &err.message, true);
    w.push_char('}');
    w.into_string()
}

fn account_to_json(a: &Account) -> BankResult<String> {
    let posted = a.posted_balance()?;
    let available = a.available_balance()?;
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u128_str("id", a.id, false);
    w.kv_u128_str("customer_id", a.customer_id, true);
    w.kv_u32("ledger_id", a.ledger_id, true);
    w.kv_u32("product_id", a.product_id, true);
    w.kv_str("account_type", a.account_type.as_str(), true);
    w.kv_u32("flags", a.flags.bits(), true);
    w.kv_u128_str("debits_posted", a.balances.debits_posted, true);
    w.kv_u128_str("credits_posted", a.balances.credits_posted, true);
    w.kv_u128_str("debits_pending", a.balances.debits_pending, true);
    w.kv_u128_str("credits_pending", a.balances.credits_pending, true);
    w.kv_i128_str("posted_balance", posted, true);
    w.kv_i128_str("available_balance", available, true);
    w.kv_u128_str("overdraft_limit", a.overdraft_limit, true);
    w.kv_u128_str("min_balance", a.min_balance, true);
    w.kv_u128_str("max_single_debit", a.max_single_debit, true);
    w.kv_u128_str("accrued_interest_nano", a.accrued_interest_nano, true);
    w.kv_u32("last_accrual_day", a.last_accrual_day, true);
    w.kv_u32("code", a.code as u32, true);
    w.kv_str("name", a.name.as_str(), true);
    w.push_char('}');
    Ok(w.into_string())
}

fn trial_balance_to_json(tb: &TrialBalanceReport) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u64("as_of_lsn", tb.as_of_lsn, false);
    w.kv_u64("generated_at_ns", tb.generated_at_ns, true);
    w.kv_bool("all_balanced", tb.all_balanced, true);
    w.push_key("ledgers", true);
    w.push_char('[');
    for (i, l) in tb.ledgers.iter().enumerate() {
        if i > 0 {
            w.push_char(',');
        }
        w.push_char('{');
        w.kv_u32("ledger_id", l.ledger_id, false);
        w.kv_str("currency", l.currency.code_str(), true);
        w.kv_u64("account_count", l.account_count, true);
        w.kv_u128_str("total_debits_posted", l.total_debits_posted, true);
        w.kv_u128_str("total_credits_posted", l.total_credits_posted, true);
        w.kv_u128_str("total_debits_pending", l.total_debits_pending, true);
        w.kv_u128_str("total_credits_pending", l.total_credits_pending, true);
        w.kv_i128_str("assets_net", l.assets_net, true);
        w.kv_i128_str("expenses_net", l.expenses_net, true);
        w.kv_i128_str("liabilities_net", l.liabilities_net, true);
        w.kv_i128_str("equity_net", l.equity_net, true);
        w.kv_i128_str("revenue_net", l.revenue_net, true);
        w.kv_bool("balanced", l.is_balanced(), true);
        w.push_char('}');
    }
    w.push_raw("]}");
    w.into_string()
}

fn eod_report_to_json(r: &EodReport) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u32("business_day", r.business_day, false);
    w.kv_u64("expired_pending_count", r.expired_pending_count, true);
    w.kv_u64("accrued_accounts_count", r.accrued_accounts_count, true);
    w.kv_u128_str("total_accrued_nano", r.total_accrued_nano, true);
    w.kv_u64(
        "capitalized_transfers_count",
        r.capitalized_transfers_count,
        true,
    );
    w.kv_u128_str("total_capitalized_amount", r.total_capitalized_amount, true);
    w.kv_u64("maintenance_fees_count", r.maintenance_fees_count, true);
    w.kv_u128_str("total_maintenance_fees", r.total_maintenance_fees, true);
    if let Some(lsn) = r.snapshot_lsn {
        w.kv_u64("snapshot_lsn", lsn, true);
    }
    w.push_key("trial_balance", true);
    w.push_raw(&trial_balance_to_json(&r.trial_balance));
    w.push_char('}');
    w.into_string()
}

fn integrity_to_json(r: &IntegrityReport) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_bool("ok", r.ok, false);
    w.kv_bool("journal_reconciled", r.journal_reconciled, true);
    w.kv_bool("pending_reconciled", r.pending_reconciled, true);
    w.kv_u64("total_accounts_checked", r.total_accounts_checked, true);
    w.kv_u64("total_transfers_checked", r.total_transfers_checked, true);
    w.push_key("trial_balance", true);
    w.push_raw(&trial_balance_to_json(&r.trial_balance));
    w.push_char('}');
    w.into_string()
}

fn metrics_to_json(m: &EngineMetrics) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u64("last_lsn", m.last_lsn, false);
    w.kv_str("head_hash", &hex_encode(&m.head_hash), true);
    w.kv_str(
        "role",
        if m.role_is_primary {
            "PRIMARY"
        } else {
            "FOLLOWER"
        },
        true,
    );
    w.kv_u64("term", m.term, true);
    w.kv_u64("ledger_count", m.ledger_count, true);
    w.kv_u64("customer_count", m.customer_count, true);
    w.kv_u64("product_count", m.product_count, true);
    w.kv_u64("account_count", m.account_count, true);
    w.kv_u64("transfer_count", m.transfer_count, true);
    w.kv_u64("hot_transfer_count", m.hot_transfer_count, true);
    w.kv_u64("cold_transfer_count", m.cold_transfer_count, true);
    w.kv_u64("cold_table_count", m.cold_table_count, true);
    w.kv_u64("cold_index_memory_bytes", m.cold_index_memory_bytes, true);
    w.kv_u64("cdc_acked_lsn", m.cdc_acked_lsn, true);
    w.kv_u64("evicted_through_lsn", m.evicted_through_lsn, true);
    w.kv_u64("evicted_transfer_count", m.evicted_transfer_count, true);
    w.kv_u64("open_pending_count", m.open_pending_count, true);
    w.kv_u64("wal_batches_committed", m.wal_batches_committed, true);
    w.kv_u64("group_commits_merged", m.group_commits_merged, true);
    w.kv_u64("snapshots_created", m.snapshots_created, true);
    w.push_char('}');
    w.into_string()
}

fn format_health_response(m: &EngineMetrics) -> (u16, String) {
    let healthy = !m.wal_poisoned;
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_str("status", if healthy { "ok" } else { "unhealthy" }, false);
    w.kv_bool("wal_poisoned", m.wal_poisoned, true);
    w.kv_u64("last_lsn", m.last_lsn, true);
    w.kv_str("head_hash", &hex_encode(&m.head_hash), true);
    w.push_char('}');
    (if healthy { 200 } else { 503 }, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_response_returns_503_when_wal_poisoned() {
        let base = EngineMetrics {
            role_is_primary: true,
            term: 1,
            last_lsn: 42,
            head_hash: [0xAB; 32],
            ledger_count: 1,
            customer_count: 0,
            product_count: 0,
            account_count: 2,
            transfer_count: 10,
            hot_transfer_count: 10,
            cold_transfer_count: 0,
            cold_table_count: 0,
            cold_index_memory_bytes: 0,
            cdc_acked_lsn: 0,
            evicted_through_lsn: 0,
            evicted_transfer_count: 0,
            open_pending_count: 0,
            wal_batches_committed: 10,
            group_commits_merged: 0,
            snapshots_created: 0,
            wal_poisoned: false,
            min_sync_replicas: 1,
        };
        let (st_ok, body_ok) = format_health_response(&base);
        assert_eq!(st_ok, 200);
        assert!(body_ok.contains(r#""status":"ok""#));
        assert!(body_ok.contains(r#""wal_poisoned":false"#));

        let mut poisoned = base;
        poisoned.wal_poisoned = true;
        let (st_bad, body_bad) = format_health_response(&poisoned);
        assert_eq!(st_bad, 503);
        assert!(body_bad.contains(r#""status":"unhealthy""#));
        assert!(body_bad.contains(r#""wal_poisoned":true"#));
    }
}
