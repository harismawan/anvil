//! Pure-Rust zero-dependency HTTP/1.1 REST API Server for Retail Core Banking.
//!
//! Features keep-alive connections, bounded headers/body sizes, exact 128-bit
//! JSON encoding, and full retail core banking endpoints (`/v1/...`).

use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::customer::{
    CreateCustomerInput, Customer, CustomerStatus, CustomerType, KycTier,
};
use crate::domain::eod::{EodOptions, EodReport, TrialBalanceReport};
use crate::domain::interest::LoanAmortizationSchedule;
use crate::domain::product::{CreateProductInput, DayCountConvention, Product, ProductCategory};
use crate::domain::statement::AccountStatement;
use crate::domain::transfer::{Transfer, TransferFlags, TransferInput, transfer_code};
use crate::engine::{
    BankClient, EngineMetrics, ExecutionOrigin, IntegrityReport, MAX_TRANSFER_BATCH_SIZE,
    TransferOutcome,
};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::hex_encode;
use crate::protocol::json::{JsonValue, JsonWriter, parse_json};
use crate::protocol::{
    AuthConfig, AuthScope, ConnectionGuard, NetStream, complete_server_tls_handshake,
    is_valid_http_header_name, read_exact_incremental,
};
use crate::types::{Currency, FixedStr, now_ns, timestamp_to_business_day};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 64 * 1024;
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
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_accept = Arc::clone(&active_conns);
        let cfg = Arc::new(cfg);

        let handle = thread::Builder::new()
            .name("anvil-http-accept".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let Some(guard) =
                                ConnectionGuard::try_acquire(&active_accept, cfg.max_connections)
                            else {
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(cfg.read_timeout));
                            let _ = stream.set_write_timeout(Some(cfg.write_timeout));
                            let client = bank.clone();
                            let conn_stop = Arc::clone(&stop);
                            let conn_cfg = Arc::clone(&cfg);
                            let _ = thread::Builder::new()
                                .name("anvil-http-conn".to_string())
                                .spawn(move || {
                                    let _guard = guard;
                                    handle_http_connection(stream, client, conn_stop, conn_cfg);
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            if stop.load(Ordering::Relaxed) {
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
        let deadline = Instant::now() + Duration::from_millis(500);
        while self.active_conns.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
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

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    bearer_token: Option<String>,
    body: Vec<u8>,
    keep_alive: bool,
}

enum HttpParseError {
    Status(u16, BankError),
}

fn handle_http_connection(
    stream: TcpStream,
    bank: BankClient,
    stop: Arc<AtomicBool>,
    cfg: Arc<HttpServerConfig>,
) {
    let net = match &cfg.tls {
        Some(tls_cfg) => {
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
        }
        None => NetStream::plain(stream),
    };
    let mut reader = BufReader::with_capacity(16 * 1024, net);

    while !stop.load(Ordering::Relaxed) {
        let req = match read_http_request(&mut reader, &cfg) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(HttpParseError::Status(status, err)) => {
                let body = error_json(&err);
                let _ =
                    write_http_response(reader.get_mut(), status, &body, false, cfg.write_timeout);
                break;
            }
        };

        let keep_alive = req.keep_alive && !stop.load(Ordering::Relaxed);
        let (status, body) = match route_request(&bank, &req, &cfg) {
            Ok((st, json)) => (st, json),
            Err(err) => (err.code.http_status(), error_json(&err)),
        };

        if write_http_response(
            reader.get_mut(),
            status,
            &body,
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

/// Hard byte-bounded line reader using `fill_buf()` / `consume()` (N-02).
/// NEVER reads or allocates even 1 byte past `max_bytes`, closing the single-socket
/// unbounded `BufRead::read_line` OOM abort vulnerability completely!
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
    is_request_line: bool,
) -> Result<Option<Vec<u8>>, HttpParseError> {
    let mut out = Vec::with_capacity(256.min(max_bytes));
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
                    Ok(None)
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
                    return Ok(None);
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
            return Ok(Some(out));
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

fn resolve_http_route_scope(method: &str, path: &str) -> BankResult<(AuthScope, bool)> {
    // Reject path normalization bypasses (`//` or `..`, R2-P2-05)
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
    let res = match (method, segs.as_slice()) {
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
    };
    Ok(res)
}

fn read_http_request(
    reader: &mut BufReader<NetStream>,
    cfg: &HttpServerConfig,
) -> Result<Option<HttpRequest>, HttpParseError> {
    let deadline = Instant::now() + cfg.request_deadline;
    reader.get_mut().set_read_deadline(Some(deadline));
    let res = read_http_request_inner(reader, cfg, deadline);
    reader.get_mut().set_read_deadline(None);
    res
}

fn read_http_request_inner(
    reader: &mut BufReader<NetStream>,
    cfg: &HttpServerConfig,
    deadline: Instant,
) -> Result<Option<HttpRequest>, HttpParseError> {
    let Some(req_line_raw) = read_line_bounded(reader, MAX_HEADER_BYTES, deadline, true)? else {
        return Ok(None);
    };
    let mut header_bytes = req_line_raw.len();
    let req_line_str = std::str::from_utf8(&req_line_raw).map_err(|_| {
        HttpParseError::Status(
            400,
            BankError::new(ErrorCode::ProtocolError, "non-UTF8 HTTP request line"),
        )
    })?;
    let req_line = req_line_str
        .strip_suffix("\r\n")
        .or_else(|| req_line_str.strip_suffix('\n'))
        .unwrap_or(req_line_str);
    // Strict RFC 9112 request-line check: reject trailing double CR, bare `\r`, or CTL bytes (N-P2-08)!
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
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(HttpParseError::Status(
            400,
            BankError::new(ErrorCode::ProtocolError, "malformed HTTP/1.1 request line"),
        ));
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let version = parts[2];
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpParseError::Status(
            505,
            BankError::new(
                ErrorCode::ProtocolError,
                format!("unsupported HTTP version '{version}'"),
            ),
        ));
    }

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
        // CRITICAL (N-04): Premature EOF before empty `\r\n` terminator MUST abort!
        let Some(line_raw) = read_line_bounded(reader, remaining, deadline, false)? else {
            return Err(HttpParseError::Status(
                400,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "premature EOF before end of HTTP headers",
                ),
            ));
        };
        header_bytes += line_raw.len();
        let line_str = std::str::from_utf8(&line_raw).map_err(|_| {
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
        // CRITICAL (R2-P2-05): Reject bare `\r` or CTL bytes inside header lines!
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
        // CRITICAL (N-04): Strict RFC 9112 header syntax (no obs-fold / whitespace before ':')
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
        let k = raw_k;
        let v = raw_v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpParseError::Status(
                501,
                BankError::new(
                    ErrorCode::ProtocolError,
                    "Transfer-Encoding is not supported",
                ),
            ));
        } else if k.eq_ignore_ascii_case("content-length") {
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
            if cl > MAX_BODY_BYTES {
                return Err(HttpParseError::Status(
                    413,
                    BankError::new(ErrorCode::ProtocolError, "HTTP body exceeds 8 MiB limit"),
                ));
            }
            content_length = Some(cl);
        } else if k.eq_ignore_ascii_case("connection") {
            if v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                force_close = true;
                keep_alive = false;
            } else if !force_close
                && v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
            {
                keep_alive = true;
            }
        } else if k.eq_ignore_ascii_case("authorization") {
            // Reject ANY duplicate Authorization header even if the first was non-Bearer/empty (N-P2-07)!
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

    // CRITICAL (NW-P1-03): Enforce path hygiene, admin-listener isolation, RBAC auth, and
    // GET-without-body BEFORE buffering any request body bytes (defeats unauth 4 GiB body OOM)!
    let (scope, is_admin_route) = resolve_http_route_scope(&method, &path)
        .map_err(|e| HttpParseError::Status(e.code.http_status(), e))?;
    if is_admin_route && !cfg.allow_admin_routes {
        let e = BankError::new(
            ErrorCode::Forbidden,
            "admin routes are disabled on this HTTP listener",
        );
        return Err(HttpParseError::Status(e.code.http_status(), e));
    }
    if let Err(e) = cfg.auth.authorize(scope, bearer_token.as_deref()) {
        return Err(HttpParseError::Status(e.code.http_status(), e));
    }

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
    // Incremental body read: NEVER pre-allocates 8 MiB before bytes arrive (N-03)!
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
        bearer_token,
        body,
        keep_alive,
    }))
}

fn write_http_response(
    stream: &mut NetStream,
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
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        json_body.len()
    );
    stream.set_write_deadline(Some(Instant::now() + write_timeout));
    let res = (|| -> io::Result<()> {
        stream.write_all(header.as_bytes())?;
        stream.write_all(json_body.as_bytes())?;
        stream.flush()
    })();
    stream.set_write_deadline(None);
    res
}

fn parse_body_json(req: &HttpRequest) -> BankResult<JsonValue> {
    let s = std::str::from_utf8(&req.body)
        .map_err(|_| BankError::new(ErrorCode::InvalidInput, "request body must be valid UTF-8"))?;
    parse_json(s)
}

fn route_request(
    bank: &BankClient,
    req: &HttpRequest,
    cfg: &HttpServerConfig,
) -> BankResult<(u16, String)> {
    let (scope, is_admin_route) = resolve_http_route_scope(&req.method, &req.path)?;
    let segs: Vec<&str> = req
        .path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if is_admin_route && !cfg.allow_admin_routes {
        return Err(BankError::new(
            ErrorCode::Forbidden,
            "admin routes are disabled on this HTTP listener",
        ));
    }
    cfg.auth.authorize(scope, req.bearer_token.as_deref())?;
    // CRITICAL (N-P1-05): Gate admin caller status by `cfg.allow_admin_routes` so client-only
    // listeners NEVER elevate callers to `ExecutionOrigin::System` on `POST /v1/accounts`!
    let is_admin_caller = cfg.allow_admin_routes
        && (!cfg.auth.is_enabled()
            || cfg
                .auth
                .authorize(AuthScope::Admin, req.bearer_token.as_deref())
                .is_ok());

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
            let v = parse_body_json(req)?;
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
            let mut w = JsonWriter::new();
            w.push_raw("{\"ledgers\":[");
            for (i, (id, c)) in ledgers.iter().enumerate() {
                if i > 0 {
                    w.push_char(',');
                }
                w.push_char('{');
                w.kv_u32("ledger_id", *id, false);
                w.kv_str("currency", c.code_str(), true);
                w.kv_u32("numeric", c.numeric as u32, true);
                w.kv_u32("decimals", c.decimals as u32, true);
                w.push_char('}');
            }
            w.push_raw("]}");
            Ok((200, w.into_string()))
        }
        ("POST", ["v1", "customers"]) => {
            let v = parse_body_json(req)?;
            let input = CreateCustomerInput {
                id: v.get_u128("id")?,
                customer_type: CustomerType::from_str(
                    v.get_opt_str("customer_type")?.unwrap_or("INDIVIDUAL"),
                )?,
                kyc_tier: KycTier::from_str(v.get_opt_str("kyc_tier")?.unwrap_or("BASIC"))?,
                name: FixedStr::from_str_checked(v.get_str("name")?)?,
                external_ref: FixedStr::from_str_checked(
                    v.get_opt_str("external_ref")?.unwrap_or(""),
                )?,
                daily_debit_limit: v.get_opt_u128("daily_debit_limit")?.unwrap_or(0),
            };
            let c = bank.create_customer(input)?;
            Ok((201, customer_to_json(&c)))
        }
        ("GET", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let c = bank.get_customer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::CustomerNotFound,
                    format!("customer {id} not found"),
                )
            })?;
            Ok((200, customer_to_json(&c)))
        }
        ("PATCH", ["v1", "customers", id_str]) => {
            let id = parse_path_u128(id_str)?;
            let v = parse_body_json(req)?;
            let status = match v.get_opt_str("status")? {
                Some(s) => Some(CustomerStatus::from_str(s)?),
                None => None,
            };
            let kyc_tier = match v.get_opt_str("kyc_tier")? {
                Some(s) => Some(KycTier::from_str(s)?),
                None => None,
            };
            let daily_debit_limit = v.get_opt_u128("daily_debit_limit")?;
            let c = bank.update_customer(id, status, kyc_tier, daily_debit_limit)?;
            Ok((200, customer_to_json(&c)))
        }
        ("POST", ["v1", "products"]) => {
            let v = parse_body_json(req)?;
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
            let p = bank.create_product(input)?;
            Ok((201, product_to_json(&p)))
        }
        ("GET", ["v1", "products"]) => {
            let prods = bank.list_products()?;
            let mut w = JsonWriter::new();
            w.push_raw("{\"products\":[");
            for (i, p) in prods.iter().enumerate() {
                if i > 0 {
                    w.push_char(',');
                }
                w.push_raw(&product_to_json(p));
            }
            w.push_raw("]}");
            Ok((200, w.into_string()))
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
            Ok((200, product_to_json(&p)))
        }
        ("POST", ["v1", "accounts"]) => {
            let v = parse_body_json(req)?;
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
            let flags = match v.get_opt_u128("flags")? {
                Some(bits) => {
                    let b32 = u32::try_from(bits).map_err(|_| {
                        BankError::new(ErrorCode::InvalidInput, "account flags overflow u32")
                    })?;
                    AccountFlags::from_bits(b32)
                }
                None => default_flags,
            };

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
            let v = parse_body_json(req)?;
            let flags = match v.get_opt_u128("flags")? {
                Some(bits) => {
                    let b32 = u32::try_from(bits).map_err(|_| {
                        BankError::new(ErrorCode::InvalidInput, "account flags overflow u32")
                    })?;
                    Some(AccountFlags::from_bits(b32))
                }
                None => None,
            };
            let a = bank.update_account(
                id,
                flags,
                v.get_opt_u128("overdraft_limit")?,
                v.get_opt_u128("min_balance")?,
                v.get_opt_u128("max_single_debit")?,
            )?;
            Ok((200, account_to_json(&a)?))
        }
        ("GET", ["v1", "accounts", id_str, "statement"]) => {
            let id = parse_path_u128(id_str)?;
            let from_ts = parse_query_u64(&req.query, "from")?.unwrap_or(0);
            let to_ts = parse_query_u64(&req.query, "to")?.unwrap_or(u64::MAX);
            let stmt = bank.get_statement(id, from_ts, to_ts)?;
            Ok((200, statement_to_json(&stmt)))
        }
        ("POST", ["v1", "transfers"]) => {
            let v = parse_body_json(req)?;
            if let Some(arr) = v.get("transfers") {
                let items = arr.as_array()?;
                if items.len() > MAX_TRANSFER_BATCH_SIZE {
                    return Err(BankError::new(
                        ErrorCode::BatchTooLarge,
                        format!(
                            "batch size {} exceeds MAX_TRANSFER_BATCH_SIZE ({MAX_TRANSFER_BATCH_SIZE})",
                            items.len()
                        ),
                    ));
                }
                let mut inputs = Vec::with_capacity(items.len());
                for item in items {
                    inputs.push(parse_transfer_json(item)?);
                }
                let outcomes = bank.submit_transfers(inputs)?;
                Ok((200, outcomes_to_json(&outcomes, None)))
            } else if v.get_bool("apply_product_fee", false)? {
                let principal = parse_transfer_json(&v)?;
                let fee_id = v.get_u128("fee_transfer_id")?;
                let (outcomes, fee) = bank.submit_transfer_with_fee(principal, fee_id)?;
                Ok((200, outcomes_to_json(&outcomes, Some(fee))))
            } else {
                let input = parse_transfer_json(&v)?;
                let outcomes = bank.submit_transfers(vec![input])?;
                Ok((200, outcomes_to_json(&outcomes, None)))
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
            Ok((200, transfer_to_json(&tx)))
        }
        ("POST", ["v1", "loans", "disburse"]) => {
            let v = parse_body_json(req)?;
            let outcome = bank.disburse_loan(
                v.get_u128("transfer_id")?,
                v.get_u128("loan_account_id")?,
                v.get_u128("target_account_id")?,
                v.get_u128("amount")?,
                FixedStr::from_str_checked(v.get_opt_str("memo")?.unwrap_or("LOAN DISBURSEMENT"))?,
            )?;
            Ok((200, outcomes_to_json(&[outcome], None)))
        }
        ("POST", ["v1", "loans", "repay"]) => {
            let v = parse_body_json(req)?;
            let outcomes = bank.repay_loan(
                v.get_opt_u128("principal_transfer_id")?.unwrap_or(0),
                v.get_opt_u128("interest_transfer_id")?.unwrap_or(0),
                v.get_u128("source_account_id")?,
                v.get_u128("loan_account_id")?,
                v.get_opt_u128("principal_amount")?.unwrap_or(0),
                v.get_opt_u128("interest_amount")?.unwrap_or(0),
                FixedStr::from_str_checked(v.get_opt_str("memo")?.unwrap_or("LOAN REPAYMENT"))?,
            )?;
            Ok((200, outcomes_to_json(&outcomes, None)))
        }
        ("POST", ["v1", "loans", "schedule"]) => {
            let v = parse_body_json(req)?;
            let sched = bank.loan_schedule(
                v.get_u128("principal")?,
                v.get_u32("annual_rate_ppm")?,
                v.get_u32("term_months")?,
            )?;
            Ok((200, schedule_to_json(&sched)))
        }
        ("GET", ["v1", "trial-balance"]) => {
            let tb = bank.trial_balance()?;
            Ok((200, trial_balance_to_json(&tb)))
        }
        ("POST", ["v1", "eod"]) => {
            let v = if req.body.is_empty() {
                JsonValue::Object(Vec::new())
            } else {
                parse_body_json(req)?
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
                parse_body_json(req)?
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
            let v = parse_body_json(req)?;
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
            let v = parse_body_json(req)?;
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

fn parse_transfer_json(v: &JsonValue) -> BankResult<TransferInput> {
    let mut flags = TransferFlags::from_bits(v.get_u32_or("flags", 0)?);
    if v.get_bool("linked", false)? {
        flags = flags.union(TransferFlags::LINKED);
    }
    if v.get_bool("pending", false)? {
        flags = flags.union(TransferFlags::PENDING);
    }
    if v.get_bool("post_pending", false)? {
        flags = flags.union(TransferFlags::POST_PENDING);
    }
    if v.get_bool("void_pending", false)? {
        flags = flags.union(TransferFlags::VOID_PENDING);
    }
    if v.get_bool("reversal", false)? {
        flags = flags.union(TransferFlags::REVERSAL);
    }
    if v.get_bool("balancing_debit", false)? {
        flags = flags.union(TransferFlags::BALANCING_DEBIT);
    }
    if v.get_bool("bypass_min_balance", false)? {
        flags = flags.union(TransferFlags::BYPASS_MIN_BALANCE);
    }

    Ok(TransferInput {
        id: v.get_u128("id")?,
        debit_account_id: v.get_opt_u128("debit_account_id")?.unwrap_or(0),
        credit_account_id: v.get_opt_u128("credit_account_id")?.unwrap_or(0),
        ledger_id: v.get_u32_or("ledger_id", 0)?,
        amount: v.get_opt_u128("amount")?.unwrap_or(0),
        pending_id: v.get_opt_u128("pending_id")?.unwrap_or(0),
        timeout_secs: v.get_u32_or("timeout_secs", 0)?,
        code: v.get_u16_or("code", transfer_code::STANDARD)?,
        flags,
        memo: FixedStr::from_str_checked(v.get_opt_str("memo")?.unwrap_or(""))?,
    })
}

// ============================================================================
// JSON Response Formatters
// ============================================================================

fn error_json(err: &BankError) -> String {
    let mut w = JsonWriter::new();
    w.push_char('{');
    w.kv_u32("error_code", err.code.as_u16() as u32, false);
    w.kv_str("error", &format!("{:?}", err.code), true);
    w.kv_str("message", &err.message, true);
    w.push_char('}');
    w.into_string()
}

fn customer_to_json(c: &Customer) -> String {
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

fn product_to_json(p: &Product) -> String {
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

fn transfer_to_json(t: &Transfer) -> String {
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

fn outcomes_to_json(outcomes: &[TransferOutcome], fee: Option<u128>) -> String {
    let mut w = JsonWriter::new();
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

fn statement_to_json(s: &AccountStatement) -> String {
    let mut w = JsonWriter::new();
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

fn schedule_to_json(s: &LoanAmortizationSchedule) -> String {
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
