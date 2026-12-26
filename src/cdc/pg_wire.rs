//! Pure-Rust PostgreSQL Wire Protocol v3.0 Client with native `rustls` TLS 1.3
//! (`SSLRequest`), hardened RFC 7677 SCRAM-SHA-256 mutual authentication,
//! `standard_conforming_strings = on` SQLi enforcement, automatic `25P02`
//! aborted-transaction `ROLLBACK` recovery, and strict frame bounds checking.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{Sha256, ct_eq, fill_os_random, hex_encode};
use crate::protocol::{
    NetStream, complete_client_tls_handshake, connect_tcp_timeout, read_exact_incremental,
};
use crate::tls::{build_client_tls_config, parse_server_name};
use std::io::{Read, Write};
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

type RawPgQueryResult = BankResult<(BankResult<Vec<Vec<Option<String>>>>, u8)>;

const PG_PROTOCOL_V3: i32 = 196_608; // (3 << 16) | 0
const PG_SSL_REQUEST_CODE: i32 = 80_877_103; // (1234 << 16) | 5679
const MAX_PG_MESSAGE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB safety cap
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

/// TLS negotiation mode for PostgreSQL Wire v3 (`?sslmode=disable|prefer|require`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgSslMode {
    Disable,
    Prefer,
    Require,
}

/// Connection parameters for PostgreSQL Wire v3.
#[derive(Debug, Clone)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
    pub application_name: String,
    pub timeout: Duration,
    pub ssl_mode: PgSslMode,
    pub ssl_root_cert: Option<PathBuf>,
    /// When `true`, refuses Cleartext (`3`) and legacy MD5 (`5`) authentication downgrades.
    pub require_scram: bool,
}

impl PgConfig {
    /// Parse `postgres://[user[:password]@]host[:port]/database[?sslmode=...&sslrootcert=...&require_scram=true]`.
    pub fn parse_dsn(dsn: &str) -> BankResult<Self> {
        let rest = dsn
            .strip_prefix("postgres://")
            .or_else(|| dsn.strip_prefix("postgresql://"))
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    "PostgreSQL DSN must start with postgres:// or postgresql://",
                )
            })?;

        let (main_part, query_part) = match rest.split_once('?') {
            Some((m, q)) => (m, Some(q)),
            None => (rest, None),
        };

        let (auth_host, database) = main_part.split_once('/').ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                "PostgreSQL DSN missing /database path",
            )
        })?;
        if database.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "PostgreSQL DSN database name must not be empty",
            ));
        }

        let (user, password, host_port) = if let Some((creds, hp)) = auth_host.rsplit_once('@') {
            if let Some((u, p)) = creds.split_once(':') {
                (percent_decode(u), percent_decode(p), hp)
            } else {
                (percent_decode(creds), String::new(), hp)
            }
        } else {
            (String::from("postgres"), String::new(), auth_host)
        };

        // Support bracketed IPv6 literals (`[::1]:5432` or `[::1]`) as well as IPv4/hostnames (R2-P2-07).
        let (host, port) = if let Some(rest_bracket) = host_port.strip_prefix('[') {
            let (ipv6_host, after_bracket) = rest_bracket.split_once(']').ok_or_else(|| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    "unterminated '[' in IPv6 PostgreSQL DSN host",
                )
            })?;
            if after_bracket.is_empty() {
                (ipv6_host.to_string(), 5432)
            } else if let Some(p_str) = after_bracket.strip_prefix(':') {
                let port: u16 = p_str.parse().map_err(|_| {
                    BankError::new(ErrorCode::InvalidInput, format!("invalid port '{p_str}'"))
                })?;
                (ipv6_host.to_string(), port)
            } else {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("unexpected trailing characters '{after_bracket}' after IPv6 host"),
                ));
            }
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let port: u16 = p_str.parse().map_err(|_| {
                BankError::new(ErrorCode::InvalidInput, format!("invalid port '{p_str}'"))
            })?;
            (h.to_string(), port)
        } else {
            (host_port.to_string(), 5432)
        };

        if host.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "PostgreSQL DSN host must not be empty",
            ));
        }

        // Default to `Prefer` (opportunistic TLS upgrade, matching libpq, R2-P2-07).
        let mut ssl_mode = PgSslMode::Prefer;
        let mut ssl_root_cert = None;
        let mut require_scram = false;
        let mut application_name = String::from("anvil-cdc");

        if let Some(q) = query_part {
            for pair in q.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                match k {
                    "sslmode" => {
                        ssl_mode = match v.to_ascii_lowercase().as_str() {
                            "disable" => PgSslMode::Disable,
                            "prefer" => PgSslMode::Prefer,
                            "require" | "verify-ca" | "verify-full" => PgSslMode::Require,
                            other => {
                                return Err(BankError::new(
                                    ErrorCode::InvalidInput,
                                    format!("unsupported sslmode '{other}'"),
                                ));
                            }
                        };
                    }
                    "sslrootcert" => {
                        ssl_root_cert = Some(PathBuf::from(percent_decode(v)));
                    }
                    "require_scram" => {
                        require_scram = matches!(v, "1" | "true" | "yes" | "on");
                    }
                    "application_name" => {
                        application_name = percent_decode(v);
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            host,
            port,
            user,
            password,
            database: database.to_string(),
            application_name,
            timeout: Duration::from_secs(30),
            ssl_mode,
            ssl_root_cert,
            require_scram,
        })
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Live PostgreSQL Wire Protocol v3.0 TCP / TLS session.
pub struct PgConnection {
    stream: NetStream,
    timeout: Duration,
    closed: bool,
    in_tx: bool,
    broken: bool,
}

impl PgConnection {
    /// Open TCP connection, negotiate TLS if configured, and execute full
    /// PostgreSQL v3.0 startup & authentication handshake.
    pub fn connect(cfg: &PgConfig) -> BankResult<Self> {
        let mut tcp =
            connect_tcp_timeout((cfg.host.as_str(), cfg.port), cfg.timeout).map_err(|e| {
                BankError::new(
                    ErrorCode::StorageIo,
                    format!(
                        "failed to connect to PostgreSQL at {}:{}: {e}",
                        cfg.host, cfg.port
                    ),
                )
            })?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(cfg.timeout))?;
        tcp.set_write_timeout(Some(cfg.timeout))?;

        let stream = match cfg.ssl_mode {
            PgSslMode::Disable => NetStream::plain(tcp),
            PgSslMode::Prefer | PgSslMode::Require => {
                // Send PostgreSQL SSLRequest (8 bytes: length=8, code=80877103)
                let mut ssl_req = [0u8; 8];
                ssl_req[0..4].copy_from_slice(&8i32.to_be_bytes());
                ssl_req[4..8].copy_from_slice(&PG_SSL_REQUEST_CODE.to_be_bytes());
                tcp.write_all(&ssl_req)?;
                tcp.flush()?;

                let mut resp = [0u8; 1];
                tcp.read_exact(&mut resp)?;
                match resp[0] {
                    b'S' => {
                        let tls_cfg = build_client_tls_config(cfg.ssl_root_cert.as_deref(), None)?;
                        let server_name = parse_server_name(&cfg.host)?;
                        let client =
                            rustls::ClientConnection::new(tls_cfg, server_name).map_err(|e| {
                                BankError::new(
                                    ErrorCode::ProtocolError,
                                    format!("PostgreSQL TLS init failed: {e}"),
                                )
                            })?;
                        let hs_timeout = cfg.timeout.min(Duration::from_secs(10));
                        complete_client_tls_handshake(tcp, client, hs_timeout, cfg.timeout)
                            .map_err(|e| {
                                BankError::new(
                                    ErrorCode::ProtocolError,
                                    format!("PostgreSQL TLS handshake failed: {e}"),
                                )
                            })?
                    }
                    b'N' if cfg.ssl_mode == PgSslMode::Prefer => NetStream::plain(tcp),
                    b'N' => {
                        return Err(BankError::new(
                            ErrorCode::ProtocolError,
                            "PostgreSQL server rejected TLS (sslmode=require)",
                        ));
                    }
                    other => {
                        return Err(BankError::new(
                            ErrorCode::ProtocolError,
                            format!("unexpected PostgreSQL SSLRequest response byte: {other:#x}"),
                        ));
                    }
                }
            }
        };

        let mut conn = Self {
            stream,
            timeout: cfg.timeout,
            closed: true,
            in_tx: false,
            broken: false,
        };
        conn.startup_handshake(cfg)?;
        conn.closed = false;
        Ok(conn)
    }

    fn startup_handshake(&mut self, cfg: &PgConfig) -> BankResult<()> {
        let deadline = Instant::now() + self.timeout;
        self.stream.set_read_deadline(Some(deadline));
        self.stream.set_write_deadline(Some(deadline));
        let res = self.startup_handshake_inner(cfg, deadline);
        self.stream.set_read_deadline(None);
        self.stream.set_write_deadline(None);
        res
    }

    fn startup_handshake_inner(&mut self, cfg: &PgConfig, deadline: Instant) -> BankResult<()> {
        let mut body = Vec::with_capacity(192);
        body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
        for (k, v) in [
            ("user", cfg.user.as_str()),
            ("database", cfg.database.as_str()),
            ("application_name", cfg.application_name.as_str()),
            ("client_encoding", "UTF8"),
            // CRITICAL (D-09): Enforce standard SQL string escaping so backslashes
            // inside `sql_quote_str` can never escape single quotes!
            ("standard_conforming_strings", "on"),
        ] {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);

        let total_len = (body.len() + 4) as i32;
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&body);
        self.stream.write_all(&frame)?;
        self.stream.flush()?;

        let mut scram_state: Option<ScramClientState> = None;
        let mut scram_verified = false;
        let mut scs_confirmed = false;

        loop {
            if Instant::now() >= deadline {
                return Err(BankError::new(
                    ErrorCode::StorageIo,
                    "PostgreSQL startup handshake deadline exceeded",
                ));
            }
            let (tag, payload) = self.read_message(deadline)?;
            match tag {
                b'R' => {
                    if payload.len() < 4 {
                        return Err(BankError::new(
                            ErrorCode::ProtocolError,
                            "truncated PG Authentication message",
                        ));
                    }
                    let auth_code = i32::from_be_bytes(payload[0..4].try_into().unwrap());
                    match auth_code {
                        0 => {
                            // CRITICAL (S-08, R2-P1-13): If `require_scram` is enabled OR
                            // SCRAM-SHA-256 was initiated, reject unauthenticated `AuthenticationOk`
                            // (`trust` bypass or skipped `AuthenticationSASLFinal`)!
                            if (cfg.require_scram || scram_state.is_some()) && !scram_verified {
                                return Err(BankError::new(
                                    ErrorCode::Unauthorized,
                                    "PostgreSQL server skipped SCRAM-SHA-256 mutual authentication",
                                ));
                            }
                        }
                        3 => {
                            if cfg.require_scram {
                                return Err(BankError::new(
                                    ErrorCode::Unauthorized,
                                    "refusing PostgreSQL Cleartext password downgrade (require_scram=true)",
                                ));
                            }
                            let mut p = cfg.password.as_bytes().to_vec();
                            p.push(0);
                            self.write_frontend_msg(b'p', &p)?;
                        }
                        5 => {
                            if cfg.require_scram {
                                return Err(BankError::new(
                                    ErrorCode::Unauthorized,
                                    "refusing PostgreSQL legacy MD5 auth downgrade (require_scram=true)",
                                ));
                            }
                            if payload.len() < 8 {
                                return Err(BankError::new(
                                    ErrorCode::ProtocolError,
                                    "truncated MD5 salt from PostgreSQL",
                                ));
                            }
                            let salt: [u8; 4] = payload[4..8].try_into().unwrap();
                            let hash = pg_md5_password(&cfg.user, &cfg.password, salt);
                            let mut p = hash.into_bytes();
                            p.push(0);
                            self.write_frontend_msg(b'p', &p)?;
                        }
                        10 => {
                            // AuthenticationSASL
                            let mechs = std::str::from_utf8(&payload[4..]).unwrap_or("");
                            if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                                return Err(BankError::new(
                                    ErrorCode::ProtocolError,
                                    format!(
                                        "PostgreSQL SASL server did not advertise SCRAM-SHA-256 (offered: {mechs:?})"
                                    ),
                                ));
                            }
                            let nonce = generate_scram_nonce()?;
                            let state = ScramClientState::new(&nonce);
                            let client_first = state.client_first_message();
                            let mut msg = Vec::with_capacity(32 + client_first.len());
                            msg.extend_from_slice(b"SCRAM-SHA-256\0");
                            msg.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
                            msg.extend_from_slice(client_first.as_bytes());
                            scram_state = Some(state);
                            self.write_frontend_msg(b'p', &msg)?;
                        }
                        11 => {
                            // AuthenticationSASLContinue
                            let server_first =
                                std::str::from_utf8(&payload[4..]).map_err(|_| {
                                    BankError::new(
                                        ErrorCode::ProtocolError,
                                        "non-UTF8 SCRAM server-first-message",
                                    )
                                })?;
                            let st = scram_state.as_mut().ok_or_else(|| {
                                BankError::new(
                                    ErrorCode::ProtocolError,
                                    "unexpected SASLContinue without active SCRAM state",
                                )
                            })?;
                            let client_final =
                                st.process_server_first(server_first, &cfg.password)?;
                            self.write_frontend_msg(b'p', client_final.as_bytes())?;
                        }
                        12 => {
                            // AuthenticationSASLFinal
                            let server_final =
                                std::str::from_utf8(&payload[4..]).map_err(|_| {
                                    BankError::new(
                                        ErrorCode::ProtocolError,
                                        "non-UTF8 SCRAM server-final-message",
                                    )
                                })?;
                            let st = scram_state.as_ref().ok_or_else(|| {
                                BankError::new(
                                    ErrorCode::ProtocolError,
                                    "unexpected SASLFinal without active SCRAM state",
                                )
                            })?;
                            st.verify_server_final(server_final)?;
                            scram_verified = true;
                        }
                        other => {
                            return Err(BankError::new(
                                ErrorCode::ProtocolError,
                                format!("unsupported PostgreSQL auth mechanism code: {other}"),
                            ));
                        }
                    }
                }
                b'S' => {
                    // ParameterStatus: "key\0val\0" — positively require `standard_conforming_strings = on` (D-09, R2-P2-07)
                    if let Some((k, rest)) = split_cstr(&payload)
                        && let Some((v, _)) = split_cstr(rest)
                        && k == "standard_conforming_strings"
                    {
                        if v.eq_ignore_ascii_case("on") {
                            scs_confirmed = true;
                        } else {
                            return Err(BankError::new(
                                ErrorCode::ProtocolError,
                                format!(
                                    "refusing PostgreSQL session with standard_conforming_strings='{v}'"
                                ),
                            ));
                        }
                    }
                }
                b'K' | b'N' => {}
                b'Z' => {
                    if (cfg.require_scram || scram_state.is_some()) && !scram_verified {
                        return Err(BankError::new(
                            ErrorCode::Unauthorized,
                            "PostgreSQL reached ReadyForQuery without verifying SCRAM-SHA-256 server signature",
                        ));
                    }
                    if !scs_confirmed {
                        return Err(BankError::new(
                            ErrorCode::ProtocolError,
                            "PostgreSQL server did not confirm standard_conforming_strings = on",
                        ));
                    }
                    return Ok(());
                }
                b'E' => return Err(parse_pg_error(&payload)),
                _ => {}
            }
        }
    }

    /// Execute a SQL statement or multi-statement script (e.g. `BEGIN; ... COMMIT;`).
    pub fn execute(&mut self, sql: &str) -> BankResult<()> {
        let _ = self.query_rows(sql)?;
        Ok(())
    }

    /// Execute a SQL query and return all text-formatted rows (`Vec<Vec<Option<String>>>`).
    /// Keeps the protocol stream strictly synchronized until `ReadyForQuery` AND
    /// automatically issues `ROLLBACK;` if the backend enters failed transaction
    /// state (`ReadyForQuery('E')`), preventing permanent `SQLSTATE 25P02` wedges (D-08)!
    pub fn query_rows(&mut self, sql: &str) -> BankResult<Vec<Vec<Option<String>>>> {
        let (res, tx_status) = self.query_rows_raw(sql)?;
        if tx_status == b'E' {
            // Best-effort automatic rollback so the session returns to 'I' (Idle)
            let _ = self.query_rows_raw("ROLLBACK;");
        }
        res
    }

    /// Returns `true` iff this session is open, has suffered no transport/protocol errors,
    /// and is in PostgreSQL Idle (`'I'`) transaction state (safe to return to a connection pool).
    #[inline]
    pub fn is_healthy_idle(&self) -> bool {
        !self.closed && !self.broken && !self.in_tx
    }

    fn query_rows_raw(&mut self, sql: &str) -> RawPgQueryResult {
        if self.closed || self.broken {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "PostgreSQL connection is closed or broken",
            ));
        }
        if sql.as_bytes().contains(&0) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "SQL string must not contain NUL bytes",
            ));
        }
        let deadline = Instant::now() + self.timeout;
        self.stream.set_read_deadline(Some(deadline));
        self.stream.set_write_deadline(Some(deadline));
        let res = self.query_rows_raw_inner(sql, deadline);
        self.stream.set_read_deadline(None);
        self.stream.set_write_deadline(None);
        match &res {
            Ok((_, tx_status)) => {
                self.in_tx = *tx_status != b'I';
            }
            Err(_) => {
                self.broken = true;
            }
        }
        res
    }

    fn query_rows_raw_inner(&mut self, sql: &str, deadline: Instant) -> RawPgQueryResult {
        let mut msg = Vec::with_capacity(sql.len() + 1);
        msg.extend_from_slice(sql.as_bytes());
        msg.push(0);
        self.write_frontend_msg(b'Q', &msg)?;

        let mut rows = Vec::new();
        let mut first_error: Option<BankError> = None;

        loop {
            if Instant::now() >= deadline {
                return Err(BankError::new(
                    ErrorCode::StorageIo,
                    "PostgreSQL query wall-clock deadline exceeded",
                ));
            }
            let (tag, payload) = self.read_message(deadline)?;
            match tag {
                b'T' | b'C' | b'I' | b'N' | b'S' => {}
                b'D' => {
                    rows.push(parse_data_row(&payload)?);
                }
                b'E' => {
                    if first_error.is_none() {
                        first_error = Some(parse_pg_error(&payload));
                    }
                }
                b'Z' => {
                    if payload.len() != 1 || !matches!(payload[0], b'I' | b'T' | b'E') {
                        return Err(BankError::new(
                            ErrorCode::ProtocolError,
                            format!("invalid PostgreSQL ReadyForQuery payload: {payload:?}"),
                        ));
                    }
                    let tx_status = payload[0];
                    if let Some(err) = first_error {
                        return Ok((Err(err), tx_status));
                    }
                    return Ok((Ok(rows), tx_status));
                }
                _ => {}
            }
        }
    }

    fn send_terminate(&mut self) {
        if self.closed || self.broken {
            self.closed = true;
            return;
        }
        self.closed = true;
        self.stream.set_write_deadline(Some(
            Instant::now() + self.timeout.min(Duration::from_secs(2)),
        ));
        let _ = self.write_frontend_msg(b'X', &[]);
        self.stream.set_write_deadline(None);
    }

    /// Gracefully send PostgreSQL Terminate (`'X'`) and close the socket.
    pub fn close(mut self) {
        self.send_terminate();
    }

    fn write_frontend_msg(&mut self, tag: u8, body: &[u8]) -> BankResult<()> {
        let total = i32::try_from(body.len() + 4).map_err(|_| {
            BankError::new(
                ErrorCode::BatchTooLarge,
                "PostgreSQL frontend message exceeds i32",
            )
        })?;
        let mut frame = Vec::with_capacity(5 + body.len());
        frame.push(tag);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(body);
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        Ok(())
    }

    fn read_message(&mut self, deadline: Instant) -> BankResult<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr)?;
        let tag = hdr[0];
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        if len < 4 {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("invalid PostgreSQL message length {len}"),
            ));
        }
        let body_len = (len - 4) as usize;
        if body_len > MAX_PG_MESSAGE_BYTES {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("PostgreSQL backend message {body_len} exceeds 64 MiB safety limit"),
            ));
        }
        let body = if body_len > 0 {
            read_exact_incremental(&mut self.stream, body_len, deadline)?
        } else {
            Vec::new()
        };
        Ok((tag, body))
    }
}

impl Drop for PgConnection {
    fn drop(&mut self) {
        self.send_terminate();
    }
}

// ============================================================================
// Bounded Pure-Rust PostgreSQL Connection Pool (`PgPool`)
// ============================================================================

struct PooledEntry {
    conn: PgConnection,
    last_used: Instant,
}

struct PgPoolState {
    idle: Vec<PooledEntry>,
    active: usize,
}

struct SlotReservation<'a> {
    pool: &'a PgPool,
    committed: bool,
}

impl<'a> SlotReservation<'a> {
    fn new(pool: &'a PgPool) -> Self {
        Self {
            pool,
            committed: false,
        }
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active = st.active.saturating_sub(1);
            self.pool.cv.notify_one();
        }
    }
}

/// Bounded synchronous PostgreSQL Wire v3 connection pool.
///
/// Reuses authenticated TLS + SCRAM-SHA-256 sessions across concurrent HTTP
/// threads (eliminating per-request TCP/TLS/PBKDF2 handshake overhead), drops
/// dirty (`in_tx`) or broken sessions automatically, and transparently retries
/// once when an idle connection was reaped by PostgreSQL or a network timeout.
pub struct PgPool {
    cfg: PgConfig,
    max_size: usize,
    idle_timeout: Duration,
    state: Mutex<PgPoolState>,
    cv: Condvar,
}

impl PgPool {
    pub fn new(cfg: PgConfig, max_size: usize) -> Self {
        Self {
            cfg,
            max_size: max_size.max(1),
            idle_timeout: Duration::from_secs(60),
            state: Mutex::new(PgPoolState {
                idle: Vec::new(),
                active: 0,
            }),
            cv: Condvar::new(),
        }
    }

    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    pub fn config(&self) -> &PgConfig {
        &self.cfg
    }

    pub fn idle_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .idle
            .len()
    }

    pub fn active_count(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).active
    }

    /// Check out an existing healthy idle connection or dial a new one (bounded by `max_size`).
    pub fn get(&self) -> BankResult<PgPoolGuard<'_>> {
        self.acquire(true)
    }

    /// Dial a brand-new connection within the pool's `max_size` bound (used for stale-socket retry).
    pub fn get_fresh(&self) -> BankResult<PgPoolGuard<'_>> {
        self.acquire(false)
    }

    fn acquire(&self, allow_idle: bool) -> BankResult<PgPoolGuard<'_>> {
        let deadline = Instant::now() + self.cfg.timeout;
        loop {
            let mut expired: Vec<PgConnection> = Vec::new();
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

            // Evict expired idle sessions (drop outside the mutex so `'X'` terminate never blocks pool).
            let now = Instant::now();
            let mut kept = Vec::with_capacity(st.idle.len());
            for entry in st.idle.drain(..) {
                if now.duration_since(entry.last_used) < self.idle_timeout
                    && entry.conn.is_healthy_idle()
                {
                    kept.push(entry);
                } else {
                    expired.push(entry.conn);
                }
            }
            st.idle = kept;

            if st.active < self.max_size {
                if allow_idle && let Some(entry) = st.idle.pop() {
                    st.active += 1;
                    drop(st);
                    drop(expired);
                    return Ok(PgPoolGuard {
                        pool: self,
                        conn: Some(entry.conn),
                        was_reused: true,
                    });
                }
                // Evict one excess idle connection if total live sessions would exceed `max_size`.
                if st.active + st.idle.len() >= self.max_size
                    && let Some(evicted) = st.idle.pop()
                {
                    expired.push(evicted.conn);
                }
                st.active += 1;
                drop(st);
                let reservation = SlotReservation::new(self);
                drop(expired);

                let conn = PgConnection::connect(&self.cfg)?;
                reservation.commit();
                return Ok(PgPoolGuard {
                    pool: self,
                    conn: Some(conn),
                    was_reused: false,
                });
            }

            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                drop(st);
                drop(expired);
                return Err(BankError::new(
                    ErrorCode::ShardUnavailable,
                    "PostgreSQL connection pool exhausted",
                ));
            };
            drop(expired);
            let _ = self.cv.wait_timeout(st, rem);
        }
    }

    /// Execute a read-only / idempotent operation on a pooled connection, transparently
    /// retrying ONCE on a fresh connection if an idle pooled socket had been closed by the peer.
    pub fn with_conn<T, F>(&self, mut f: F) -> BankResult<T>
    where
        F: FnMut(&mut PgConnection) -> BankResult<T>,
    {
        let mut guard = self.get()?;
        let res = f(&mut guard);
        if guard.was_reused
            && matches!(
                &res,
                Err(e) if matches!(e.code, ErrorCode::StorageIo | ErrorCode::ProtocolError)
            )
        {
            guard.discard();
            let mut fresh = self.get_fresh()?;
            return f(&mut fresh);
        }
        res
    }
}

/// RAII checkout guard returning healthy idle connections to [`PgPool`] on drop.
pub struct PgPoolGuard<'a> {
    pool: &'a PgPool,
    conn: Option<PgConnection>,
    was_reused: bool,
}

impl PgPoolGuard<'_> {
    /// Explicitly discard this connection instead of returning it to the pool.
    pub fn discard(mut self) {
        let _ = self.conn.take();
    }
}

impl Deref for PgPoolGuard<'_> {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("PgPoolGuard connection missing")
    }
}

impl DerefMut for PgPoolGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("PgPoolGuard connection missing")
    }
}

impl Drop for PgPoolGuard<'_> {
    fn drop(&mut self) {
        let mut to_drop: Option<PgConnection> = None;
        {
            let mut st = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active = st.active.saturating_sub(1);
            if let Some(conn) = self.conn.take() {
                if conn.is_healthy_idle() && st.active + st.idle.len() < self.pool.max_size {
                    st.idle.push(PooledEntry {
                        conn,
                        last_used: Instant::now(),
                    });
                } else {
                    to_drop = Some(conn);
                }
            }
            self.pool.cv.notify_one();
        }
        // Drop outside mutex so `'X'` Terminate write never stalls other pool callers.
        drop(to_drop);
    }
}

fn split_cstr(data: &[u8]) -> Option<(&str, &[u8])> {
    let nul = data.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&data[..nul]).ok()?;
    Some((s, &data[nul + 1..]))
}

pub(crate) fn parse_data_row(payload: &[u8]) -> BankResult<Vec<Option<String>>> {
    if payload.len() < 2 {
        return Err(BankError::new(
            ErrorCode::ProtocolError,
            "truncated PG DataRow header",
        ));
    }
    // CRITICAL (N-05): Reject negative `i16` col_count (preventing sign-extension to usize::MAX!)
    // and bound allocation against remaining payload bytes.
    let raw_cols = i16::from_be_bytes([payload[0], payload[1]]);
    if raw_cols < 0 {
        return Err(BankError::new(
            ErrorCode::ProtocolError,
            format!("negative PG DataRow column count: {raw_cols}"),
        ));
    }
    let col_count = raw_cols as usize;
    let max_possible = (payload.len() - 2) / 4;
    if col_count > max_possible {
        return Err(BankError::new(
            ErrorCode::ProtocolError,
            format!("PG DataRow column count {col_count} exceeds payload capacity {max_possible}"),
        ));
    }
    let mut cols = Vec::with_capacity(col_count);
    let mut pos = 2usize;
    for _ in 0..col_count {
        if pos + 4 > payload.len() {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "truncated PG DataRow column length",
            ));
        }
        let clen = i32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if clen < 0 {
            cols.push(None);
        } else {
            let n = clen as usize;
            if pos + n > payload.len() {
                return Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "truncated PG DataRow column value",
                ));
            }
            let s = String::from_utf8_lossy(&payload[pos..pos + n]).into_owned();
            pos += n;
            cols.push(Some(s));
        }
    }
    Ok(cols)
}

fn parse_pg_error(payload: &[u8]) -> BankError {
    let mut severity = "";
    let mut code = "";
    let mut message = "";
    let mut detail = "";
    let mut pos = 0usize;
    while pos < payload.len() {
        let field = payload[pos];
        pos += 1;
        if field == 0 {
            break;
        }
        let end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| pos + rel)
            .unwrap_or(payload.len());
        let val = std::str::from_utf8(&payload[pos..end]).unwrap_or("");
        match field {
            b'S' => severity = val,
            b'C' => code = val,
            b'M' => message = val,
            b'D' => detail = val,
            _ => {}
        }
        pos = (end + 1).min(payload.len());
    }
    let full = if detail.is_empty() {
        format!("PostgreSQL {severity} ({code}): {message}")
    } else {
        format!("PostgreSQL {severity} ({code}): {message} [{detail}]")
    };
    BankError::new(ErrorCode::StorageIo, full)
}

/// Safely quote a UTF-8 SQL string literal for PostgreSQL (requires
/// `standard_conforming_strings = on`, enforced at startup handshake).
pub fn sql_quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '\'' {
            out.push_str("''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

// ============================================================================
// Pure-Rust SCRAM-SHA-256 (RFC 5802 / RFC 7677), HMAC-SHA-256, PBKDF2 & MD5
// ============================================================================

/// HMAC-SHA-256 (RFC 2104) built on Anvil's pure-Rust `Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// PBKDF2-HMAC-SHA-256 (RFC 2898) producing a 32-byte derived key.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// Pure-Rust SCRAM-SHA-256 client handshake state machine (hardened: S-08).
pub struct ScramClientState {
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: [u8; 32],
    processed_server_first: bool,
}

impl ScramClientState {
    pub fn new(client_nonce: &str) -> Self {
        Self::with_user("", client_nonce)
    }

    pub fn with_user(user: &str, client_nonce: &str) -> Self {
        Self {
            client_nonce: client_nonce.to_string(),
            client_first_bare: format!("n={user},r={client_nonce}"),
            expected_server_sig: [0u8; 32],
            processed_server_first: false,
        }
    }

    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    pub fn process_server_first(
        &mut self,
        server_first: &str,
        password: &str,
    ) -> BankResult<String> {
        let mut full_nonce = "";
        let mut salt_b64 = "";
        let mut iterations: u32 = 0;

        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                full_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = v.parse().map_err(|_| {
                    BankError::new(ErrorCode::ProtocolError, "invalid SCRAM iteration count")
                })?;
            }
        }

        // Enforce non-empty server nonce suffix & bounded PBKDF2 iterations (S-08)
        if !full_nonce.starts_with(&self.client_nonce)
            || full_nonce.len() <= self.client_nonce.len()
            || salt_b64.is_empty()
            || iterations == 0
            || iterations > MAX_SCRAM_ITERATIONS
        {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                format!(
                    "invalid or unsafe SCRAM-SHA-256 server-first-message (iterations={iterations})"
                ),
            ));
        }

        let salt = base64_decode(salt_b64)?;
        if salt.is_empty() {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "empty SCRAM-SHA-256 salt",
            ));
        }
        let salted_password = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
        let client_key = hmac_sha256(&salted_password, b"Client Key");
        let stored_key = Sha256::digest(&client_key);
        let client_final_no_proof = format!("c=biws,r={full_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_no_proof
        );
        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_sig[i];
        }

        let server_key = hmac_sha256(&salted_password, b"Server Key");
        self.expected_server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        self.processed_server_first = true;

        Ok(format!(
            "{client_final_no_proof},p={}",
            base64_encode(&proof)
        ))
    }

    pub fn verify_server_final(&self, server_final: &str) -> BankResult<()> {
        if !self.processed_server_first {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "SCRAM-SHA-256 server-final received before server-first",
            ));
        }
        let Some(v_b64) = server_final.strip_prefix("v=") else {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("SCRAM-SHA-256 server-final error: {server_final}"),
            ));
        };
        let got = base64_decode(v_b64)?;
        if !ct_eq(&got, &self.expected_server_sig) {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "SCRAM-SHA-256 server signature verification failed",
            ));
        }
        Ok(())
    }
}

fn generate_scram_nonce() -> BankResult<String> {
    let mut buf = [0u8; 24];
    fill_os_random(&mut buf)?;
    Ok(base64_encode(&buf))
}

/// PostgreSQL legacy MD5 password response (`"md5" + md5(md5(pass+user) + salt)`).
pub fn pg_md5_password(user: &str, password: &str, salt: [u8; 4]) -> String {
    let mut inner_in = Vec::with_capacity(password.len() + user.len());
    inner_in.extend_from_slice(password.as_bytes());
    inner_in.extend_from_slice(user.as_bytes());
    let inner_hex = hex_encode(&md5_digest(&inner_in));

    let mut outer_in = Vec::with_capacity(inner_hex.len() + 4);
    outer_in.extend_from_slice(inner_hex.as_bytes());
    outer_in.extend_from_slice(&salt);
    format!("md5{}", hex_encode(&md5_digest(&outer_in)))
}

/// Pure-Rust RFC 1321 MD5 (used solely for legacy PostgreSQL `md5` auth compatibility).
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let j = i * 4;
            *slot = u32::from_le_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Strict canonical RFC 4648 Base64 decoder (rejects internal padding and
/// non-zero trailing pad bits, S-08).
pub fn base64_decode(input: &str) -> BankResult<Vec<u8>> {
    let bytes = input.trim().as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(BankError::new(
            ErrorCode::ProtocolError,
            "invalid base64 length",
        ));
    }
    let val = |c: u8| -> BankResult<u8> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("invalid base64 char '{}'", c as char),
            )),
        }
    };
    let num_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity(num_chunks * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let v0 = val(chunk[0])? as u32;
        let v1 = val(chunk[1])? as u32;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "invalid non-trailing base64 padding",
            ));
        }
        if pad2 && !pad3 {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "malformed base64 padding '=='",
            ));
        }
        let v2 = if pad2 { 0 } else { val(chunk[2])? as u32 };
        let v3 = if pad3 { 0 } else { val(chunk[3])? as u32 };
        if pad2 && (v1 & 0x0F) != 0 {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "non-canonical base64 padding bits",
            ));
        }
        if !pad2 && pad3 && (v2 & 0x03) != 0 {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "non-canonical base64 padding bits",
            ));
        }
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256_rfc4231_vectors() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_scram_sha256_rfc7677_vector() {
        let mut st = ScramClientState::with_user("user", "rOprNGfwEbeRWgbNEkqO");
        assert_eq!(
            st.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );

        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = st.process_server_first(server_first, "pencil").unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        st.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    #[test]
    fn test_md5_rfc1321_vectors() {
        assert_eq!(
            hex_encode(&md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn test_parse_data_row_rejects_negative_columns() {
        let payload = (-1i16).to_be_bytes();
        assert!(parse_data_row(&payload).is_err());
    }

    #[test]
    fn test_pg_pool_reuse_stale_retry_and_dirty_discard() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop_srv = Arc::clone(&stop);
        let acc_srv = Arc::clone(&accepts);

        let srv = std::thread::spawn(move || {
            let send_msg = |s: &mut std::net::TcpStream, tag: u8, body: &[u8]| {
                let len = (body.len() + 4) as i32;
                let _ = s.write_all(&[tag]);
                let _ = s.write_all(&len.to_be_bytes());
                let _ = s.write_all(body);
                let _ = s.flush();
            };
            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((mut s, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let conn_no = acc_srv.fetch_add(1, Ordering::SeqCst) + 1;
                // Read startup packet
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).is_err() {
                    continue;
                }
                let len = i32::from_be_bytes(hdr) as usize;
                let mut buf = vec![0u8; len.saturating_sub(4)];
                if s.read_exact(&mut buf).is_err() {
                    continue;
                }
                // AuthenticationOk + standard_conforming_strings=on + ReadyForQuery('I')
                send_msg(&mut s, b'R', &0i32.to_be_bytes());
                send_msg(&mut s, b'S', b"standard_conforming_strings\0on\0");
                send_msg(&mut s, b'Z', b"I");

                let mut query_idx = 0usize;
                loop {
                    let mut mhdr = [0u8; 5];
                    if s.read_exact(&mut mhdr).is_err() {
                        break;
                    }
                    let mlen = i32::from_be_bytes([mhdr[1], mhdr[2], mhdr[3], mhdr[4]]) as usize;
                    let mut mbody = vec![0u8; mlen.saturating_sub(4)];
                    if !mbody.is_empty() && s.read_exact(&mut mbody).is_err() {
                        break;
                    }
                    if mhdr[0] == b'X' {
                        break;
                    }
                    if mhdr[0] == b'Q' {
                        query_idx += 1;
                        let sql = std::str::from_utf8(&mbody)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if sql == "DROP_ME" {
                            // Simulate server killing idle socket mid-request -> client must retry fresh!
                            break;
                        }
                        if sql == "LEAVE_IN_TX" {
                            send_msg(&mut s, b'C', b"BEGIN\0");
                            send_msg(&mut s, b'Z', b"T");
                            continue;
                        }
                        // Return single DataRow with `conn_no:query_idx`
                        let val = format!("{conn_no}:{query_idx}");
                        let mut row = Vec::new();
                        row.extend_from_slice(&1i16.to_be_bytes());
                        row.extend_from_slice(&(val.len() as i32).to_be_bytes());
                        row.extend_from_slice(val.as_bytes());
                        send_msg(&mut s, b'D', &row);
                        send_msg(&mut s, b'C', b"SELECT 1\0");
                        send_msg(&mut s, b'Z', b"I");
                    }
                }
            }
        });

        let cfg = PgConfig::parse_dsn(&format!(
            "postgres://u:p@127.0.0.1:{port}/db?sslmode=disable"
        ))
        .unwrap();
        let pool = PgPool::new(cfg, 4);

        // 1. Reuses the exact same authenticated session across 5 sequential queries!
        for expected_q in 1..=5 {
            let val = pool
                .with_conn(|c| {
                    let rows = c.query_rows("SELECT 1")?;
                    Ok(rows[0][0].clone().unwrap())
                })
                .unwrap();
            assert_eq!(val, format!("1:{expected_q}"));
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(pool.idle_count(), 1);
        assert_eq!(pool.active_count(), 0);

        // 2. Dirty (`in_tx`) connection is automatically discarded on return (never reused!)
        {
            let mut g = pool.get().unwrap();
            g.execute("LEAVE_IN_TX").unwrap();
            assert!(!g.is_healthy_idle());
        }
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.active_count(), 0);

        // 3. Next query dials conn #2, then simulating stale server EOF retries transparently on conn #3!
        let v2 = pool
            .with_conn(|c| Ok(c.query_rows("SELECT 1")?[0][0].clone().unwrap()))
            .unwrap();
        assert_eq!(v2, "2:1");
        let mut first_try = true;
        let v3 = pool
            .with_conn(|c| {
                let sql = if first_try {
                    first_try = false;
                    "DROP_ME"
                } else {
                    "SELECT 1"
                };
                Ok(c.query_rows(sql)?[0][0].clone().unwrap())
            })
            .unwrap();
        assert_eq!(v3, "3:1");
        assert_eq!(pool.idle_count(), 1);
        assert_eq!(pool.active_count(), 0);

        stop.store(true, Ordering::SeqCst);
        drop(pool);
        let _ = srv.join();
    }
}
