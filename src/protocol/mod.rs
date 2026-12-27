//! Hardened network protocols with native `rustls` TLS 1.3 / mTLS, constant-time
//! RBAC token authentication, connection caps, and anti-Slowloris incremental reads:
//! - `binary`: Low-latency CRC32C-verified binary TCP wire protocol (server + client)
//! - `json`: Strict RFC 8259 JSON parser (no duplicate keys, UTF-16 surrogates, node cap)
//! - `http`: Hardened HTTP/1.1 REST API server (smuggling-proof, bounded header reads)

pub mod binary;
pub mod http;
pub mod json;

use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::ct_eq_token;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Role-Based Access Control (RBAC) token policy shared across HTTP and Binary servers.
///
/// When all fields are `None` (default), servers run in open development/test mode.
/// When any token is configured, clients MUST authenticate with a matching constant-time
/// Bearer token (HTTP `Authorization: Bearer <token>` or Binary `WireOpcode::Authenticate`).
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Token granting standard client banking operations (ledgers, customers, accounts, transfers).
    pub api_token: Option<String>,
    /// Token granting privileged admin operations (EOD, snapshots, promote, spill, compact,
    /// prune-wal, cdc-ack, system 2PC transfers) AND all client operations.
    pub admin_token: Option<String>,
    /// Token granting replication/CDC WAL streaming (`FetchWalFrames`, `AckCdcLsn`).
    pub replication_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScope {
    Public,
    Client,
    Admin,
    Replication,
}

impl AuthConfig {
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.api_token.is_some() || self.admin_token.is_some() || self.replication_token.is_some()
    }

    /// Check whether `presented_token` satisfies `required_scope` in constant time.
    pub fn authorize(&self, required: AuthScope, presented: Option<&str>) -> BankResult<()> {
        if required == AuthScope::Public {
            return Ok(());
        }
        if !self.is_enabled() {
            return Ok(());
        }
        let Some(tok) = presented else {
            return Err(BankError::new(
                ErrorCode::Unauthorized,
                "missing authentication token",
            ));
        };
        let tok_bytes = tok.as_bytes();
        let is_admin = self
            .admin_token
            .as_deref()
            .is_some_and(|t| ct_eq_token(t.as_bytes(), tok_bytes));
        let is_api = self
            .api_token
            .as_deref()
            .is_some_and(|t| ct_eq_token(t.as_bytes(), tok_bytes));
        let is_repl = self
            .replication_token
            .as_deref()
            .is_some_and(|t| ct_eq_token(t.as_bytes(), tok_bytes));

        // Strict fail-closed RBAC (R2-P0-01):
        // - `Admin` satisfies all scopes
        // - `Client` requires `api_token` or `admin_token` (NEVER open when only `replication_token` is set!)
        // - `Admin` requires `admin_token` ONLY (NEVER escalates `api_token`!)
        // - `Replication` requires `replication_token` or `admin_token` (NEVER escalates `api_token`!)
        let allowed = match required {
            AuthScope::Public => true,
            AuthScope::Client => is_admin || is_api,
            AuthScope::Admin => is_admin,
            AuthScope::Replication => is_admin || is_repl,
        };

        if allowed {
            Ok(())
        } else {
            Err(BankError::new(
                ErrorCode::Forbidden,
                format!("token lacks required {:?} permission", required),
            ))
        }
    }
}

/// Validate an HTTP header field-name against RFC 9110 §5.6.2 `tchar` token syntax.
#[inline]
pub(crate) fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && !name.bytes().any(|b| {
            b <= 0x20
                || b >= 0x7F
                || matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

enum NetStreamInner {
    Plain(TcpStream),
    TlsServer {
        conn: Box<rustls::ServerConnection>,
        sock: TcpStream,
    },
    TlsClient {
        conn: Box<rustls::ClientConnection>,
        sock: TcpStream,
    },
}

/// Unified synchronous stream supporting Plain TCP and native `rustls` TLS 1.3 / mTLS
/// with strict wall-clock read AND write deadline enforcement across both Plain TCP and
/// step-by-step TLS record I/O (defeats TLS handshake, slow-write, and slow-read Slowloris).
pub struct NetStream {
    inner: NetStreamInner,
    base_read_timeout: Option<Duration>,
    base_write_timeout: Option<Duration>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl NetStream {
    pub fn plain(stream: TcpStream) -> Self {
        let base_read_timeout = stream.read_timeout().ok().flatten();
        let base_write_timeout = stream.write_timeout().ok().flatten();
        Self {
            inner: NetStreamInner::Plain(stream),
            base_read_timeout,
            base_write_timeout,
            read_deadline: None,
            write_deadline: None,
        }
    }

    fn tcp_stream(&self) -> &TcpStream {
        match &self.inner {
            NetStreamInner::Plain(s) => s,
            NetStreamInner::TlsServer { sock, .. } => sock,
            NetStreamInner::TlsClient { sock, .. } => sock,
        }
    }

    /// Arm (or clear) a hard wall-clock read deadline enforced on EVERY underlying
    /// `TcpStream::read` / `rustls::ConnectionCommon::read_tls` syscall (NW-P1-01).
    pub(crate) fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        self.read_deadline = deadline;
        if deadline.is_none() {
            let _ = self.tcp_stream().set_read_timeout(self.base_read_timeout);
        }
    }

    /// Arm (or clear) a hard wall-clock write deadline enforced on EVERY underlying
    /// `TcpStream::write` / `rustls::ConnectionCommon::write_tls` syscall (defeats Slow-Read DoS).
    pub(crate) fn set_write_deadline(&mut self, deadline: Option<Instant>) {
        self.write_deadline = deadline;
        if deadline.is_none() {
            let _ = self.tcp_stream().set_write_timeout(self.base_write_timeout);
        }
    }
}

fn apply_step_timeout(
    sock: &TcpStream,
    base: Option<Duration>,
    deadline: Option<Instant>,
    is_read: bool,
) -> io::Result<()> {
    if let Some(dl) = deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if is_read {
                    "stream read wall-clock deadline exceeded"
                } else {
                    "stream write wall-clock deadline exceeded"
                },
            ));
        }
        let rem = dl - now;
        let eff = match base {
            Some(b) => rem.min(b),
            None => rem,
        }
        .max(Duration::from_millis(1));
        if is_read {
            let _ = sock.set_read_timeout(Some(eff));
        } else {
            let _ = sock.set_write_timeout(Some(eff));
        }
    }
    Ok(())
}

fn write_tls_all<D>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut TcpStream,
    base_write: Option<Duration>,
    write_deadline: Option<Instant>,
) -> io::Result<()> {
    while conn.wants_write() {
        apply_step_timeout(sock, base_write, write_deadline, false)?;
        match conn.write_tls(sock) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write TLS ciphertext bytes",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_tls_stream<D>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut TcpStream,
    base_write: Option<Duration>,
    write_deadline: Option<Instant>,
    buf: &[u8],
) -> io::Result<usize> {
    if conn.wants_write() {
        write_tls_all(conn, sock, base_write, write_deadline)?;
    }
    let n = conn.writer().write(buf)?;
    write_tls_all(conn, sock, base_write, write_deadline)?;
    Ok(n)
}

fn flush_tls_stream<D>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut TcpStream,
    base_write: Option<Duration>,
    write_deadline: Option<Instant>,
) -> io::Result<()> {
    conn.writer().flush()?;
    write_tls_all(conn, sock, base_write, write_deadline)?;
    sock.flush()
}

fn read_tls_step_with_deadline<D>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut TcpStream,
    base_read: Option<Duration>,
    base_write: Option<Duration>,
    deadline: Option<Instant>,
    buf: &mut [u8],
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    loop {
        match conn.reader().read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if conn.wants_write() {
            let res = write_tls_all(conn, sock, base_write, deadline);
            let _ = sock.set_write_timeout(base_write);
            res?;
        }
        apply_step_timeout(sock, base_read, deadline, true)?;
        match conn.read_tls(sock) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF on TLS stream before close_notify",
                ));
            }
            Ok(_) => {
                if let Err(e) = conn.process_new_packets() {
                    let alert_timeout = match deadline {
                        Some(dl) => dl
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(250)),
                        None => Duration::from_millis(250),
                    };
                    if !alert_timeout.is_zero() {
                        let _ = sock
                            .set_write_timeout(Some(alert_timeout.max(Duration::from_millis(1))));
                        let _ = conn.write_tls(sock);
                        let _ = sock.set_write_timeout(base_write);
                    }
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn drive_tls_handshake<D>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut TcpStream,
    stop: Option<&AtomicBool>,
    deadline: Instant,
    slice: Option<Duration>,
) -> io::Result<()> {
    while conn.is_handshaking() || conn.wants_write() {
        if let Some(flag) = stop
            && flag.load(Ordering::Relaxed)
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "server shutting down during TLS handshake",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake wall-clock deadline exceeded",
            ));
        }
        let mut rem = deadline - now;
        if let Some(s) = slice {
            rem = rem.min(s);
        }
        rem = rem.max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(rem));
        let _ = sock.set_write_timeout(Some(rem));

        if conn.wants_write() {
            match conn.write_tls(sock) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write TLS handshake flight",
                    ));
                }
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        if conn.is_handshaking() && conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during TLS handshake",
                    ));
                }
                Ok(_) => {
                    if let Err(e) = conn.process_new_packets() {
                        let _ = conn.write_tls(sock);
                        return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        } else {
            break;
        }
    }
    Ok(())
}

impl Read for NetStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let base_read = self.base_read_timeout;
        let base_write = self.base_write_timeout;
        let deadline = self.read_deadline;
        match &mut self.inner {
            NetStreamInner::Plain(s) => {
                apply_step_timeout(s, base_read, deadline, true)?;
                s.read(buf)
            }
            NetStreamInner::TlsServer { conn, sock } => {
                read_tls_step_with_deadline(conn, sock, base_read, base_write, deadline, buf)
            }
            NetStreamInner::TlsClient { conn, sock } => {
                read_tls_step_with_deadline(conn, sock, base_read, base_write, deadline, buf)
            }
        }
    }
}

impl Write for NetStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let base_write = self.base_write_timeout;
        let write_deadline = self.write_deadline;
        match &mut self.inner {
            NetStreamInner::Plain(s) => {
                apply_step_timeout(s, base_write, write_deadline, false)?;
                s.write(buf)
            }
            NetStreamInner::TlsServer { conn, sock } => {
                write_tls_stream(conn, sock, base_write, write_deadline, buf)
            }
            NetStreamInner::TlsClient { conn, sock } => {
                write_tls_stream(conn, sock, base_write, write_deadline, buf)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let base_write = self.base_write_timeout;
        let write_deadline = self.write_deadline;
        match &mut self.inner {
            NetStreamInner::Plain(s) => {
                apply_step_timeout(s, base_write, write_deadline, false)?;
                s.flush()
            }
            NetStreamInner::TlsServer { conn, sock } => {
                flush_tls_stream(conn, sock, base_write, write_deadline)
            }
            NetStreamInner::TlsClient { conn, sock } => {
                flush_tls_stream(conn, sock, base_write, write_deadline)
            }
        }
    }
}

/// RAII active-connection counter enforcing `max_connections` cap and clean drain (N-03, N-09).
pub(crate) struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    pub fn try_acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut curr = active.load(Ordering::Relaxed);
        loop {
            if curr >= max {
                return None;
            }
            match active.compare_exchange_weak(curr, curr + 1, Ordering::SeqCst, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(v) => curr = v,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical IPv4
/// form so unspecified-address checks (`::ffff:0.0.0.0`), IP allowlists, and duplicate
/// endpoint checks cannot be bypassed via dual-stack IPv4-mapped IPv6 literals.
#[inline]
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

#[inline]
pub(crate) fn canonical_socket_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(sa.ip()), sa.port())
}

#[inline]
fn is_c_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

/// Validated canonical `HOST:PORT` peer network endpoint supporting numeric IPv4/IPv6
/// literals AND dynamic DNS hostnames (Docker Compose services, Kubernetes StatefulSet FQDNs).
///
/// Unlike a pre-resolved `SocketAddr`, `NetEndpoint` preserves the hostname across restarts,
/// topology persistence (`cluster-topo.bin`), `FollowLeader` retargeting, TLS SNI/SAN
/// verification, and dynamic per-connect DNS re-resolution whenever Pod/container IPs change.
/// Strictly rejects port `0`, unspecified bind addresses (`0.0.0.0`, `::`), and malformed labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetEndpoint {
    canonical: String,
    host: String,
    port: u16,
}

impl NetEndpoint {
    /// Parse and strictly validate a `HOST:PORT`, `IPv4:PORT`, or `[IPv6]:PORT` endpoint.
    pub fn parse(raw: &str) -> BankResult<Self> {
        let s = raw.trim();
        if s.is_empty() || s.len() > 260 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid network endpoint '{raw}': empty or exceeds 260 bytes"),
            ));
        }
        if s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "invalid network endpoint '{raw}': contains whitespace or non-ASCII control characters"
                ),
            ));
        }
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Self::from_socket_addr(sa);
        }
        if s.starts_with('[') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid bracketed IPv6 endpoint '{raw}'"),
            ));
        }
        let Some((host_raw, port_str)) = s.rsplit_once(':') else {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid network endpoint '{raw}': expected HOST:PORT"),
            ));
        };
        if host_raw.contains(':') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "invalid network endpoint '{raw}': IPv6 literals must be bracketed as [addr]:port"
                ),
            ));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid port in endpoint '{raw}'"),
            )
        })?;
        if port == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid network endpoint '{raw}': port 0 is forbidden"),
            ));
        }
        let host_trimmed = host_raw.strip_suffix('.').unwrap_or(host_raw);
        let host = host_trimmed.to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid hostname in endpoint '{raw}'"),
            ));
        }
        if host.starts_with('.') || host.ends_with('.') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid hostname in endpoint '{raw}': empty DNS label"),
            ));
        }
        let mut last_label = "";
        let mut label_count = 0usize;
        let mut all_c_numeric = true;
        for label in host.split('.') {
            label_count += 1;
            if label.is_empty() || label.len() > 63 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid DNS label length in endpoint '{raw}'"),
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("DNS label cannot start or end with '-' in endpoint '{raw}'"),
                ));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid DNS label character in endpoint '{raw}'"),
                ));
            }
            if !is_c_numeric_label(label) {
                all_c_numeric = false;
            }
            last_label = label;
        }
        // RFC 1123 / anti-`inet_aton`-shorthand bypass: reject all-numeric or `0x` hex final
        // labels AND 1..=4 all-numeric C-style literals (`0:7000`, `0x0:7000`, `0.0.0.0x0:7000`,
        // `0x7f000001:7000`, `0177.0.0.0x1:7000`, `2130706433:7000`).
        if is_c_numeric_label(last_label) || (label_count <= 4 && all_c_numeric) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid numeric/hex shorthand hostname in endpoint '{raw}'"),
            ));
        }
        let canonical = format!("{host}:{port}");
        Ok(Self {
            canonical,
            host,
            port,
        })
    }

    /// Construct a strictly validated endpoint from a numeric [`SocketAddr`].
    /// Canonicalizes IPv4-mapped IPv6 addresses (`[::ffff:a.b.c.d]`) to IPv4 and
    /// rejects port `0` as well as unspecified targets (`0.0.0.0`, `::`, `::ffff:0.0.0.0`).
    pub fn from_socket_addr(addr: SocketAddr) -> BankResult<Self> {
        let canon = canonical_socket_addr(addr);
        if canon.port() == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid socket address '{addr}': port 0 is forbidden"),
            ));
        }
        if canon.ip().is_unspecified() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unspecified address '{addr}' cannot be used as a peer endpoint"),
            ));
        }
        Ok(Self {
            canonical: canon.to_string(),
            host: canon.ip().to_string(),
            port: canon.port(),
        })
    }

    /// Internal lenient conversion for infallible legacy `SocketAddr` constructors;
    /// callers (`ShardEndpoint::remote_with_config`, `connect_tcp_timeout_checked`) still validate.
    pub(crate) fn from_socket_addr_raw(addr: SocketAddr) -> Self {
        let canon = canonical_socket_addr(addr);
        Self {
            canonical: canon.to_string(),
            host: canon.ip().to_string(),
            port: canon.port(),
        }
    }

    /// Re-validate endpoint invariants (port != 0, non-unspecified IP, valid DNS syntax).
    pub fn validate(&self) -> BankResult<()> {
        Self::parse(&self.canonical).map(|_| ())
    }

    /// Hostname (without IPv6 brackets) or IP literal suitable for TLS SNI/SAN verification.
    #[inline]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `Some(SocketAddr)` if this endpoint is a numeric IP literal, or `None` for DNS names.
    pub fn socket_addr_literal(&self) -> Option<SocketAddr> {
        self.canonical.parse::<SocketAddr>().ok()
    }

    /// Dynamically resolve this endpoint to current `SocketAddr` targets, rejecting
    /// unspecified bind targets (`0.0.0.0`, `::`) or port `0`.
    pub fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        if self.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to resolve endpoint '{}' with port 0",
                    self.canonical
                ),
            ));
        }
        let raw_addrs: Vec<SocketAddr> = self.canonical.as_str().to_socket_addrs()?.collect();
        if raw_addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS lookup for '{}' returned no addresses", self.canonical),
            ));
        }
        let mut addrs = Vec::with_capacity(raw_addrs.len());
        for sa in raw_addrs {
            let canon = canonical_socket_addr(sa);
            if canon.port() == 0 || canon.ip().is_unspecified() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "endpoint '{}' resolved to forbidden unspecified/port-0 address {sa}",
                        self.canonical
                    ),
                ));
            }
            if !addrs.contains(&canon) {
                addrs.push(canon);
            }
        }
        Ok(addrs)
    }
    /// Parse a `+`-delimited HA replica group (`HOST:PORT[+FOLLOWER:PORT,...]`),
    /// rejecting empty segments and validating every endpoint.
    pub fn parse_ha_group(raw: &str) -> BankResult<Vec<Self>> {
        let mut out = Vec::new();
        for tok in raw.split('+') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("empty replica endpoint in HA group '{raw}'"),
                ));
            }
            out.push(Self::parse(trimmed)?);
        }
        Ok(out)
    }
}

impl fmt::Display for NetEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl FromStr for NetEndpoint {
    type Err = BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Resolve a `HOST:PORT` endpoint string (supporting numeric IPv4/IPv6 literals and DNS
/// hostnames) with upfront syntax validation and bounded retries for transient peer DNS lag.
pub fn resolve_socket_addr(
    spec: &str,
    max_attempts: u32,
    retry_delay: Duration,
) -> BankResult<SocketAddr> {
    // Fail fast on syntax errors, `0.0.0.0`, `::`, or port `0` (never spin on bad input).
    let ep = NetEndpoint::parse(spec)?;
    if let Some(addr) = ep.socket_addr_literal() {
        return Ok(addr);
    }
    let attempts = max_attempts.max(1);
    let mut last_err: Option<io::Error> = None;
    for attempt in 1..=attempts {
        match ep.resolve() {
            Ok(addrs) => {
                if let Some(first) = addrs.into_iter().next() {
                    return Ok(first);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid socket address '{}': {e}", ep.as_str()),
                ));
            }
            Err(e) => last_err = Some(e),
        }
        if attempt < attempts {
            std::thread::sleep(retry_delay);
        }
    }
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "resolution failed".to_string());
    Err(BankError::new(
        ErrorCode::InvalidInput,
        format!(
            "failed to resolve socket address '{}': {detail}",
            ep.as_str()
        ),
    ))
}

/// Establish a TCP connection with a single shared wall-clock connect deadline across
/// all resolved addresses, rejecting unspecified/port-0 targets and optionally enforcing
/// a per-connect IP allowlist (defeats DNS-rebinding SSRF and N*timeout amplification).
pub(crate) fn connect_tcp_timeout_checked(
    addr: impl ToSocketAddrs,
    timeout: Duration,
    allowed_ips: Option<&[IpAddr]>,
) -> io::Result<TcpStream> {
    let raw_addrs: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    if raw_addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve socket address",
        ));
    }
    let mut addrs = Vec::with_capacity(raw_addrs.len());
    for sock_addr in raw_addrs {
        let canon = canonical_socket_addr(sock_addr);
        if canon.port() == 0 || canon.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to connect to unspecified address or port 0: {sock_addr}"),
            ));
        }
        if let Some(allow) = allowed_ips
            && !allow.iter().any(|&a| canonical_ip(a) == canon.ip())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "resolved peer IP {} is not in allowed_ips allowlist",
                    canon.ip()
                ),
            ));
        }
        if !addrs.contains(&canon) {
            addrs.push(canon);
        }
    }

    let deadline = Instant::now() + timeout;
    let mut last_err = None;
    for (idx, sock_addr) in addrs.iter().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline exceeded")
            }));
        }
        let rem = deadline - now;
        let remaining_targets = (addrs.len() - idx) as u32;
        let attempt_timeout = (rem / remaining_targets)
            .max(Duration::from_millis(100))
            .min(rem);
        match TcpStream::connect_timeout(sock_addr, attempt_timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve socket address",
        )
    }))
}

/// Establish a TCP connection with a bounded connect timeout across all resolved
/// socket addresses (prevents ~127s Linux SYN-retry stalls on blackholed hosts, R2-P1-12).
pub(crate) fn connect_tcp_timeout(
    addr: impl ToSocketAddrs,
    timeout: Duration,
) -> io::Result<TcpStream> {
    connect_tcp_timeout_checked(addr, timeout, None)
}

/// Drive a server-side `rustls` TLS 1.3 handshake to completion under a strict
/// step-by-step wall-clock deadline and shutdown check (defeats TLS handshake Slowloris, NW-P1-01).
pub(crate) fn complete_server_tls_handshake(
    mut stream: TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    stop: &AtomicBool,
    handshake_timeout: Duration,
    post_read_timeout: Duration,
    post_write_timeout: Duration,
) -> io::Result<NetStream> {
    let mut conn = Box::new(rustls::ServerConnection::new(tls_cfg).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("TLS init failed: {e}"))
    })?);
    let deadline = Instant::now() + handshake_timeout;
    drive_tls_handshake(
        &mut conn,
        &mut stream,
        Some(stop),
        deadline,
        Some(Duration::from_millis(250)),
    )?;

    let _ = stream.set_read_timeout(Some(post_read_timeout));
    let _ = stream.set_write_timeout(Some(post_write_timeout));
    Ok(NetStream {
        inner: NetStreamInner::TlsServer { conn, sock: stream },
        base_read_timeout: Some(post_read_timeout),
        base_write_timeout: Some(post_write_timeout),
        read_deadline: None,
        write_deadline: None,
    })
}

/// Wrap an accepted `TcpStream` in TLS 1.3 (under a 10s handshake deadline) or plain TCP.
pub(crate) fn accept_server_stream(
    stream: TcpStream,
    tls: Option<&Arc<rustls::ServerConfig>>,
    stop: &AtomicBool,
    read_timeout: Duration,
    write_timeout: Duration,
) -> io::Result<NetStream> {
    match tls {
        Some(tls_cfg) => complete_server_tls_handshake(
            stream,
            Arc::clone(tls_cfg),
            stop,
            Duration::from_secs(10),
            read_timeout,
            write_timeout,
        ),
        None => {
            let _ = stream.set_read_timeout(Some(read_timeout));
            let _ = stream.set_write_timeout(Some(write_timeout));
            Ok(NetStream::plain(stream))
        }
    }
}

pub(crate) fn bind_nonblocking_listener(
    bind_addr: impl ToSocketAddrs,
) -> BankResult<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(bind_addr)?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_listener_accept_loop<F>(
    listener: TcpListener,
    accept_thread_name: &str,
    conn_thread_name: &'static str,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    max_connections: usize,
    read_timeout: Duration,
    write_timeout: Duration,
    on_conn: F,
) -> BankResult<JoinHandle<()>>
where
    F: Fn(TcpStream) + Send + Sync + 'static,
{
    let on_conn = Arc::new(on_conn);
    let handle = thread::Builder::new()
        .name(accept_thread_name.to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let Some(guard) =
                            ConnectionGuard::try_acquire(&active_conns, max_connections)
                        else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(read_timeout));
                        let _ = stream.set_write_timeout(Some(write_timeout));
                        let handler = Arc::clone(&on_conn);
                        let _ = thread::Builder::new()
                            .name(conn_thread_name.to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handler(stream);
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
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_tcp_accept_loop<F>(
    bind_addr: impl ToSocketAddrs,
    accept_thread_name: &str,
    conn_thread_name: &'static str,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    max_connections: usize,
    read_timeout: Duration,
    write_timeout: Duration,
    on_conn: F,
) -> BankResult<(SocketAddr, JoinHandle<()>)>
where
    F: Fn(TcpStream) + Send + Sync + 'static,
{
    let (listener, local_addr) = bind_nonblocking_listener(bind_addr)?;
    let handle = spawn_listener_accept_loop(
        listener,
        accept_thread_name,
        conn_thread_name,
        stop,
        active_conns,
        max_connections,
        read_timeout,
        write_timeout,
        on_conn,
    )?;
    Ok((local_addr, handle))
}

pub(crate) fn drain_active_connections(active_conns: &AtomicUsize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while active_conns.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

/// Drive a client-side `rustls` TLS 1.3 handshake to completion under a strict
/// step-by-step wall-clock deadline (defeats slow/stalled peer TLS hangs, NW-P1-01).
pub(crate) fn complete_client_tls_handshake(
    mut stream: TcpStream,
    conn: rustls::ClientConnection,
    handshake_timeout: Duration,
    post_timeout: Duration,
) -> io::Result<NetStream> {
    let mut conn = Box::new(conn);
    let deadline = Instant::now() + handshake_timeout;
    drive_tls_handshake(&mut conn, &mut stream, None, deadline, None)?;

    let _ = stream.set_read_timeout(Some(post_timeout));
    let _ = stream.set_write_timeout(Some(post_timeout));
    Ok(NetStream {
        inner: NetStreamInner::TlsClient { conn, sock: stream },
        base_read_timeout: Some(post_timeout),
        base_write_timeout: Some(post_timeout),
        read_deadline: None,
        write_deadline: None,
    })
}

/// Read `len` bytes incrementally in <= 64 KiB chunks while enforcing a hard
/// per-request wall-clock deadline. Defeats BOTH upfront pre-allocation OOM bombs
/// (`Content-Length: 8 MiB` with 0 bytes sent) AND 1-byte Slowloris drips (N-03)!
pub(crate) fn read_exact_incremental<R: Read>(
    reader: &mut R,
    len: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    const CHUNK: usize = 64 * 1024;
    let mut out = Vec::with_capacity(len.min(CHUNK));
    let mut scratch = [0u8; 16 * 1024];

    while out.len() < len {
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request wall-clock deadline exceeded",
            ));
        }
        let want = (len - out.len()).min(scratch.len());
        match reader.read(&mut scratch[..want]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading payload",
                ));
            }
            Ok(n) => out.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_socket_addr_numeric_and_hostname() {
        let ip = resolve_socket_addr("127.0.0.1:7000", 1, Duration::from_millis(1)).unwrap();
        assert_eq!(ip.port(), 7000);
        assert!(ip.is_ipv4());

        let host = resolve_socket_addr("localhost:7000", 1, Duration::from_millis(1)).unwrap();
        assert_eq!(host.port(), 7000);
    }

    #[test]
    fn test_net_endpoint_validation_and_canonicalization() {
        let ep = NetEndpoint::parse("Anvil-Shard0-0.Anvil-Shard0.anvil.svc.cluster.local.:7000")
            .unwrap();
        assert_eq!(
            ep.as_str(),
            "anvil-shard0-0.anvil-shard0.anvil.svc.cluster.local:7000"
        );
        assert_eq!(
            ep.host(),
            "anvil-shard0-0.anvil-shard0.anvil.svc.cluster.local"
        );
        assert_eq!(ep.port(), 7000);

        let v6 = NetEndpoint::parse("[::1]:7000").unwrap();
        assert_eq!(v6.as_str(), "[::1]:7000");
        assert_eq!(v6.host(), "::1");
        assert_eq!(v6.port(), 7000);

        // IPv4-mapped IPv6 canonicalizes to IPv4 and rejects ::ffff:0.0.0.0
        let mapped = NetEndpoint::parse("[::ffff:127.0.0.1]:7000").unwrap();
        assert_eq!(mapped.as_str(), "127.0.0.1:7000");

        // Reject unspecified bind targets (incl. IPv4-mapped IPv6), port 0, numeric/hex
        // `inet_aton` shorthands, and bad syntax immediately
        for bad in [
            "0.0.0.0:7000",
            "[::]:7000",
            "[::ffff:0.0.0.0]:7000",
            "[::ffff:0:0]:7000",
            "[0:0:0:0:0:ffff:0:0]:7000",
            "127.0.0.1:0",
            "localhost:0",
            "0:7000",
            "0.0:7000",
            "0x0:7000",
            "0.0.0.0x0:7000",
            "0x7f000001:7000",
            "127.0.0.0x1:7000",
            "0177.0.0.0x1:7000",
            "2130706433:7000",
            "-bad.local:7000",
            "bad..host:7000",
            "no-port",
            "",
        ] {
            assert!(
                NetEndpoint::parse(bad).is_err(),
                "expected NetEndpoint::parse to reject '{bad}'"
            );
        }
    }
}
