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
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
        self.api_token.is_some()
            || self.admin_token.is_some()
            || self.replication_token.is_some()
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

fn apply_read_timeout_for_step(
    sock: &TcpStream,
    base: Option<Duration>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    if let Some(dl) = deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream read wall-clock deadline exceeded",
            ));
        }
        let rem = dl - now;
        let eff = match base {
            Some(b) => rem.min(b),
            None => rem,
        }
        .max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(eff));
    }
    Ok(())
}

fn apply_write_timeout_for_step(
    sock: &TcpStream,
    base: Option<Duration>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    if let Some(dl) = deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream write wall-clock deadline exceeded",
            ));
        }
        let rem = dl - now;
        let eff = match base {
            Some(b) => rem.min(b),
            None => rem,
        }
        .max(Duration::from_millis(1));
        let _ = sock.set_write_timeout(Some(eff));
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
        apply_write_timeout_for_step(sock, base_write, write_deadline)?;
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
        apply_read_timeout_for_step(sock, base_read, deadline)?;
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
                apply_read_timeout_for_step(s, base_read, deadline)?;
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
                apply_write_timeout_for_step(s, base_write, write_deadline)?;
                s.write(buf)
            }
            NetStreamInner::TlsServer { conn, sock } => {
                if conn.wants_write() {
                    write_tls_all(conn, sock, base_write, write_deadline)?;
                }
                let n = conn.writer().write(buf)?;
                write_tls_all(conn, sock, base_write, write_deadline)?;
                Ok(n)
            }
            NetStreamInner::TlsClient { conn, sock } => {
                if conn.wants_write() {
                    write_tls_all(conn, sock, base_write, write_deadline)?;
                }
                let n = conn.writer().write(buf)?;
                write_tls_all(conn, sock, base_write, write_deadline)?;
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let base_write = self.base_write_timeout;
        let write_deadline = self.write_deadline;
        match &mut self.inner {
            NetStreamInner::Plain(s) => {
                apply_write_timeout_for_step(s, base_write, write_deadline)?;
                s.flush()
            }
            NetStreamInner::TlsServer { conn, sock } => {
                conn.writer().flush()?;
                write_tls_all(conn, sock, base_write, write_deadline)?;
                sock.flush()
            }
            NetStreamInner::TlsClient { conn, sock } => {
                conn.writer().flush()?;
                write_tls_all(conn, sock, base_write, write_deadline)?;
                sock.flush()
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
            match active.compare_exchange_weak(
                curr,
                curr + 1,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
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

/// Establish a TCP connection with a bounded connect timeout across all resolved
/// socket addresses (prevents ~127s Linux SYN-retry stalls on blackholed hosts, R2-P1-12).
pub(crate) fn connect_tcp_timeout(
    addr: impl ToSocketAddrs,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut last_err = None;
    for sock_addr in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "could not resolve socket address")
    }))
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
