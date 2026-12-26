//! Hardened Ultra-Low-Latency CRC32C-Verified Binary TCP Wire Protocol (`anvil-wire`).
//!
//! # Hardening Summary (N-01, N-03, N-05, N-07, N-08, N-09)
//! - Native `rustls` TLS 1.3 / mTLS support on both `BinaryServer` and `BinaryClient`
//! - Constant-time RBAC token authentication (`WireOpcode::Authenticate`) + plane isolation
//! - Connection cap (`max_connections`), incremental payload reads (zero upfront 16 MiB OOM
//!   allocation), per-frame wall-clock deadlines, read & write timeouts, clean connection drain
//! - Exact `ErrorCode::from_u16` round-tripping across wire errors & `TransferOutcome::Rejected`
//! - Strict `BinReader::read_u32_count` bounds checks preventing remote `Vec::with_capacity` aborts
//! - Proper `io::ErrorKind::WouldBlock | TimedOut` idle handling (never string-matching or mid-frame desync).

use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::customer::{
    CreateCustomerInput, Customer, CustomerStatus, CustomerType, KycTier,
};
use crate::domain::eod::{EodOptions, EodReport, LedgerTrialBalance, TrialBalanceReport};
use crate::domain::product::{CreateProductInput, DayCountConvention, Product, ProductCategory};
use crate::domain::statement::{AccountStatement, EntryDirection, StatementEntry};
use crate::domain::transfer::{Transfer, TransferFlags, TransferInput, TransferStatus};
use crate::engine::{BankClient, EngineMetrics, ExecutionOrigin, TransferOutcome};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{crc32c, crc32c_update};
use crate::protocol::{
    AuthConfig, AuthScope, ConnectionGuard, NetEndpoint, NetStream, complete_client_tls_handshake,
    complete_server_tls_handshake, connect_tcp_timeout, connect_tcp_timeout_checked,
    read_exact_incremental,
};
use crate::storage::codec::{BinReader, BinWriter};
use crate::tls::parse_server_name;
use crate::types::{
    AccountId, Amount, Currency, CustomerId, FixedStr, LedgerId, ProductId, TimestampNs, TransferId,
};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const WIRE_MAGIC: [u8; 4] = *b"ANVL";
pub const WIRE_VERSION: u8 = 1;
pub const WIRE_HEADER_SIZE: usize = 24;
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireOpcode {
    Ping = 1,
    RegisterLedger = 2,
    CreateCustomer = 3,
    GetCustomer = 4,
    CreateProduct = 5,
    GetProduct = 6,
    CreateAccount = 7,
    GetAccount = 8,
    SubmitTransfers = 9,
    GetTransfer = 10,
    TrialBalance = 11,
    RunEod = 12,
    VerifyIntegrity = 13,
    Metrics = 14,
    CreateSnapshot = 15,
    FetchWalFrames = 16,
    PromoteToPrimary = 17,
    SpillColdStorage = 18,
    CompactColdStorage = 19,
    PruneWal = 20,
    AckCdcLsn = 21,
    GetHotTransfersAfterLsn = 22,
    /// Authenticate the TCP/TLS session with a Bearer/RBAC token (`N-01`).
    Authenticate = 23,
    /// Privileged system transfer submission (e.g. 2PC Inter-Shard Transit GL clearing, `D-07`).
    SubmitSystemTransfers = 24,
    /// Admin account flag/limit mutation (including online shard migration marking).
    UpdateAccount = 25,
    /// Admin shard account enumeration for online virtual-bucket migration.
    ListAccounts = 26,
    /// List registered currency ledgers (for dynamic shard bootstrapping).
    ListLedgers = 27,
    /// Admin customer enumeration (for dynamic shard bootstrapping).
    ListCustomers = 28,
    /// List registered products (for dynamic shard bootstrapping).
    ListProducts = 29,
    /// Admin demote primary to follower under fenced `new_term` (prevents forced-failover split-brain, R2-P0-10).
    DemoteToFollower = 30,
    /// Cross-shard 2PC Phase-1 submission enforcing customer active/KYC/single-debit limits (R2-P0-13).
    SubmitCrossShardTransfers = 31,
    /// Privileged online bucket-migration account upsert preserving EOD/nano/KYC metadata (R2-P1-07).
    UpsertMigratedAccount = 32,
    /// Paginated + bucket/flag filtered account listing (avoids 16 MiB wire cliff, R2-P1-02).
    ListAccountsPage = 33,
    /// Paginated customer listing (avoids 16 MiB wire cliff, R2-P1-02).
    ListCustomersPage = 34,
    /// Admin customer update (status / KYC tier / daily debit limit, R2-P1-08).
    UpdateCustomer = 35,
    /// Admin demote & retarget follower replicator to a newly promoted Primary (D-P1-01).
    FollowLeader = 36,
    /// Fetch tamper-evident account statement over `[from_ts_ns, to_ts_ns]` (Hot RAM + Cold SSTables).
    GetAccountStatement = 37,
    /// Admin loan disbursement from a Loan account to a target customer account.
    DisburseLoan = 38,
    /// Client loan principal and/or interest repayment.
    RepayLoan = 39,
    /// Client transfer submission with automatic product fee calculation and atomic 2-leg posting.
    SubmitTransferWithFee = 40,
}

impl WireOpcode {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Ping),
            2 => Ok(Self::RegisterLedger),
            3 => Ok(Self::CreateCustomer),
            4 => Ok(Self::GetCustomer),
            5 => Ok(Self::CreateProduct),
            6 => Ok(Self::GetProduct),
            7 => Ok(Self::CreateAccount),
            8 => Ok(Self::GetAccount),
            9 => Ok(Self::SubmitTransfers),
            10 => Ok(Self::GetTransfer),
            11 => Ok(Self::TrialBalance),
            12 => Ok(Self::RunEod),
            13 => Ok(Self::VerifyIntegrity),
            14 => Ok(Self::Metrics),
            15 => Ok(Self::CreateSnapshot),
            16 => Ok(Self::FetchWalFrames),
            17 => Ok(Self::PromoteToPrimary),
            18 => Ok(Self::SpillColdStorage),
            19 => Ok(Self::CompactColdStorage),
            20 => Ok(Self::PruneWal),
            21 => Ok(Self::AckCdcLsn),
            22 => Ok(Self::GetHotTransfersAfterLsn),
            23 => Ok(Self::Authenticate),
            24 => Ok(Self::SubmitSystemTransfers),
            25 => Ok(Self::UpdateAccount),
            26 => Ok(Self::ListAccounts),
            27 => Ok(Self::ListLedgers),
            28 => Ok(Self::ListCustomers),
            29 => Ok(Self::ListProducts),
            30 => Ok(Self::DemoteToFollower),
            31 => Ok(Self::SubmitCrossShardTransfers),
            32 => Ok(Self::UpsertMigratedAccount),
            33 => Ok(Self::ListAccountsPage),
            34 => Ok(Self::ListCustomersPage),
            35 => Ok(Self::UpdateCustomer),
            36 => Ok(Self::FollowLeader),
            37 => Ok(Self::GetAccountStatement),
            38 => Ok(Self::DisburseLoan),
            39 => Ok(Self::RepayLoan),
            40 => Ok(Self::SubmitTransferWithFee),
            _ => Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("unknown wire opcode: {v}"),
            )),
        }
    }

    pub const fn required_scope(self) -> AuthScope {
        match self {
            Self::Ping | Self::Authenticate => AuthScope::Public,
            Self::FetchWalFrames | Self::AckCdcLsn => AuthScope::Replication,
            Self::RegisterLedger
            | Self::CreateProduct
            | Self::VerifyIntegrity
            | Self::RunEod
            | Self::CreateSnapshot
            | Self::PromoteToPrimary
            | Self::DemoteToFollower
            | Self::FollowLeader
            | Self::SpillColdStorage
            | Self::CompactColdStorage
            | Self::PruneWal
            | Self::SubmitSystemTransfers
            | Self::SubmitCrossShardTransfers
            | Self::UpdateAccount
            | Self::UpdateCustomer
            | Self::UpsertMigratedAccount
            | Self::ListAccounts
            | Self::ListAccountsPage
            | Self::ListCustomers
            | Self::ListCustomersPage
            | Self::DisburseLoan => AuthScope::Admin,
            _ => AuthScope::Client,
        }
    }

    pub const fn is_admin_opcode(self) -> bool {
        matches!(
            self,
            Self::RegisterLedger
                | Self::CreateProduct
                | Self::VerifyIntegrity
                | Self::RunEod
                | Self::CreateSnapshot
                | Self::PromoteToPrimary
                | Self::DemoteToFollower
                | Self::FollowLeader
                | Self::SpillColdStorage
                | Self::CompactColdStorage
                | Self::PruneWal
                | Self::SubmitSystemTransfers
                | Self::SubmitCrossShardTransfers
                | Self::UpdateAccount
                | Self::UpdateCustomer
                | Self::UpsertMigratedAccount
                | Self::ListAccounts
                | Self::ListAccountsPage
                | Self::ListCustomers
                | Self::ListCustomersPage
                | Self::DisburseLoan
        )
    }

    pub const fn is_replication_opcode(self) -> bool {
        matches!(self, Self::FetchWalFrames | Self::AckCdcLsn)
    }
}

struct WireFrame {
    opcode: WireOpcode,
    status: u16,
    req_id: u64,
    payload: Vec<u8>,
}

enum FrameReadErr {
    Eof,
    IdleTimeout,
    Rejected {
        opcode: WireOpcode,
        req_id: u64,
        err: BankError,
    },
    Fatal(BankError),
}

/// Unauthenticated BinaryServer payload ceiling (only `Ping` and `Authenticate` allowed).
const MAX_UNAUTH_WIRE_PAYLOAD_BYTES: usize = 4 * 1024;

/// Read one wire frame incrementally with per-frame wall-clock deadline enforcement
/// (including step-by-step TLS record deadlines, NW-P1-01, and pre-auth caps, NW-P1-02).
/// Uses `poll_timeout` while waiting for byte 0 (so shutdown/idle checks stay responsive)
/// and switches to `frame_timeout` (clamped by `hard_deadline`) once byte 0 arrives so
/// `cfg.read_timeout` is NOT truncated mid-frame.
fn read_frame(
    r: &mut BufReader<NetStream>,
    poll_timeout: Duration,
    frame_timeout: Duration,
    hard_deadline: Instant,
    max_payload_bytes: usize,
    unauth_only_public: bool,
) -> Result<WireFrame, FrameReadErr> {
    let poll_dl = (Instant::now() + poll_timeout).min(hard_deadline);
    r.get_mut().set_read_deadline(Some(poll_dl));
    let res = read_frame_inner(
        r,
        frame_timeout,
        hard_deadline,
        max_payload_bytes,
        unauth_only_public,
    );
    r.get_mut().set_read_deadline(None);
    res
}

fn read_frame_inner(
    r: &mut BufReader<NetStream>,
    frame_timeout: Duration,
    hard_deadline: Instant,
    max_payload_bytes: usize,
    unauth_only_public: bool,
) -> Result<WireFrame, FrameReadErr> {
    let mut hdr = [0u8; WIRE_HEADER_SIZE];
    // Read byte 0 separately so idle keep-alive timeouts before a frame starts are handled cleanly!
    loop {
        match r.read(&mut hdr[0..1]) {
            Ok(0) => return Err(FrameReadErr::Eof),
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(FrameReadErr::IdleTimeout);
            }
            Err(e) => return Err(FrameReadErr::Fatal(BankError::io(e))),
        }
    }

    // Once byte 0 arrives, allow `frame_timeout` strictly bounded by `hard_deadline`
    // (`connected_at + unauth_deadline` if unauth, `last_activity + max_idle` if auth).
    let deadline = (Instant::now() + frame_timeout).min(hard_deadline);
    r.get_mut().set_read_deadline(Some(deadline));

    // Read remaining 23 header bytes under strict deadline
    let mut pos = 1usize;
    while pos < WIRE_HEADER_SIZE {
        if Instant::now() > deadline {
            return Err(FrameReadErr::Fatal(BankError::new(
                ErrorCode::ProtocolError,
                "wire header read deadline exceeded",
            )));
        }
        match r.read(&mut hdr[pos..WIRE_HEADER_SIZE]) {
            Ok(0) => {
                return Err(FrameReadErr::Fatal(BankError::new(
                    ErrorCode::ProtocolError,
                    "truncated wire header",
                )));
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameReadErr::Fatal(BankError::io(e))),
        }
    }

    if hdr[0..4] != WIRE_MAGIC {
        return Err(FrameReadErr::Fatal(BankError::new(
            ErrorCode::ProtocolError,
            "invalid binary wire magic",
        )));
    }
    if hdr[4] != WIRE_VERSION {
        return Err(FrameReadErr::Fatal(BankError::new(
            ErrorCode::ProtocolError,
            format!("unsupported binary wire version {}", hdr[4]),
        )));
    }
    let opcode = WireOpcode::from_u8(hdr[5]).map_err(FrameReadErr::Fatal)?;
    let status = u16::from_le_bytes([hdr[6], hdr[7]]);
    let req_id = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let payload_len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let stored_crc = u32::from_le_bytes(hdr[20..24].try_into().unwrap());

    // CRITICAL (NW-P1-02): Reject protected opcodes & oversized payloads BEFORE buffering
    // payload bytes on unauthenticated sockets (blocks 512 x 16 MiB = 8 GiB heap OOM!).
    if unauth_only_public && !matches!(opcode, WireOpcode::Ping | WireOpcode::Authenticate) {
        return Err(FrameReadErr::Rejected {
            opcode,
            req_id,
            err: BankError::new(
                ErrorCode::Unauthorized,
                "authentication required before invoking protected opcodes",
            ),
        });
    }
    if payload_len > max_payload_bytes || payload_len > MAX_WIRE_PAYLOAD_BYTES {
        return Err(FrameReadErr::Rejected {
            opcode,
            req_id,
            err: BankError::new(
                ErrorCode::ProtocolError,
                format!("wire payload length {payload_len} exceeds limit ({max_payload_bytes})"),
            ),
        });
    }

    // Incremental read: NEVER pre-allocates 16 MiB before bytes actually arrive (N-03)!
    let payload = if payload_len > 0 {
        read_exact_incremental(r, payload_len, deadline)
            .map_err(|e| FrameReadErr::Fatal(BankError::io(e)))?
    } else {
        Vec::new()
    };

    let computed_crc = crc32c_update(crc32c(&hdr[0..20]), &payload);
    if computed_crc != stored_crc {
        return Err(FrameReadErr::Fatal(BankError::new(
            ErrorCode::ChecksumMismatch,
            "wire frame CRC32C mismatch",
        )));
    }

    Ok(WireFrame {
        opcode,
        status,
        req_id,
        payload,
    })
}

fn write_frame(
    w: &mut NetStream,
    opcode: WireOpcode,
    status: u16,
    req_id: u64,
    payload: &[u8],
    write_deadline: Instant,
) -> BankResult<()> {
    if payload.len() > MAX_WIRE_PAYLOAD_BYTES {
        return Err(BankError::new(
            ErrorCode::BatchTooLarge,
            format!(
                "wire response payload ({} bytes) exceeds MAX_WIRE_PAYLOAD_BYTES ({MAX_WIRE_PAYLOAD_BYTES}); use paginated RPC",
                payload.len()
            ),
        ));
    }
    let mut frame = Vec::with_capacity(WIRE_HEADER_SIZE + payload.len());
    frame.extend_from_slice(&WIRE_MAGIC);
    frame.push(WIRE_VERSION);
    frame.push(opcode as u8);
    frame.extend_from_slice(&status.to_le_bytes());
    frame.extend_from_slice(&req_id.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32c_update(crc32c(&frame[0..20]), payload);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(payload);
    w.set_write_deadline(Some(write_deadline));
    let res = (|| -> io::Result<()> {
        w.write_all(&frame)?;
        w.flush()
    })();
    w.set_write_deadline(None);
    res?;
    Ok(())
}

// ============================================================================
// Hardened Binary TCP / TLS Server
// ============================================================================

#[derive(Clone)]
pub struct BinaryServerConfig {
    pub max_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub frame_deadline: Duration,
    pub auth: AuthConfig,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub allow_admin_opcodes: bool,
    pub allow_replication_opcodes: bool,
    /// Optional replicator handle updated on `WireOpcode::FollowLeader` (D-P1-01).
    pub replicator: Option<crate::cluster::replication::ReplicatorHandle>,
}

impl Default for BinaryServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 512,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            frame_deadline: Duration::from_secs(30),
            auth: AuthConfig::default(),
            tls: None,
            allow_admin_opcodes: true,
            allow_replication_opcodes: true,
            replicator: None,
        }
    }
}

pub struct BinaryServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    accept_handle: Option<JoinHandle<()>>,
}

impl BinaryServer {
    pub fn start(
        bind_addr: impl ToSocketAddrs,
        bank: BankClient,
        shutdown: Arc<AtomicBool>,
    ) -> BankResult<Self> {
        Self::start_with_config(bind_addr, bank, shutdown, BinaryServerConfig::default())
    }

    pub fn start_with_config(
        bind_addr: impl ToSocketAddrs,
        bank: BankClient,
        shutdown: Arc<AtomicBool>,
        cfg: BinaryServerConfig,
    ) -> BankResult<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_accept = Arc::clone(&active_conns);
        let cfg = Arc::new(cfg);

        let handle = thread::Builder::new()
            .name("anvil-bin-accept".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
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
                                .name("anvil-bin-conn".to_string())
                                .spawn(move || {
                                    let _guard = guard;
                                    handle_binary_connection(stream, client, conn_stop, conn_cfg);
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
        // Gracefully wait briefly for active connections to finish in-flight frames (N-09)
        let deadline = Instant::now() + Duration::from_millis(500);
        while self.active_conns.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for BinaryServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_binary_connection(
    stream: TcpStream,
    bank: BankClient,
    stop: Arc<AtomicBool>,
    cfg: Arc<BinaryServerConfig>,
) {
    let poll_timeout = cfg.read_timeout.min(Duration::from_secs(2));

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

    let mut reader = BufReader::with_capacity(64 * 1024, net);
    let mut resp_buf = BinWriter::with_capacity(8 * 1024);
    let mut session_token: Option<String> = None;
    let connected_at = Instant::now();
    let mut last_activity = connected_at;
    let unauth_deadline = Duration::from_secs(5);
    let max_idle = Duration::from_secs(120);

    while !stop.load(Ordering::Relaxed) {
        // CRITICAL (N-P1-01, NW-P1-02): Enforce unauthenticated deadline & cap payload/opcodes
        // BEFORE reading frame payload bytes (prevents 6x unauth stretch & 8 GiB OOM)!
        let now = Instant::now();
        let is_unauth = cfg.auth.is_enabled() && session_token.is_none();
        if is_unauth && now.duration_since(connected_at) >= unauth_deadline {
            break;
        }
        if now.duration_since(last_activity) >= max_idle {
            break;
        }
        let hard_deadline = if is_unauth {
            (connected_at + unauth_deadline).min(last_activity + max_idle)
        } else {
            last_activity + max_idle
        };
        let max_payload = if is_unauth {
            MAX_UNAUTH_WIRE_PAYLOAD_BYTES
        } else {
            MAX_WIRE_PAYLOAD_BYTES
        };

        let frame = match read_frame(
            &mut reader,
            poll_timeout,
            cfg.frame_deadline,
            hard_deadline,
            max_payload,
            is_unauth,
        ) {
            Ok(f) => {
                let recv_now = Instant::now();
                if cfg.auth.is_enabled()
                    && session_token.is_none()
                    && recv_now.duration_since(connected_at) >= unauth_deadline
                {
                    break;
                }
                last_activity = recv_now;
                f
            }
            Err(FrameReadErr::Eof) => break,
            Err(FrameReadErr::IdleTimeout) => continue,
            Err(FrameReadErr::Rejected {
                opcode,
                req_id,
                err,
            }) => {
                let wdl = (Instant::now() + cfg.write_timeout).min(hard_deadline);
                resp_buf.clear();
                resp_buf.write_len_bytes(err.message.as_bytes());
                let _ = write_frame(
                    reader.get_mut(),
                    opcode,
                    err.code.as_u16(),
                    req_id,
                    resp_buf.as_slice(),
                    wdl,
                );
                break;
            }
            Err(FrameReadErr::Fatal(e)) => {
                if e.code != ErrorCode::StorageIo {
                    let wdl = (Instant::now() + cfg.write_timeout).min(hard_deadline);
                    resp_buf.clear();
                    resp_buf.write_len_bytes(e.message.as_bytes());
                    let _ = write_frame(
                        reader.get_mut(),
                        WireOpcode::Ping,
                        e.code.as_u16(),
                        0,
                        resp_buf.as_slice(),
                        wdl,
                    );
                }
                break;
            }
        };

        resp_buf.clear();
        // CRITICAL (N-P1-05): Admin plane isolation (`allow_admin_opcodes`) MUST also gate
        // `is_admin_session` so client-only listeners NEVER grant `ExecutionOrigin::System`!
        let is_admin_session = cfg.allow_admin_opcodes
            && (!cfg.auth.is_enabled()
                || cfg
                    .auth
                    .authorize(AuthScope::Admin, session_token.as_deref())
                    .is_ok());
        let mut disconnect_after_reply = false;
        let res = if frame.opcode == WireOpcode::Authenticate {
            let auth_res = handle_authenticate(&cfg.auth, &frame.payload, &mut session_token);
            if auth_res.is_err() {
                // Close immediately on failed Authenticate to defeat persistent brute-force/slot pinning (N-P1-01)!
                disconnect_after_reply = true;
            }
            auth_res
        } else {
            authorize_opcode(&cfg, frame.opcode, session_token.as_deref()).and_then(|()| {
                dispatch_wire_command(
                    &bank,
                    cfg.replicator.as_ref(),
                    frame.opcode,
                    is_admin_session,
                    &frame.payload,
                    &mut resp_buf,
                )
            })
        };

        let write_deadline = if cfg.auth.is_enabled() && session_token.is_none() {
            (Instant::now() + cfg.write_timeout).min(connected_at + unauth_deadline)
        } else {
            Instant::now() + cfg.write_timeout
        };
        let write_res = match res {
            Ok(()) => {
                if resp_buf.len() > MAX_WIRE_PAYLOAD_BYTES {
                    let msg = format!(
                        "wire response ({} bytes) exceeds 16 MiB cap; use paginated RPC",
                        resp_buf.len()
                    );
                    resp_buf.clear();
                    resp_buf.write_len_bytes(msg.as_bytes());
                    write_frame(
                        reader.get_mut(),
                        frame.opcode,
                        ErrorCode::BatchTooLarge.as_u16(),
                        frame.req_id,
                        resp_buf.as_slice(),
                        write_deadline,
                    )
                } else {
                    write_frame(
                        reader.get_mut(),
                        frame.opcode,
                        0,
                        frame.req_id,
                        resp_buf.as_slice(),
                        write_deadline,
                    )
                }
            }
            Err(err) => {
                resp_buf.clear();
                resp_buf.write_len_bytes(err.message.as_bytes());
                write_frame(
                    reader.get_mut(),
                    frame.opcode,
                    err.code.as_u16(),
                    frame.req_id,
                    resp_buf.as_slice(),
                    write_deadline,
                )
            }
        };
        // CRITICAL (N-P1-02): Check `capacity()`, NOT `len()` (which was cleared on error/oversize)!
        if resp_buf.capacity() > 1024 * 1024 {
            resp_buf = BinWriter::with_capacity(8 * 1024);
        }
        if write_res.is_err() || disconnect_after_reply {
            break;
        }
    }
}

fn handle_authenticate(
    auth: &AuthConfig,
    payload: &[u8],
    session_token: &mut Option<String>,
) -> BankResult<()> {
    let mut r = BinReader::new(payload);
    let tok_bytes = r.read_len_bytes()?;
    let tok = std::str::from_utf8(tok_bytes).map_err(|_| {
        BankError::new(
            ErrorCode::Unauthorized,
            "authentication token must be UTF-8",
        )
    })?;
    if !auth.is_enabled() {
        *session_token = Some(tok.to_string());
        return Ok(());
    }
    // Accept token if it matches ANY configured role (exact scope checked per opcode)
    let ok = auth.authorize(AuthScope::Client, Some(tok)).is_ok()
        || auth.authorize(AuthScope::Admin, Some(tok)).is_ok()
        || auth.authorize(AuthScope::Replication, Some(tok)).is_ok();
    if ok {
        *session_token = Some(tok.to_string());
        Ok(())
    } else {
        Err(BankError::new(
            ErrorCode::Unauthorized,
            "invalid authentication token",
        ))
    }
}

fn authorize_opcode(
    cfg: &BinaryServerConfig,
    opcode: WireOpcode,
    token: Option<&str>,
) -> BankResult<()> {
    if opcode.is_admin_opcode() && !cfg.allow_admin_opcodes {
        return Err(BankError::new(
            ErrorCode::Forbidden,
            "admin opcodes are disabled on this listener",
        ));
    }
    if opcode.is_replication_opcode() && !cfg.allow_replication_opcodes {
        return Err(BankError::new(
            ErrorCode::Forbidden,
            "replication opcodes are disabled on this listener",
        ));
    }
    cfg.auth.authorize(opcode.required_scope(), token)
}

fn dispatch_wire_command(
    bank: &BankClient,
    replicator: Option<&crate::cluster::replication::ReplicatorHandle>,
    opcode: WireOpcode,
    is_admin_session: bool,
    payload: &[u8],
    out: &mut BinWriter,
) -> BankResult<()> {
    let mut r = BinReader::new(payload);
    match opcode {
        WireOpcode::Ping => {
            out.write_bytes(b"PONG");
            Ok(())
        }
        WireOpcode::Authenticate => Ok(()),
        WireOpcode::RegisterLedger => {
            let lid = r.read_u32()?;
            let cur = r.read_currency()?;
            bank.register_ledger(lid, cur)
        }
        WireOpcode::CreateCustomer => {
            let input = CreateCustomerInput {
                id: r.read_u128()?,
                customer_type: CustomerType::from_u8(r.read_u8()?)?,
                kyc_tier: KycTier::from_u8(r.read_u8()?)?,
                name: r.read_fixed_str::<96>()?,
                external_ref: r.read_fixed_str::<48>()?,
                daily_debit_limit: r.read_u128()?,
            };
            let c = bank.create_customer(input)?;
            out.write_customer(&c);
            Ok(())
        }
        WireOpcode::GetCustomer => {
            let id = r.read_u128()?;
            let c = bank.get_customer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::CustomerNotFound,
                    format!("customer {id} not found"),
                )
            })?;
            out.write_customer(&c);
            Ok(())
        }
        WireOpcode::CreateProduct => {
            let input = CreateProductInput {
                id: r.read_u32()?,
                code: r.read_fixed_str::<24>()?,
                name: r.read_fixed_str::<64>()?,
                category: ProductCategory::from_u8(r.read_u8()?)?,
                ledger_id: r.read_u32()?,
                annual_interest_rate_ppm: r.read_u32()?,
                day_count: DayCountConvention::from_u8(r.read_u8()?)?,
                min_balance_for_interest: r.read_u128()?,
                monthly_maintenance_fee: r.read_u128()?,
                transfer_fee_flat: r.read_u128()?,
                transfer_fee_bps: r.read_u32()?,
                transfer_fee_min: r.read_u128()?,
                transfer_fee_max: r.read_u128()?,
                default_overdraft_limit: r.read_u128()?,
                min_balance: r.read_u128()?,
                max_single_debit: r.read_u128()?,
                interest_gl_account_id: r.read_u128()?,
                fee_income_gl_account_id: r.read_u128()?,
            };
            let p = bank.create_product(input)?;
            out.write_product(&p);
            Ok(())
        }
        WireOpcode::GetProduct => {
            let id = r.read_u32()?;
            let p = bank.get_product(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::ProductNotFound,
                    format!("product {id} not found"),
                )
            })?;
            out.write_product(&p);
            Ok(())
        }
        WireOpcode::CreateAccount => {
            let input = read_create_account_input(&mut r)?;
            let origin = if is_admin_session {
                ExecutionOrigin::System
            } else {
                ExecutionOrigin::Client
            };
            let a = bank.create_account_with_origin(input, origin)?;
            out.write_account(&a);
            Ok(())
        }
        WireOpcode::GetAccount => {
            let id = r.read_u128()?;
            let a = bank.get_account(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("account {id} not found"),
                )
            })?;
            out.write_account(&a);
            Ok(())
        }
        WireOpcode::SubmitTransfers => {
            let count = r.read_u32_count(70)?;
            if count > crate::engine::MAX_TRANSFER_BATCH_SIZE {
                return Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!("batch size {count} exceeds MAX_TRANSFER_BATCH_SIZE"),
                ));
            }
            let mut inputs = Vec::with_capacity(count);
            for _ in 0..count {
                inputs.push(read_transfer_input(&mut r)?);
            }
            let outcomes = bank.submit_transfers(inputs)?;
            out.write_u32(outcomes.len() as u32);
            for o in outcomes {
                write_transfer_outcome(out, &o);
            }
            Ok(())
        }
        WireOpcode::SubmitSystemTransfers => {
            let count = r.read_u32_count(70)?;
            if count > crate::engine::MAX_TRANSFER_BATCH_SIZE {
                return Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!("batch size {count} exceeds MAX_TRANSFER_BATCH_SIZE"),
                ));
            }
            let mut inputs = Vec::with_capacity(count);
            for _ in 0..count {
                inputs.push(read_transfer_input(&mut r)?);
            }
            let outcomes = bank.submit_system_transfers(inputs)?;
            out.write_u32(outcomes.len() as u32);
            for o in outcomes {
                write_transfer_outcome(out, &o);
            }
            Ok(())
        }
        WireOpcode::GetTransfer => {
            let id = r.read_u128()?;
            let t = bank.get_transfer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::TransferNotFound,
                    format!("transfer {id} not found"),
                )
            })?;
            out.write_transfer(&t);
            Ok(())
        }
        WireOpcode::TrialBalance => {
            let tb = bank.trial_balance()?;
            write_trial_balance(out, &tb);
            Ok(())
        }
        WireOpcode::RunEod => {
            let opts = EodOptions {
                business_day: r.read_u32()?,
                expire_pending_holds: r.read_bool()?,
                accrue_interest: r.read_bool()?,
                capitalize_interest: r.read_bool()?,
                collect_maintenance_fees: r.read_bool()?,
                create_snapshot: r.read_bool()?,
                as_of_ts_ns: r.read_u64()?,
            };
            let report = bank.run_eod(opts)?;
            out.write_u32(report.business_day);
            out.write_u64(report.expired_pending_count);
            out.write_u64(report.accrued_accounts_count);
            out.write_u128(report.total_accrued_nano);
            out.write_u64(report.capitalized_transfers_count);
            out.write_u128(report.total_capitalized_amount);
            out.write_u64(report.maintenance_fees_count);
            out.write_u128(report.total_maintenance_fees);
            out.write_bool(report.snapshot_lsn.is_some());
            out.write_u64(report.snapshot_lsn.unwrap_or(0));
            write_trial_balance(out, &report.trial_balance);
            Ok(())
        }
        WireOpcode::VerifyIntegrity => {
            let rep = bank.verify_integrity()?;
            out.write_bool(rep.ok);
            out.write_bool(rep.journal_reconciled);
            out.write_bool(rep.pending_reconciled);
            out.write_u64(rep.total_accounts_checked);
            out.write_u64(rep.total_transfers_checked);
            write_trial_balance(out, &rep.trial_balance);
            Ok(())
        }
        WireOpcode::Metrics => {
            let m = bank.metrics()?;
            out.write_u64(m.last_lsn);
            out.write_bytes(&m.head_hash);
            out.write_u64(m.ledger_count);
            out.write_u64(m.customer_count);
            out.write_u64(m.product_count);
            out.write_u64(m.account_count);
            out.write_u64(m.transfer_count);
            out.write_u64(m.hot_transfer_count);
            out.write_u64(m.cold_transfer_count);
            out.write_u64(m.cold_table_count);
            out.write_u64(m.cold_index_memory_bytes);
            out.write_u64(m.cdc_acked_lsn);
            out.write_u64(m.evicted_through_lsn);
            out.write_u64(m.evicted_transfer_count);
            out.write_u64(m.open_pending_count);
            out.write_u64(m.wal_batches_committed);
            out.write_u64(m.group_commits_merged);
            out.write_u64(m.snapshots_created);
            out.write_bool(m.role_is_primary);
            out.write_u64(m.term);
            out.write_bool(m.wal_poisoned);
            out.write_u64(m.min_sync_replicas as u64);
            Ok(())
        }
        WireOpcode::CreateSnapshot => {
            let path = bank.create_snapshot()?;
            let s = path.to_string_lossy();
            out.write_len_bytes(s.as_bytes());
            Ok(())
        }
        WireOpcode::FetchWalFrames => {
            let replica_id = r.read_u64()?;
            let acked_lsn = r.read_u64()?;
            let after_lsn = r.read_u64()?;
            let max_frames = r.read_u32()? as usize;
            let wait_ms = r.read_u32()? as u64;
            let hub = bank.replication_hub();
            let (term, frames) = hub.fetch_frames_blocking(
                replica_id,
                acked_lsn,
                after_lsn,
                max_frames,
                4 * 1024 * 1024,
                Duration::from_millis(wait_ms.min(2_000)),
            )?;
            out.write_u64(term);
            out.write_u32(frames.len() as u32);
            for f in &frames {
                out.write_len_bytes(f);
            }
            Ok(())
        }
        WireOpcode::PromoteToPrimary => {
            let new_term = r.read_u64()?;
            bank.promote_to_primary(new_term)
        }
        WireOpcode::SpillColdStorage => {
            let retain_recent = r.read_u64()? as usize;
            let spilled = bank.spill_cold_storage(retain_recent)?;
            out.write_u64(spilled);
            Ok(())
        }
        WireOpcode::CompactColdStorage => {
            let res = bank.compact_cold_storage()?;
            out.write_bool(res.is_some());
            out.write_u64(res.unwrap_or(0));
            Ok(())
        }
        WireOpcode::PruneWal => {
            let pruned = bank.prune_wal()? as u64;
            out.write_u64(pruned);
            Ok(())
        }
        WireOpcode::AckCdcLsn => {
            let acked = r.read_u64()?;
            let evicted = bank.ack_cdc_lsn(acked)?;
            out.write_u64(evicted);
            Ok(())
        }
        WireOpcode::GetHotTransfersAfterLsn => {
            let account_id = r.read_u128()?;
            let after_lsn = r.read_u64()?;
            let txs = bank.get_hot_transfers_after_lsn(account_id, after_lsn)?;
            out.write_u32(txs.len() as u32);
            for t in &txs {
                out.write_transfer(t);
            }
            Ok(())
        }
        WireOpcode::UpdateAccount => {
            let id = r.read_u128()?;
            let flags = if r.read_bool()? {
                Some(AccountFlags::from_bits(r.read_u32()?))
            } else {
                None
            };
            let overdraft_limit = read_opt_u128(&mut r)?;
            let min_balance = read_opt_u128(&mut r)?;
            let max_single_debit = read_opt_u128(&mut r)?;
            let a =
                bank.update_account(id, flags, overdraft_limit, min_balance, max_single_debit)?;
            out.write_account(&a);
            Ok(())
        }
        WireOpcode::ListAccounts => {
            let accts = bank.list_accounts()?;
            out.write_u32(accts.len() as u32);
            for a in &accts {
                out.write_account(a);
            }
            Ok(())
        }
        WireOpcode::ListLedgers => {
            let ledgers = bank.list_ledgers()?;
            out.write_u32(ledgers.len() as u32);
            for (lid, cur) in &ledgers {
                out.write_u32(*lid);
                out.write_currency(cur);
            }
            Ok(())
        }
        WireOpcode::ListCustomers => {
            let custs = bank.list_customers()?;
            out.write_u32(custs.len() as u32);
            for c in &custs {
                out.write_customer(c);
            }
            Ok(())
        }
        WireOpcode::ListProducts => {
            let prods = bank.list_products()?;
            out.write_u32(prods.len() as u32);
            for p in &prods {
                out.write_product(p);
            }
            Ok(())
        }
        WireOpcode::DemoteToFollower => {
            let new_term = r.read_u64()?;
            bank.demote_to_follower(new_term)
        }
        WireOpcode::SubmitCrossShardTransfers => {
            let count = r.read_u32_count(70)?;
            if count > crate::engine::MAX_TRANSFER_BATCH_SIZE {
                return Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!("batch size {count} exceeds MAX_TRANSFER_BATCH_SIZE"),
                ));
            }
            let mut inputs = Vec::with_capacity(count);
            for _ in 0..count {
                inputs.push(read_transfer_input(&mut r)?);
            }
            let outcomes = bank.submit_cross_shard_transfers(inputs)?;
            out.write_u32(outcomes.len() as u32);
            for o in &outcomes {
                write_transfer_outcome(out, o);
            }
            Ok(())
        }
        WireOpcode::UpsertMigratedAccount => {
            let acct = r.read_account()?;
            let a = bank.upsert_migrated_account(acct)?;
            out.write_account(&a);
            Ok(())
        }
        WireOpcode::ListAccountsPage => {
            let offset = r.read_u32()? as usize;
            let limit = r.read_u32()? as usize;
            let has_bucket = r.read_bool()?;
            let bucket = r.read_u16()?;
            let num_buckets = r.read_u16()?;
            let required_flags = AccountFlags::from_bits(r.read_u32()?);
            let bucket_filter = if has_bucket {
                Some((bucket, num_buckets))
            } else {
                None
            };
            let (accts, has_more) =
                bank.list_accounts_page(offset, limit, bucket_filter, required_flags)?;
            out.write_bool(has_more);
            out.write_u32(accts.len() as u32);
            for a in &accts {
                out.write_account(a);
            }
            Ok(())
        }
        WireOpcode::ListCustomersPage => {
            let offset = r.read_u32()? as usize;
            let limit = r.read_u32()? as usize;
            let (custs, has_more) = bank.list_customers_page(offset, limit)?;
            out.write_bool(has_more);
            out.write_u32(custs.len() as u32);
            for c in &custs {
                out.write_customer(c);
            }
            Ok(())
        }
        WireOpcode::UpdateCustomer => {
            let id = r.read_u128()?;
            let status = if r.read_bool()? {
                Some(CustomerStatus::from_u8(r.read_u8()?)?)
            } else {
                None
            };
            let kyc_tier = if r.read_bool()? {
                Some(KycTier::from_u8(r.read_u8()?)?)
            } else {
                None
            };
            let daily_debit_limit = read_opt_u128(&mut r)?;
            let c = bank.update_customer(id, status, kyc_tier, daily_debit_limit)?;
            out.write_customer(&c);
            Ok(())
        }
        WireOpcode::FollowLeader => {
            let new_term = r.read_u64()?;
            let addr_bytes = r.read_len_bytes()?;
            let addr_str = std::str::from_utf8(addr_bytes).map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    "FollowLeader address must be UTF-8",
                )
            })?;
            let leader_ep = NetEndpoint::parse(addr_str)?;
            bank.demote_to_follower(new_term)?;
            if let Some(rh) = replicator {
                rh.set_leader_endpoint_for_term(new_term, leader_ep, bank)?;
            }
            Ok(())
        }
        WireOpcode::GetAccountStatement => {
            let account_id = r.read_u128()?;
            let from_ts_ns = r.read_u64()?;
            let to_ts_ns = r.read_u64()?;
            let stmt = bank.get_statement(account_id, from_ts_ns, to_ts_ns)?;
            write_account_statement(out, &stmt);
            Ok(())
        }
        WireOpcode::DisburseLoan => {
            let transfer_id = r.read_u128()?;
            let loan_account_id = r.read_u128()?;
            let target_account_id = r.read_u128()?;
            let amount = r.read_u128()?;
            let memo = r.read_fixed_str::<64>()?;
            let outcome = bank.disburse_loan(
                transfer_id,
                loan_account_id,
                target_account_id,
                amount,
                memo,
            )?;
            write_transfer_outcome(out, &outcome);
            Ok(())
        }
        WireOpcode::RepayLoan => {
            let principal_tx_id = r.read_u128()?;
            let interest_tx_id = r.read_u128()?;
            let source_account_id = r.read_u128()?;
            let loan_account_id = r.read_u128()?;
            let principal_amount = r.read_u128()?;
            let interest_amount = r.read_u128()?;
            let memo = r.read_fixed_str::<64>()?;
            let outcomes = bank.repay_loan(
                principal_tx_id,
                interest_tx_id,
                source_account_id,
                loan_account_id,
                principal_amount,
                interest_amount,
                memo,
            )?;
            out.write_u32(outcomes.len() as u32);
            for o in &outcomes {
                write_transfer_outcome(out, o);
            }
            Ok(())
        }
        WireOpcode::SubmitTransferWithFee => {
            let principal = read_transfer_input(&mut r)?;
            let fee_transfer_id = r.read_u128()?;
            let (outcomes, fee) = bank.submit_transfer_with_fee(principal, fee_transfer_id)?;
            out.write_u128(fee);
            out.write_u32(outcomes.len() as u32);
            for o in &outcomes {
                write_transfer_outcome(out, o);
            }
            Ok(())
        }
    }
}

// ============================================================================
// Hardened Binary TCP / TLS Client (Exact ErrorCode Round-Trip + Timeouts)
// ============================================================================

fn map_connect_err(e: io::Error) -> BankError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => BankError::new(ErrorCode::Forbidden, e.to_string()),
        io::ErrorKind::InvalidInput => BankError::new(ErrorCode::InvalidInput, e.to_string()),
        _ => BankError::from(e),
    }
}

pub struct BinaryClient {
    reader: BufReader<NetStream>,
    timeout: Duration,
    next_req_id: u64,
    req_buf: BinWriter,
    desynced: bool,
}

impl BinaryClient {
    pub fn connect(addr: impl ToSocketAddrs) -> BankResult<Self> {
        Self::connect_with_timeout(addr, Duration::from_secs(5), Duration::from_secs(30))
    }

    pub fn connect_with_timeout(
        addr: impl ToSocketAddrs,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> BankResult<Self> {
        let stream = connect_tcp_timeout(addr, connect_timeout).map_err(map_connect_err)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, NetStream::plain(stream)),
            timeout: io_timeout,
            next_req_id: 1,
            req_buf: BinWriter::with_capacity(8 * 1024),
            desynced: false,
        })
    }

    /// Connect to a validated [`NetEndpoint`] (dynamically re-resolving DNS per connect
    /// and optionally enforcing a per-connect IP allowlist against DNS-rebinding SSRF).
    pub fn connect_endpoint(
        endpoint: &NetEndpoint,
        connect_timeout: Duration,
        io_timeout: Duration,
        allowed_ips: Option<&[IpAddr]>,
    ) -> BankResult<Self> {
        endpoint.validate()?;
        let stream = connect_tcp_timeout_checked(endpoint.as_str(), connect_timeout, allowed_ips)
            .map_err(map_connect_err)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, NetStream::plain(stream)),
            timeout: io_timeout,
            next_req_id: 1,
            req_buf: BinWriter::with_capacity(8 * 1024),
            desynced: false,
        })
    }

    /// Connect over native `rustls` TLS 1.3 / mTLS with bounded connect & handshake deadlines.
    pub fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls_cfg: Arc<rustls::ClientConfig>,
    ) -> BankResult<Self> {
        Self::connect_tls_with_timeout(
            addr,
            server_name,
            tls_cfg,
            Duration::from_secs(5),
            Duration::from_secs(30),
        )
    }

    pub fn connect_tls_with_timeout(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls_cfg: Arc<rustls::ClientConfig>,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> BankResult<Self> {
        let stream = connect_tcp_timeout(addr, connect_timeout).map_err(map_connect_err)?;
        Self::finish_tls_connect(stream, server_name, tls_cfg, connect_timeout, io_timeout)
    }

    /// Connect over native `rustls` TLS 1.3 / mTLS to a validated [`NetEndpoint`], dynamically
    /// re-resolving DNS per connect, defaulting TLS SNI/SAN verification to `endpoint.host()`,
    /// and optionally enforcing a per-connect IP allowlist.
    pub fn connect_tls_endpoint(
        endpoint: &NetEndpoint,
        server_name: Option<&str>,
        tls_cfg: Arc<rustls::ClientConfig>,
        connect_timeout: Duration,
        io_timeout: Duration,
        allowed_ips: Option<&[IpAddr]>,
    ) -> BankResult<Self> {
        endpoint.validate()?;
        let stream = connect_tcp_timeout_checked(endpoint.as_str(), connect_timeout, allowed_ips)
            .map_err(map_connect_err)?;
        let sni = server_name.unwrap_or_else(|| endpoint.host());
        Self::finish_tls_connect(stream, sni, tls_cfg, connect_timeout, io_timeout)
    }

    fn finish_tls_connect(
        stream: TcpStream,
        server_name: &str,
        tls_cfg: Arc<rustls::ClientConfig>,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> BankResult<Self> {
        stream.set_nodelay(true)?;
        let sni = parse_server_name(server_name)?;
        let conn = rustls::ClientConnection::new(tls_cfg, sni).map_err(|e| {
            BankError::new(
                ErrorCode::ProtocolError,
                format!("TLS client init failed: {e}"),
            )
        })?;
        let net = complete_client_tls_handshake(
            stream,
            conn,
            connect_timeout.max(Duration::from_secs(5)),
            io_timeout,
        )
        .map_err(|e| {
            BankError::new(
                ErrorCode::ProtocolError,
                format!("TLS handshake failed: {e}"),
            )
        })?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, net),
            timeout: io_timeout,
            next_req_id: 1,
            req_buf: BinWriter::with_capacity(8 * 1024),
            desynced: false,
        })
    }

    /// Returns `true` if the underlying stream suffered a transport/framing error
    /// and MUST NOT be reused in a connection pool (R2-P1-02).
    #[inline]
    pub fn is_desynced(&self) -> bool {
        self.desynced
    }

    pub fn authenticate(&mut self, token: &str) -> BankResult<()> {
        self.req_buf.clear();
        self.req_buf.write_len_bytes(token.as_bytes());
        self.call(WireOpcode::Authenticate)?;
        Ok(())
    }

    fn call(&mut self, opcode: WireOpcode) -> BankResult<Vec<u8>> {
        if self.desynced {
            return Err(BankError::new(
                ErrorCode::ShardUnavailable,
                "binary client connection is desynced; reconnect required",
            ));
        }
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        let call_deadline = Instant::now() + self.timeout;
        if let Err(e) = write_frame(
            self.reader.get_mut(),
            opcode,
            0,
            req_id,
            self.req_buf.as_slice(),
            call_deadline,
        ) {
            // If payload was rejected before any bytes touched the socket, connection stays synced!
            if e.code == ErrorCode::BatchTooLarge {
                return Err(e);
            }
            self.desynced = true;
            // Map client-side transport write errors (EPIPE/ECONNRESET/TLS close) to ShardUnavailable
            // so pooled clients seamlessly reconnect without masking remote server WAL StorageIo (N-P1-03)!
            if e.code == ErrorCode::StorageIo {
                return Err(BankError::new(ErrorCode::ShardUnavailable, e.message));
            }
            return Err(e);
        }
        let resp = match read_frame(
            &mut self.reader,
            self.timeout,
            self.timeout,
            call_deadline,
            MAX_WIRE_PAYLOAD_BYTES,
            false,
        ) {
            Ok(f) => f,
            Err(FrameReadErr::Eof) => {
                self.desynced = true;
                return Err(BankError::new(
                    ErrorCode::ShardUnavailable,
                    "connection closed unexpectedly by server",
                ));
            }
            Err(FrameReadErr::IdleTimeout) => {
                self.desynced = true;
                return Err(BankError::new(
                    ErrorCode::ShardUnavailable,
                    "timed out waiting for server response",
                ));
            }
            Err(FrameReadErr::Rejected { err, .. }) | Err(FrameReadErr::Fatal(err)) => {
                self.desynced = true;
                if err.code == ErrorCode::StorageIo {
                    return Err(BankError::new(ErrorCode::ShardUnavailable, err.message));
                }
                return Err(err);
            }
        };
        if resp.req_id != req_id {
            self.desynced = true;
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                format!("req_id mismatch: expected {req_id}, got {}", resp.req_id),
            ));
        }
        if resp.status != 0 {
            let mut r = BinReader::new(&resp.payload);
            let msg = r
                .read_len_bytes()
                .ok()
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("remote server error")
                .to_string();
            // CRITICAL (N-07): Preserve exact remote ErrorCode instead of erasing to ProtocolError!
            let code = ErrorCode::from_u16(resp.status).unwrap_or(ErrorCode::ProtocolError);
            return Err(BankError::new(code, msg));
        }
        Ok(resp.payload)
    }

    pub fn ping(&mut self) -> BankResult<()> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::Ping)?;
        if payload != b"PONG" {
            return Err(BankError::new(
                ErrorCode::ProtocolError,
                "unexpected ping response",
            ));
        }
        Ok(())
    }

    pub fn register_ledger(&mut self, ledger_id: LedgerId, currency: Currency) -> BankResult<()> {
        self.req_buf.clear();
        self.req_buf.write_u32(ledger_id);
        self.req_buf.write_currency(&currency);
        self.call(WireOpcode::RegisterLedger)?;
        Ok(())
    }

    pub fn create_customer(&mut self, input: &CreateCustomerInput) -> BankResult<Customer> {
        self.req_buf.clear();
        self.req_buf.write_u128(input.id);
        self.req_buf.write_u8(input.customer_type as u8);
        self.req_buf.write_u8(input.kyc_tier as u8);
        self.req_buf.write_fixed_str(&input.name);
        self.req_buf.write_fixed_str(&input.external_ref);
        self.req_buf.write_u128(input.daily_debit_limit);
        let payload = self.call(WireOpcode::CreateCustomer)?;
        BinReader::new(&payload).read_customer()
    }

    pub fn get_customer(&mut self, id: CustomerId) -> BankResult<Customer> {
        self.req_buf.clear();
        self.req_buf.write_u128(id);
        let payload = self.call(WireOpcode::GetCustomer)?;
        BinReader::new(&payload).read_customer()
    }

    pub fn create_product(&mut self, input: &CreateProductInput) -> BankResult<Product> {
        self.req_buf.clear();
        self.req_buf.write_u32(input.id);
        self.req_buf.write_fixed_str(&input.code);
        self.req_buf.write_fixed_str(&input.name);
        self.req_buf.write_u8(input.category as u8);
        self.req_buf.write_u32(input.ledger_id);
        self.req_buf.write_u32(input.annual_interest_rate_ppm);
        self.req_buf.write_u8(input.day_count as u8);
        self.req_buf.write_u128(input.min_balance_for_interest);
        self.req_buf.write_u128(input.monthly_maintenance_fee);
        self.req_buf.write_u128(input.transfer_fee_flat);
        self.req_buf.write_u32(input.transfer_fee_bps);
        self.req_buf.write_u128(input.transfer_fee_min);
        self.req_buf.write_u128(input.transfer_fee_max);
        self.req_buf.write_u128(input.default_overdraft_limit);
        self.req_buf.write_u128(input.min_balance);
        self.req_buf.write_u128(input.max_single_debit);
        self.req_buf.write_u128(input.interest_gl_account_id);
        self.req_buf.write_u128(input.fee_income_gl_account_id);
        let payload = self.call(WireOpcode::CreateProduct)?;
        BinReader::new(&payload).read_product()
    }

    pub fn get_product(&mut self, id: ProductId) -> BankResult<Product> {
        self.req_buf.clear();
        self.req_buf.write_u32(id);
        let payload = self.call(WireOpcode::GetProduct)?;
        BinReader::new(&payload).read_product()
    }

    pub fn create_account(&mut self, input: &CreateAccountInput) -> BankResult<Account> {
        self.req_buf.clear();
        write_create_account_input(&mut self.req_buf, input);
        let payload = self.call(WireOpcode::CreateAccount)?;
        BinReader::new(&payload).read_account()
    }

    pub fn get_account(&mut self, id: AccountId) -> BankResult<Account> {
        self.req_buf.clear();
        self.req_buf.write_u128(id);
        let payload = self.call(WireOpcode::GetAccount)?;
        BinReader::new(&payload).read_account()
    }

    pub fn submit_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.req_buf.clear();
        self.req_buf.write_u32(inputs.len() as u32);
        for inp in inputs {
            write_transfer_input(&mut self.req_buf, inp);
        }
        let payload = self.call(WireOpcode::SubmitTransfers)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(20)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_transfer_outcome(&mut r)?);
        }
        Ok(out)
    }

    pub fn submit_system_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.req_buf.clear();
        self.req_buf.write_u32(inputs.len() as u32);
        for inp in inputs {
            write_transfer_input(&mut self.req_buf, inp);
        }
        let payload = self.call(WireOpcode::SubmitSystemTransfers)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(20)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_transfer_outcome(&mut r)?);
        }
        Ok(out)
    }

    pub fn get_transfer(&mut self, id: TransferId) -> BankResult<Transfer> {
        self.req_buf.clear();
        self.req_buf.write_u128(id);
        let payload = self.call(WireOpcode::GetTransfer)?;
        BinReader::new(&payload).read_transfer()
    }

    pub fn trial_balance(&mut self) -> BankResult<TrialBalanceReport> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::TrialBalance)?;
        read_trial_balance(&mut BinReader::new(&payload))
    }

    pub fn run_eod(&mut self, opts: EodOptions) -> BankResult<EodReport> {
        self.req_buf.clear();
        self.req_buf.write_u32(opts.business_day);
        self.req_buf.write_bool(opts.expire_pending_holds);
        self.req_buf.write_bool(opts.accrue_interest);
        self.req_buf.write_bool(opts.capitalize_interest);
        self.req_buf.write_bool(opts.collect_maintenance_fees);
        self.req_buf.write_bool(opts.create_snapshot);
        self.req_buf.write_u64(opts.as_of_ts_ns);
        let payload = self.call(WireOpcode::RunEod)?;
        let mut r = BinReader::new(&payload);
        let business_day = r.read_u32()?;
        let expired_pending_count = r.read_u64()?;
        let accrued_accounts_count = r.read_u64()?;
        let total_accrued_nano = r.read_u128()?;
        let capitalized_transfers_count = r.read_u64()?;
        let total_capitalized_amount = r.read_u128()?;
        let maintenance_fees_count = r.read_u64()?;
        let total_maintenance_fees = r.read_u128()?;
        let has_snap = r.read_bool()?;
        let snap_lsn = r.read_u64()?;
        let trial_balance = read_trial_balance(&mut r)?;
        Ok(EodReport {
            business_day,
            expired_pending_count,
            accrued_accounts_count,
            total_accrued_nano,
            capitalized_transfers_count,
            total_capitalized_amount,
            maintenance_fees_count,
            total_maintenance_fees,
            trial_balance,
            snapshot_lsn: if has_snap { Some(snap_lsn) } else { None },
        })
    }

    pub fn metrics(&mut self) -> BankResult<EngineMetrics> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::Metrics)?;
        let mut r = BinReader::new(&payload);
        let last_lsn = r.read_u64()?;
        let mut head_hash = [0u8; 32];
        head_hash.copy_from_slice(r.read_exact(32)?);
        Ok(EngineMetrics {
            last_lsn,
            head_hash,
            ledger_count: r.read_u64()?,
            customer_count: r.read_u64()?,
            product_count: r.read_u64()?,
            account_count: r.read_u64()?,
            transfer_count: r.read_u64()?,
            hot_transfer_count: r.read_u64()?,
            cold_transfer_count: r.read_u64()?,
            cold_table_count: r.read_u64()?,
            cold_index_memory_bytes: r.read_u64()?,
            cdc_acked_lsn: r.read_u64()?,
            evicted_through_lsn: r.read_u64()?,
            evicted_transfer_count: r.read_u64()?,
            open_pending_count: r.read_u64()?,
            wal_batches_committed: r.read_u64()?,
            group_commits_merged: r.read_u64()?,
            snapshots_created: r.read_u64()?,
            role_is_primary: r.read_bool()?,
            term: r.read_u64()?,
            wal_poisoned: if r.remaining() >= 9 {
                r.read_bool()?
            } else {
                false
            },
            min_sync_replicas: if r.remaining() >= 8 {
                r.read_u64()? as usize
            } else {
                0
            },
        })
    }

    pub fn create_snapshot(&mut self) -> BankResult<String> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::CreateSnapshot)?;
        let mut r = BinReader::new(&payload);
        let bytes = r.read_len_bytes()?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    pub fn fetch_wal_frames(
        &mut self,
        replica_id: u64,
        acked_lsn: u64,
        after_lsn: u64,
        max_frames: u32,
        wait_ms: u32,
    ) -> BankResult<(u64, Vec<Vec<u8>>)> {
        self.req_buf.clear();
        self.req_buf.write_u64(replica_id);
        self.req_buf.write_u64(acked_lsn);
        self.req_buf.write_u64(after_lsn);
        self.req_buf.write_u32(max_frames);
        self.req_buf.write_u32(wait_ms);
        let payload = self.call(WireOpcode::FetchWalFrames)?;
        let mut r = BinReader::new(&payload);
        let term = r.read_u64()?;
        let count = r.read_u32_count(4)?;
        let mut frames = Vec::with_capacity(count);
        for _ in 0..count {
            frames.push(r.read_len_bytes()?.to_vec());
        }
        Ok((term, frames))
    }

    pub fn promote_to_primary(&mut self, new_term: u64) -> BankResult<()> {
        self.req_buf.clear();
        self.req_buf.write_u64(new_term);
        self.call(WireOpcode::PromoteToPrimary)?;
        Ok(())
    }

    pub fn spill_cold_storage(&mut self, retain_recent: u64) -> BankResult<u64> {
        self.req_buf.clear();
        self.req_buf.write_u64(retain_recent);
        let payload = self.call(WireOpcode::SpillColdStorage)?;
        BinReader::new(&payload).read_u64()
    }

    pub fn compact_cold_storage(&mut self) -> BankResult<Option<u64>> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::CompactColdStorage)?;
        let mut r = BinReader::new(&payload);
        let did = r.read_bool()?;
        let tid = r.read_u64()?;
        Ok(if did { Some(tid) } else { None })
    }

    pub fn prune_wal(&mut self) -> BankResult<u64> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::PruneWal)?;
        BinReader::new(&payload).read_u64()
    }

    pub fn ack_cdc_lsn(&mut self, acked_lsn: u64) -> BankResult<u64> {
        self.req_buf.clear();
        self.req_buf.write_u64(acked_lsn);
        let payload = self.call(WireOpcode::AckCdcLsn)?;
        BinReader::new(&payload).read_u64()
    }

    pub fn get_hot_transfers_after_lsn(
        &mut self,
        account_id: AccountId,
        after_lsn: u64,
    ) -> BankResult<Vec<Transfer>> {
        self.req_buf.clear();
        self.req_buf.write_u128(account_id);
        self.req_buf.write_u64(after_lsn);
        let payload = self.call(WireOpcode::GetHotTransfersAfterLsn)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(100)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_transfer()?);
        }
        Ok(out)
    }

    pub fn update_account(
        &mut self,
        id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<u128>,
        min_balance: Option<u128>,
        max_single_debit: Option<u128>,
    ) -> BankResult<Account> {
        self.req_buf.clear();
        self.req_buf.write_u128(id);
        match flags {
            Some(f) => {
                self.req_buf.write_bool(true);
                self.req_buf.write_u32(f.bits());
            }
            None => self.req_buf.write_bool(false),
        }
        write_opt_u128(&mut self.req_buf, overdraft_limit);
        write_opt_u128(&mut self.req_buf, min_balance);
        write_opt_u128(&mut self.req_buf, max_single_debit);
        let payload = self.call(WireOpcode::UpdateAccount)?;
        BinReader::new(&payload).read_account()
    }

    pub fn list_accounts(&mut self) -> BankResult<Vec<Account>> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::ListAccounts)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(100)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_account()?);
        }
        Ok(out)
    }

    pub fn list_ledgers(&mut self) -> BankResult<Vec<(LedgerId, Currency)>> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::ListLedgers)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(8)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let lid = r.read_u32()?;
            let cur = r.read_currency()?;
            out.push((lid, cur));
        }
        Ok(out)
    }

    pub fn list_customers(&mut self) -> BankResult<Vec<Customer>> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::ListCustomers)?;
        let mut r = BinReader::new(&payload);
        // Minimum encoded Customer size is 53 bytes (R2-P1-01).
        let count = r.read_u32_count(53)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_customer()?);
        }
        Ok(out)
    }

    pub fn list_products(&mut self) -> BankResult<Vec<Product>> {
        self.req_buf.clear();
        let payload = self.call(WireOpcode::ListProducts)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(80)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_product()?);
        }
        Ok(out)
    }

    pub fn demote_to_follower(&mut self, new_term: u64) -> BankResult<()> {
        self.req_buf.clear();
        self.req_buf.write_u64(new_term);
        self.call(WireOpcode::DemoteToFollower)?;
        Ok(())
    }

    pub fn follow_leader(&mut self, new_term: u64, leader_addr: SocketAddr) -> BankResult<()> {
        let ep = NetEndpoint::from_socket_addr(leader_addr)?;
        self.follow_leader_endpoint(new_term, &ep)
    }

    pub fn follow_leader_endpoint(
        &mut self,
        new_term: u64,
        leader_ep: &NetEndpoint,
    ) -> BankResult<()> {
        leader_ep.validate()?;
        self.req_buf.clear();
        self.req_buf.write_u64(new_term);
        self.req_buf.write_len_bytes(leader_ep.as_str().as_bytes());
        self.call(WireOpcode::FollowLeader)?;
        Ok(())
    }

    pub fn submit_cross_shard_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.req_buf.clear();
        self.req_buf.write_u32(inputs.len() as u32);
        for inp in inputs {
            write_transfer_input(&mut self.req_buf, inp);
        }
        let payload = self.call(WireOpcode::SubmitCrossShardTransfers)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(20)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_transfer_outcome(&mut r)?);
        }
        Ok(out)
    }

    pub fn upsert_migrated_account(&mut self, acct: &Account) -> BankResult<Account> {
        self.req_buf.clear();
        self.req_buf.write_account(acct);
        let payload = self.call(WireOpcode::UpsertMigratedAccount)?;
        BinReader::new(&payload).read_account()
    }

    pub fn list_accounts_page(
        &mut self,
        offset: u32,
        limit: u32,
        bucket_filter: Option<(u16, u16)>,
        required_flags: AccountFlags,
    ) -> BankResult<(Vec<Account>, bool)> {
        self.req_buf.clear();
        self.req_buf.write_u32(offset);
        self.req_buf.write_u32(limit);
        match bucket_filter {
            Some((b, nb)) => {
                self.req_buf.write_bool(true);
                self.req_buf.write_u16(b);
                self.req_buf.write_u16(nb);
            }
            None => {
                self.req_buf.write_bool(false);
                self.req_buf.write_u16(0);
                self.req_buf.write_u16(0);
            }
        }
        self.req_buf.write_u32(required_flags.bits());
        let payload = self.call(WireOpcode::ListAccountsPage)?;
        let mut r = BinReader::new(&payload);
        let has_more = r.read_bool()?;
        let count = r.read_u32_count(100)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_account()?);
        }
        Ok((out, has_more))
    }

    pub fn list_customers_page(
        &mut self,
        offset: u32,
        limit: u32,
    ) -> BankResult<(Vec<Customer>, bool)> {
        self.req_buf.clear();
        self.req_buf.write_u32(offset);
        self.req_buf.write_u32(limit);
        let payload = self.call(WireOpcode::ListCustomersPage)?;
        let mut r = BinReader::new(&payload);
        let has_more = r.read_bool()?;
        let count = r.read_u32_count(53)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.read_customer()?);
        }
        Ok((out, has_more))
    }

    pub fn update_customer(
        &mut self,
        id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<u128>,
    ) -> BankResult<Customer> {
        self.req_buf.clear();
        self.req_buf.write_u128(id);
        match status {
            Some(s) => {
                self.req_buf.write_bool(true);
                self.req_buf.write_u8(s as u8);
            }
            None => self.req_buf.write_bool(false),
        }
        match kyc_tier {
            Some(k) => {
                self.req_buf.write_bool(true);
                self.req_buf.write_u8(k as u8);
            }
            None => self.req_buf.write_bool(false),
        }
        write_opt_u128(&mut self.req_buf, daily_debit_limit);
        let payload = self.call(WireOpcode::UpdateCustomer)?;
        BinReader::new(&payload).read_customer()
    }

    pub fn get_account_statement(
        &mut self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        self.req_buf.clear();
        self.req_buf.write_u128(account_id);
        self.req_buf.write_u64(from_ts_ns);
        self.req_buf.write_u64(to_ts_ns);
        let payload = self.call(WireOpcode::GetAccountStatement)?;
        read_account_statement(&mut BinReader::new(&payload))
    }

    pub fn disburse_loan(
        &mut self,
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<TransferOutcome> {
        self.req_buf.clear();
        self.req_buf.write_u128(transfer_id);
        self.req_buf.write_u128(loan_account_id);
        self.req_buf.write_u128(target_account_id);
        self.req_buf.write_u128(amount);
        self.req_buf.write_fixed_str(&memo);
        let payload = self.call(WireOpcode::DisburseLoan)?;
        read_transfer_outcome(&mut BinReader::new(&payload))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn repay_loan(
        &mut self,
        principal_tx_id: TransferId,
        interest_tx_id: TransferId,
        source_account_id: AccountId,
        loan_account_id: AccountId,
        principal_amount: Amount,
        interest_amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<Vec<TransferOutcome>> {
        self.req_buf.clear();
        self.req_buf.write_u128(principal_tx_id);
        self.req_buf.write_u128(interest_tx_id);
        self.req_buf.write_u128(source_account_id);
        self.req_buf.write_u128(loan_account_id);
        self.req_buf.write_u128(principal_amount);
        self.req_buf.write_u128(interest_amount);
        self.req_buf.write_fixed_str(&memo);
        let payload = self.call(WireOpcode::RepayLoan)?;
        let mut r = BinReader::new(&payload);
        let count = r.read_u32_count(19)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_transfer_outcome(&mut r)?);
        }
        Ok(out)
    }

    pub fn submit_transfer_with_fee(
        &mut self,
        principal: &TransferInput,
        fee_transfer_id: TransferId,
    ) -> BankResult<(Vec<TransferOutcome>, Amount)> {
        self.req_buf.clear();
        write_transfer_input(&mut self.req_buf, principal);
        self.req_buf.write_u128(fee_transfer_id);
        let payload = self.call(WireOpcode::SubmitTransferWithFee)?;
        let mut r = BinReader::new(&payload);
        let fee = r.read_u128()?;
        let count = r.read_u32_count(19)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_transfer_outcome(&mut r)?);
        }
        Ok((out, fee))
    }
}

// ============================================================================
// Wire Payload Serialization Helpers
// ============================================================================

fn write_account_statement(w: &mut BinWriter, s: &AccountStatement) {
    w.write_u128(s.account_id);
    w.write_u32(s.ledger_id);
    w.write_currency(&s.currency);
    w.write_u8(s.account_type as u8);
    w.write_u64(s.from_ts_ns);
    w.write_u64(s.to_ts_ns);
    w.write_i128(s.opening_balance);
    w.write_i128(s.closing_balance);
    w.write_u128(s.total_debits);
    w.write_u128(s.total_credits);
    w.write_bytes(&s.sha256_digest);
    w.write_u32(s.entries.len() as u32);
    for e in &s.entries {
        w.write_u128(e.transfer_id);
        w.write_u64(e.lsn);
        w.write_u64(e.timestamp_ns);
        w.write_u8(match e.direction {
            EntryDirection::Debit => 1,
            EntryDirection::Credit => 2,
        });
        w.write_u128(e.counterparty_account_id);
        w.write_u128(e.amount);
        w.write_i128(e.running_balance);
        w.write_u16(e.code);
        w.write_fixed_str(&e.memo);
    }
}

fn read_account_statement(r: &mut BinReader<'_>) -> BankResult<AccountStatement> {
    let account_id = r.read_u128()?;
    let ledger_id = r.read_u32()?;
    let currency = r.read_currency()?;
    let account_type = AccountType::from_u8(r.read_u8()?)?;
    let from_ts_ns = r.read_u64()?;
    let to_ts_ns = r.read_u64()?;
    let opening_balance = r.read_i128()?;
    let closing_balance = r.read_i128()?;
    let total_debits = r.read_u128()?;
    let total_credits = r.read_u128()?;
    let mut sha256_digest = [0u8; 32];
    sha256_digest.copy_from_slice(r.read_exact(32)?);
    // Each serialized StatementEntry is at least 16+8+8+1+16+16+16+2+1 = 84 bytes.
    let count = r.read_u32_count(84)?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let transfer_id = r.read_u128()?;
        let lsn = r.read_u64()?;
        let timestamp_ns = r.read_u64()?;
        let direction = match r.read_u8()? {
            1 => EntryDirection::Debit,
            2 => EntryDirection::Credit,
            other => {
                return Err(BankError::new(
                    ErrorCode::ProtocolError,
                    format!("invalid statement EntryDirection: {other}"),
                ));
            }
        };
        let counterparty_account_id = r.read_u128()?;
        let amount = r.read_u128()?;
        let running_balance = r.read_i128()?;
        let code = r.read_u16()?;
        let memo = r.read_fixed_str::<64>()?;
        entries.push(StatementEntry {
            transfer_id,
            lsn,
            timestamp_ns,
            direction,
            counterparty_account_id,
            amount,
            running_balance,
            code,
            memo,
        });
    }
    Ok(AccountStatement {
        account_id,
        ledger_id,
        currency,
        account_type,
        from_ts_ns,
        to_ts_ns,
        opening_balance,
        closing_balance,
        total_debits,
        total_credits,
        entries,
        sha256_digest,
    })
}

fn write_opt_u128(w: &mut BinWriter, v: Option<u128>) {
    match v {
        Some(x) => {
            w.write_bool(true);
            w.write_u128(x);
        }
        None => w.write_bool(false),
    }
}

fn read_opt_u128(r: &mut BinReader<'_>) -> BankResult<Option<u128>> {
    if r.read_bool()? {
        Ok(Some(r.read_u128()?))
    } else {
        Ok(None)
    }
}

fn write_create_account_input(w: &mut BinWriter, a: &CreateAccountInput) {
    w.write_u128(a.id);
    w.write_u128(a.customer_id);
    w.write_u32(a.ledger_id);
    w.write_u32(a.product_id);
    w.write_u8(a.account_type as u8);
    w.write_u32(a.flags.bits());
    write_opt_u128(w, a.overdraft_limit);
    write_opt_u128(w, a.min_balance);
    write_opt_u128(w, a.max_single_debit);
    w.write_u16(a.code);
    w.write_fixed_str(&a.name);
}

fn read_create_account_input(r: &mut BinReader<'_>) -> BankResult<CreateAccountInput> {
    Ok(CreateAccountInput {
        id: r.read_u128()?,
        customer_id: r.read_u128()?,
        ledger_id: r.read_u32()?,
        product_id: r.read_u32()?,
        account_type: AccountType::from_u8(r.read_u8()?)?,
        flags: AccountFlags::from_bits(r.read_u32()?),
        overdraft_limit: read_opt_u128(r)?,
        min_balance: read_opt_u128(r)?,
        max_single_debit: read_opt_u128(r)?,
        code: r.read_u16()?,
        name: r.read_fixed_str::<48>()?,
    })
}

fn write_transfer_input(w: &mut BinWriter, t: &TransferInput) {
    w.write_u128(t.id);
    w.write_u128(t.debit_account_id);
    w.write_u128(t.credit_account_id);
    w.write_u32(t.ledger_id);
    w.write_u128(t.amount);
    w.write_u128(t.pending_id);
    w.write_u32(t.timeout_secs);
    w.write_u16(t.code);
    w.write_u32(t.flags.bits());
    w.write_fixed_str(&t.memo);
}

fn read_transfer_input(r: &mut BinReader<'_>) -> BankResult<TransferInput> {
    Ok(TransferInput {
        id: r.read_u128()?,
        debit_account_id: r.read_u128()?,
        credit_account_id: r.read_u128()?,
        ledger_id: r.read_u32()?,
        amount: r.read_u128()?,
        pending_id: r.read_u128()?,
        timeout_secs: r.read_u32()?,
        code: r.read_u16()?,
        flags: TransferFlags::from_bits(r.read_u32()?),
        memo: r.read_fixed_str::<64>()?,
    })
}

fn write_transfer_outcome(w: &mut BinWriter, o: &TransferOutcome) {
    match o {
        TransferOutcome::Committed {
            id,
            lsn,
            amount,
            status,
        } => {
            w.write_u8(1);
            w.write_u128(*id);
            w.write_u64(*lsn);
            w.write_u128(*amount);
            w.write_u8(*status as u8);
        }
        TransferOutcome::IdempotentExists {
            id,
            lsn,
            amount,
            status,
        } => {
            w.write_u8(2);
            w.write_u128(*id);
            w.write_u64(*lsn);
            w.write_u128(*amount);
            w.write_u8(*status as u8);
        }
        TransferOutcome::Rejected { id, code, message } => {
            w.write_u8(3);
            w.write_u128(*id);
            w.write_u16(code.as_u16());
            w.write_len_bytes(message.as_bytes());
        }
    }
}

fn read_transfer_outcome(r: &mut BinReader<'_>) -> BankResult<TransferOutcome> {
    match r.read_u8()? {
        1 => Ok(TransferOutcome::Committed {
            id: r.read_u128()?,
            lsn: r.read_u64()?,
            amount: r.read_u128()?,
            status: TransferStatus::from_u8(r.read_u8()?)?,
        }),
        2 => Ok(TransferOutcome::IdempotentExists {
            id: r.read_u128()?,
            lsn: r.read_u64()?,
            amount: r.read_u128()?,
            status: TransferStatus::from_u8(r.read_u8()?)?,
        }),
        3 => {
            let id = r.read_u128()?;
            let raw_code = r.read_u16()?;
            let code = ErrorCode::from_u16(raw_code).unwrap_or(ErrorCode::ProtocolError);
            let msg = String::from_utf8_lossy(r.read_len_bytes()?).into_owned();
            Ok(TransferOutcome::Rejected {
                id,
                code,
                message: msg,
            })
        }
        v => Err(BankError::new(
            ErrorCode::ProtocolError,
            format!("invalid TransferOutcome tag: {v}"),
        )),
    }
}

fn write_trial_balance(w: &mut BinWriter, tb: &TrialBalanceReport) {
    w.write_u64(tb.as_of_lsn);
    w.write_u64(tb.generated_at_ns);
    w.write_bool(tb.all_balanced);
    w.write_u32(tb.ledgers.len() as u32);
    for l in &tb.ledgers {
        w.write_u32(l.ledger_id);
        w.write_currency(&l.currency);
        w.write_u64(l.account_count);
        w.write_u128(l.total_debits_posted);
        w.write_u128(l.total_credits_posted);
        w.write_u128(l.total_debits_pending);
        w.write_u128(l.total_credits_pending);
        w.write_i128(l.assets_net);
        w.write_i128(l.expenses_net);
        w.write_i128(l.liabilities_net);
        w.write_i128(l.equity_net);
        w.write_i128(l.revenue_net);
    }
}

fn read_trial_balance(r: &mut BinReader<'_>) -> BankResult<TrialBalanceReport> {
    let as_of_lsn = r.read_u64()?;
    let generated_at_ns = r.read_u64()?;
    let all_balanced = r.read_bool()?;
    let count = r.read_u32_count(160)?;
    let mut ledgers = Vec::with_capacity(count);
    for _ in 0..count {
        ledgers.push(LedgerTrialBalance {
            ledger_id: r.read_u32()?,
            currency: r.read_currency()?,
            account_count: r.read_u64()?,
            total_debits_posted: r.read_u128()?,
            total_credits_posted: r.read_u128()?,
            total_debits_pending: r.read_u128()?,
            total_credits_pending: r.read_u128()?,
            assets_net: r.read_i128()?,
            expenses_net: r.read_i128()?,
            liabilities_net: r.read_i128()?,
            equity_net: r.read_i128()?,
            revenue_net: r.read_i128()?,
        });
    }
    Ok(TrialBalanceReport {
        as_of_lsn,
        generated_at_ns,
        ledgers,
        all_balanced,
    })
}
