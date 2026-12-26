//! Deterministic Single-Threaded Core Banking State Machine & Group-Commit Actor.
//!
//! # Architecture
//! - **Zero lock contention on hot path**: all ledger mutations execute linearly on a
//!   single deterministic state machine (`CoreBankEngine`), guaranteeing strict
//!   serializability and deterministic LSN ordering with zero account deadlocks.
//! - **Dense arena storage + cache-line aligned balances**: accounts live in a flat
//!   `Vec<Account>` indexed by an open-addressed `FastMap<AccountId, u32>`.
//! - **O(k) linked-chain & WAL-failure rollback**: tentative mutations emit compact
//!   `UndoOp` records so failed linked batches or storage I/O failures roll back
//!   cleanly without cloning account tables.
//! - **Group-Commit Actor (`BankService`)**: concurrent Binary TCP / HTTP threads
//!   submit commands to the engine thread, which drains queued transfer batches and
//!   persists them in a single `write_all` + `fdatasync` wave.

use crate::cluster::replication::{NodeRole, ReplicationHub, ReplicationPolicy};
use crate::domain::account::{
    Account, AccountBalances, AccountFlags, AccountType, CreateAccountInput,
};
use crate::domain::customer::{CreateCustomerInput, Customer, CustomerStatus, KycTier};
use crate::domain::eod::{EodOptions, EodReport, LedgerTrialBalance, TrialBalanceReport};
use crate::domain::fee::{calculate_transfer_fee, compose_linked_transfer_with_fee};
use crate::domain::interest::{
    LoanAmortizationSchedule, calculate_daily_interest_nano, extract_whole_minor_units,
    generate_loan_schedule,
};
use crate::domain::product::{CreateProductInput, Product, ProductStatus};
use crate::domain::statement::{AccountStatement, build_account_statement};
use crate::domain::transfer::{
    Transfer, TransferFlags, TransferInput, TransferStatus, transfer_code,
};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{FastMap, Sha256, crc32c};
use crate::storage::codec::{BinReader, BinWriter};
use crate::storage::cold_store::ColdStore;
use crate::storage::snapshot::{
    EvictedTransferEntry, StateSnapshot, load_latest_snapshot, prune_old_snapshots, write_snapshot,
};
use crate::storage::wal::{
    GENESIS_HASH, RecoveryMode, SyncPolicy, Wal, WalAuditReport, WalConfig, WalRecord,
    WalRecordType, acquire_dir_lock, fsync_dir,
};
use crate::types::{
    AccountId, Amount, BusinessDay, Currency, CustomerId, FixedStr, I256, LedgerId, Lsn,
    MAX_SAFE_ACCOUNT_BALANCE, ProductId, RatePpm, TimestampNs, TransferId, checked_add_u128,
    checked_sub_u128, now_ns, timestamp_to_business_day,
};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

pub const MAX_TRANSFER_BATCH_SIZE: usize = 8_192;
/// Maximum number of accounts/items encoded into a single EOD WAL frame (<1 MiB),
/// removing the 94k–188k account ceiling across WAL, Replication, and PG CDC.
pub const EOD_WAL_CHUNK_SIZE: usize = 4_096;
/// Default rolling capacity of the Hybrid CDC evicted-transfer idempotency index.
pub const DEFAULT_EVICTED_IDEMPOTENCY_CAPACITY: usize = 1_000_000;
/// Number of most recent verified snapshots retained on disk after auto-pruning.
pub const DEFAULT_SNAPSHOT_KEEP_LAST: usize = 2;

const NODE_META_MAGIC: [u8; 4] = *b"AMET";
const NODE_META_VERSION: u8 = 1;
const NODE_META_SIZE: usize = 18; // magic(4) + ver(1) + role(1) + term(8) + crc32c(4)

/// Distinguishes untrusted external client submissions from privileged internal
/// bank / cluster-coordinator operations (fees, interest, account closure, 2PC transit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionOrigin {
    /// External client operation: strictly blocked from `SYSTEM_TRANSIT`, reserved system codes,
    /// and system flags; enforces all customer active, KYC daily limit, and single-debit rules.
    Client,
    /// Cross-shard 2PC client transfer routed by the cluster coordinator: permitted to settle
    /// against `SYSTEM_TRANSIT` clearing accounts while STILL enforcing customer active status,
    /// KYC daily debit limits, `max_single_debit`, and `min_balance` on the customer leg (R2-P0-13).
    ClientCrossShard,
    /// Privileged internal bank operation (fees, interest capitalization, loan disbursement,
    /// account closure, online bucket migration, 2PC Phase 2 settlement).
    System,
}

/// Memory retention strategy for historical settled transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionMode {
    /// Keep transfers in hot RAM (or spill to local Cold SSTables if `max_hot_transfers > 0`).
    ColdSstable,
    /// **Hybrid External CDC Mode** (recommended with PostgreSQL / ClickHouse):
    /// Zero local Cold SSTable compaction. Settled transfers strictly at or below
    /// `cdc_acked_lsn` are evicted from hot RAM once hot transfers exceed
    /// `max_hot_transfers`, retaining `retain_recent` newest transfers + all open
    /// `PENDING` holds. WAL pruning is strictly gated on `min(snapshot_lsn, cdc_acked_lsn)`.
    HybridExternalCdc { retain_recent: usize },
}

/// Configuration for opening a [`CoreBankEngine`].
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Directory for WAL segments, Cold SSTables, and Snapshots (`None` = pure in-memory mode).
    pub data_dir: Option<PathBuf>,
    pub sync_policy: SyncPolicy,
    pub recovery_mode: RecoveryMode,
    pub segment_max_bytes: u64,
    /// Maintain per-account transfer index for O(k) statement generation (default: true).
    pub index_statements: bool,
    /// Pre-allocate arena capacities to eliminate early reallocations.
    pub initial_account_capacity: usize,
    pub initial_transfer_capacity: usize,
    /// Beyond-RAM hot-tier ceiling: when hot transfers in RAM exceed this threshold
    /// (in durable mode), settled transfers are spilled/evicted according to `retention_mode`
    /// (`0` = keep all transfers in RAM).
    pub max_hot_transfers: usize,
    /// Controls whether overflow hot transfers spill to local Cold SSTables or evict
    /// once durably projected to an external CDC database (PostgreSQL).
    pub retention_mode: RetentionMode,
    /// Trigger SSTable compaction when ColdStore table count reaches this threshold (`0` = manual).
    pub auto_compact_cold_tables: usize,
    /// Node replication role & fencing term (`Primary { term: 1 }` by default).
    pub role: NodeRole,
    /// Quorum durability policy for Primary commits (`min_sync_replicas = 0` for standalone/async).
    pub replication_policy: ReplicationPolicy,
    /// Number of recent `snap-*.bin` files to retain when pruning superseded snapshots.
    pub snapshot_keep_last: usize,
    /// In Hybrid CDC mode, automatically emit a full snapshot every N eviction waves (`0` = manual/EOD/shutdown only).
    pub hybrid_snapshot_every_evictions: u64,
    /// Maximum number of compact evicted-transfer fingerprints kept for Hybrid CDC idempotency.
    pub evicted_idempotency_capacity: usize,
}

impl EngineConfig {
    pub fn in_memory() -> Self {
        Self {
            data_dir: None,
            sync_policy: SyncPolicy::None,
            recovery_mode: RecoveryMode::TruncateTornTail,
            segment_max_bytes: crate::storage::wal::DEFAULT_SEGMENT_MAX_BYTES,
            index_statements: true,
            initial_account_capacity: 4_096,
            initial_transfer_capacity: 65_536,
            max_hot_transfers: 0,
            retention_mode: RetentionMode::ColdSstable,
            auto_compact_cold_tables: 8,
            role: NodeRole::Primary { term: 1 },
            replication_policy: ReplicationPolicy::default(),
            snapshot_keep_last: DEFAULT_SNAPSHOT_KEEP_LAST,
            hybrid_snapshot_every_evictions: 16,
            evicted_idempotency_capacity: DEFAULT_EVICTED_IDEMPOTENCY_CAPACITY,
        }
    }

    pub fn durable(dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: Some(dir.into()),
            sync_policy: SyncPolicy::Fdatasync,
            recovery_mode: RecoveryMode::TruncateTornTail,
            segment_max_bytes: crate::storage::wal::DEFAULT_SEGMENT_MAX_BYTES,
            index_statements: true,
            initial_account_capacity: 4_096,
            initial_transfer_capacity: 65_536,
            max_hot_transfers: 0,
            retention_mode: RetentionMode::ColdSstable,
            auto_compact_cold_tables: 8,
            role: NodeRole::Primary { term: 1 },
            replication_policy: ReplicationPolicy::default(),
            snapshot_keep_last: DEFAULT_SNAPSHOT_KEEP_LAST,
            hybrid_snapshot_every_evictions: 16,
            evicted_idempotency_capacity: DEFAULT_EVICTED_IDEMPOTENCY_CAPACITY,
        }
    }

    /// Convenience preset for **Hybrid Core Banking** (Anvil Hot Core + PostgreSQL CDC):
    /// keeps at most `max_hot_transfers` in RAM, retains `retain_recent` newest transfers
    /// for instant retries/RYOW, never builds local SSTables, and gates WAL pruning on
    /// confirmed PostgreSQL CDC checkpoints (`cdc_acked_lsn`).
    pub fn hybrid_cdc(
        dir: impl Into<PathBuf>,
        max_hot_transfers: usize,
        retain_recent: usize,
    ) -> Self {
        let mut cfg = Self::durable(dir);
        cfg.max_hot_transfers = max_hot_transfers;
        cfg.retention_mode = RetentionMode::HybridExternalCdc { retain_recent };
        cfg.auto_compact_cold_tables = 0;
        cfg
    }
}

/// Per-item execution outcome for [`CoreBankEngine::submit_transfers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferOutcome {
    /// Newly committed at `lsn` with settled `amount`.
    Committed {
        id: TransferId,
        lsn: Lsn,
        amount: Amount,
        status: TransferStatus,
    },
    /// Identical transfer ID & parameters already existed (safe idempotent retry).
    IdempotentExists {
        id: TransferId,
        lsn: Lsn,
        amount: Amount,
        status: TransferStatus,
    },
    /// Rejected without mutating ledger state.
    Rejected {
        id: TransferId,
        code: ErrorCode,
        message: String,
    },
}

impl TransferOutcome {
    #[inline]
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Committed { .. } | Self::IdempotentExists { .. })
    }
}

/// Runtime telemetry counters for monitoring and benchmarks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineMetrics {
    pub last_lsn: Lsn,
    pub head_hash: [u8; 32],
    pub ledger_count: u64,
    pub customer_count: u64,
    pub product_count: u64,
    pub account_count: u64,
    /// Total transfers across BOTH hot RAM and cold SSTables.
    pub transfer_count: u64,
    /// Transfers currently resident in hot RAM.
    pub hot_transfer_count: u64,
    /// Settled transfers archived in on-disk Bloom-filtered Cold SSTables.
    pub cold_transfer_count: u64,
    /// Active Cold SSTable file count.
    pub cold_table_count: u64,
    /// RAM bytes consumed by Cold SSTable Bloom filters & sparse fence indices.
    pub cold_index_memory_bytes: u64,
    /// Highest LSN durably projected & acknowledged by an external CDC sink (PostgreSQL).
    pub cdc_acked_lsn: Lsn,
    /// Highest LSN evicted from hot RAM in Hybrid CDC mode.
    pub evicted_through_lsn: Lsn,
    /// Count of settled transfers evicted from hot RAM after CDC durability confirmation.
    pub evicted_transfer_count: u64,
    pub open_pending_count: u64,
    pub wal_batches_committed: u64,
    pub group_commits_merged: u64,
    pub snapshots_created: u64,
    pub role_is_primary: bool,
    pub term: u64,
    /// True if WAL durability was poisoned after an unrecoverable fsync/write failure (R2-P2-08).
    pub wal_poisoned: bool,
    /// Configured `SyncQuorum` replica requirement (`>= 1` for RPO=0 HA).
    pub min_sync_replicas: usize,
}

/// Comprehensive state-integrity verification summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    pub trial_balance: TrialBalanceReport,
    pub journal_reconciled: bool,
    pub pending_reconciled: bool,
    pub total_accounts_checked: u64,
    pub total_transfers_checked: u64,
    pub ok: bool,
}

/// Compact undo action enabling O(k) rollback for failed linked chains or WAL errors.
#[derive(Debug, Clone)]
enum UndoOp {
    AccountMutated {
        slot: u32,
        prev_balances: AccountBalances,
        prev_daily_day: BusinessDay,
        prev_daily_used: Amount,
        prev_updated_at_ns: TimestampNs,
        prev_customer_daily: Option<(CustomerId, Option<(BusinessDay, Amount)>)>,
    },
    TransferStatusMutated {
        slot: u32,
        prev_status: TransferStatus,
        was_in_pending_index: bool,
    },
    TransferPushed {
        id: TransferId,
        debit_account_id: AccountId,
        credit_account_id: AccountId,
        inserted_pending: bool,
        inserted_reversal_orig: Option<TransferId>,
    },
}

/// Deterministic Core Banking Engine with Tiered Cold Storage & Replication Hooks.
pub struct CoreBankEngine {
    config: EngineConfig,
    role: NodeRole,
    wal: Option<Wal>,
    cold_store: Option<ColdStore>,
    repl_hub: Arc<ReplicationHub>,
    last_lsn: Lsn,
    last_snapshot_lsn: Lsn,
    last_timestamp_ns: TimestampNs,
    cdc_acked_lsn: Lsn,
    evicted_through_lsn: Lsn,
    evicted_transfer_count: u64,
    hybrid_evictions_since_snapshot: u64,
    head_hash: [u8; 32],
    startup_audit: Option<WalAuditReport>,

    // Dense arenas + fast open-addressed indices
    ledgers: FastMap<LedgerId, Currency>,
    ledger_order: Vec<LedgerId>,

    customers: Vec<Customer>,
    customer_idx: FastMap<CustomerId, u32>,
    /// CIF-wide daily debit usage `(business_day, used)` preventing multi-account KYC bypass.
    customer_daily_debit: FastMap<CustomerId, (BusinessDay, Amount)>,

    products: Vec<Product>,
    product_idx: FastMap<ProductId, u32>,

    accounts: Vec<Account>,
    account_idx: FastMap<AccountId, u32>,

    transfers: Vec<Transfer>,
    transfer_idx: FastMap<TransferId, u32>,
    account_transfers: FastMap<AccountId, Vec<u32>>,
    pending_transfers: FastMap<TransferId, u32>,
    reversals: FastMap<TransferId, TransferId>,
    /// Compact rolling idempotency index for transfers evicted in Hybrid CDC mode.
    evicted_idempotency: FastMap<TransferId, EvictedTransferEntry>,
    evicted_idempotency_order: VecDeque<TransferId>,
    /// Bounded FIFO abort tombstones recorded when a 2PC `VOID_PENDING` arrives
    /// before a delayed `PENDING` prepare (persisted in WAL & Snapshot v6, R3-P1-01).
    aborted_pending_tombstones: HashSet<TransferId>,
    aborted_pending_order: VecDeque<TransferId>,

    // Reusable scratch buffers to keep hot path allocation-minimal
    wal_encoder: BinWriter,
    wal_batches_committed: u64,
    group_commits_merged: u64,
    snapshots_created: u64,
}

impl CoreBankEngine {
    /// Open (or initialize) a [`CoreBankEngine`].
    ///
    /// In durable mode, acquires the exclusive OS `LOCK` file FIRST before
    /// reading node metadata, snapshots, Cold SSTables, or WAL segments,
    /// verifies full CRC32C + SHA-256 hash chain continuity, replays all
    /// post-snapshot records, and asserts double-entry trial balance!
    pub fn open(config: EngineConfig) -> BankResult<Self> {
        let role = config.role;
        let repl_hub = ReplicationHub::new(config.data_dir.clone(), role.term(), 0);
        let mut engine = Self {
            role,
            wal: None,
            cold_store: None,
            repl_hub,
            last_lsn: 0,
            last_snapshot_lsn: 0,
            last_timestamp_ns: 0,
            cdc_acked_lsn: 0,
            evicted_through_lsn: 0,
            evicted_transfer_count: 0,
            hybrid_evictions_since_snapshot: 0,
            head_hash: GENESIS_HASH,
            startup_audit: None,
            ledgers: FastMap::with_capacity(16),
            ledger_order: Vec::with_capacity(16),
            customers: Vec::with_capacity(1_024),
            customer_idx: FastMap::with_capacity(1_024),
            customer_daily_debit: FastMap::with_capacity(1_024),
            products: Vec::with_capacity(64),
            product_idx: FastMap::with_capacity(64),
            accounts: Vec::with_capacity(config.initial_account_capacity),
            account_idx: FastMap::with_capacity(config.initial_account_capacity),
            transfers: Vec::with_capacity(config.initial_transfer_capacity),
            transfer_idx: FastMap::with_capacity(config.initial_transfer_capacity),
            account_transfers: FastMap::with_capacity(config.initial_account_capacity),
            pending_transfers: FastMap::with_capacity(1_024),
            reversals: FastMap::with_capacity(256),
            evicted_idempotency: FastMap::with_capacity(1_024),
            evicted_idempotency_order: VecDeque::new(),
            aborted_pending_tombstones: HashSet::new(),
            aborted_pending_order: VecDeque::new(),
            wal_encoder: BinWriter::with_capacity(32 * 1024),
            wal_batches_committed: 0,
            group_commits_merged: 0,
            snapshots_created: 0,
            config,
        };

        if let Some(dir) = engine.config.data_dir.clone() {
            // CRITICAL (S-01): Acquire exclusive directory `LOCK` BEFORE touching
            // meta.bin, snapshots, ColdStore (which cleans unanchored `.sst` files), or WAL!
            let lock_file = acquire_dir_lock(&dir)?;

            // CRITICAL (D-03): Load durable `(role, term)` fencing metadata so a
            // restart can NEVER regress term or silently resurrect a demoted leader.
            if let Some(persisted_role) = load_node_meta(&dir)? {
                if persisted_role.term() >= engine.role.term() {
                    engine.role = persisted_role;
                } else {
                    persist_node_meta(&dir, engine.role)?;
                }
            } else {
                persist_node_meta(&dir, engine.role)?;
            }

            let mut anchor_lsn = 0;
            let mut anchor_hash = GENESIS_HASH;
            let mut anchored_cold_ids: Vec<u64> = Vec::new();

            if let Some(snap) = load_latest_snapshot(&dir)? {
                anchor_lsn = snap.lsn;
                anchor_hash = snap.chain_hash;
                engine.last_snapshot_lsn = snap.lsn;
                engine.last_timestamp_ns = engine.last_timestamp_ns.max(snap.timestamp_ns);
                engine.evicted_through_lsn = snap.evicted_through_lsn;
                engine.evicted_transfer_count = snap.evicted_transfer_count;
                engine.cdc_acked_lsn = snap.cdc_acked_lsn;
                anchored_cold_ids = snap.cold_table_ids.clone();
                engine.restore_snapshot(snap);
            }

            let cold_store = ColdStore::open(&dir, &anchored_cold_ids)?;
            engine.cold_store = Some(cold_store);

            let wal_cfg = WalConfig {
                dir,
                sync_policy: engine.config.sync_policy,
                segment_max_bytes: engine.config.segment_max_bytes,
                recovery_mode: engine.config.recovery_mode,
            };
            let (wal, replay_records, audit) =
                Wal::open_with_lock(wal_cfg, lock_file, anchor_lsn, anchor_hash)?;
            for rec in replay_records {
                engine.last_timestamp_ns = engine.last_timestamp_ns.max(rec.timestamp_ns);
                engine.replay_wal_record(rec)?;
            }
            engine.last_lsn = wal.last_lsn();
            engine.head_hash = wal.head_hash();
            engine.repl_hub.set_role(engine.role, engine.last_lsn);
            engine.startup_audit = Some(audit);
            engine.wal = Some(wal);

            // Post-recovery mandatory double-entry invariant verification!
            let tb = engine.trial_balance()?;
            if !tb.all_balanced {
                return Err(BankError::new(
                    ErrorCode::TrialBalanceImbalance,
                    "recovered state failed post-recovery double-entry trial balance check",
                ));
            }
        } else {
            engine.repl_hub.set_role(engine.role, engine.last_lsn);
        }

        Ok(engine)
    }

    #[inline]
    fn next_monotonic_ts(&mut self) -> TimestampNs {
        let t = now_ns().max(self.last_timestamp_ns);
        self.last_timestamp_ns = t;
        t
    }

    pub fn role(&self) -> NodeRole {
        self.role
    }

    pub fn replication_hub(&self) -> Arc<ReplicationHub> {
        Arc::clone(&self.repl_hub)
    }

    pub fn replication_policy(&self) -> ReplicationPolicy {
        self.config.replication_policy
    }

    #[inline]
    fn ensure_primary(&self) -> BankResult<()> {
        if self.role.is_primary() {
            Ok(())
        } else {
            Err(BankError::new(
                ErrorCode::NotLeader,
                format!(
                    "node is read-only Follower (term={}); direct client writes must target Primary",
                    self.role.term()
                ),
            ))
        }
    }

    /// Promote a Follower standby to Primary with a strictly higher fencing `new_term`.
    /// Durably fsyncs `meta.bin` BEFORE switching role so term never regresses across restarts.
    pub fn promote_to_primary(&mut self, new_term: u64) -> BankResult<()> {
        if new_term == u64::MAX {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot promote to u64::MAX sentinel term",
            ));
        }
        if new_term <= self.role.term() && !self.role.is_primary() {
            return Err(BankError::new(
                ErrorCode::FencedTerm,
                format!(
                    "cannot promote to term {new_term} <= current term {}",
                    self.role.term()
                ),
            ));
        }
        if new_term < self.role.term() {
            return Err(BankError::new(
                ErrorCode::FencedTerm,
                format!(
                    "stale fencing term {new_term} < current term {}",
                    self.role.term()
                ),
            ));
        }
        let next_role = NodeRole::Primary { term: new_term };
        if let Some(dir) = &self.config.data_dir {
            persist_node_meta(dir, next_role)?;
        }
        self.role = next_role;
        self.repl_hub.set_role(next_role, self.last_lsn);
        Ok(())
    }

    /// Demote a Primary to read-only Follower at `new_term` (used during controlled switchover).
    pub fn demote_to_follower(&mut self, new_term: u64) -> BankResult<()> {
        if new_term == u64::MAX {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot demote to u64::MAX sentinel term",
            ));
        }
        if new_term < self.role.term() {
            return Err(BankError::new(
                ErrorCode::FencedTerm,
                format!(
                    "stale fencing term {new_term} < current term {}",
                    self.role.term()
                ),
            ));
        }
        let next_role = NodeRole::Follower { term: new_term };
        if self.role == next_role {
            return Ok(());
        }
        if let Some(dir) = &self.config.data_dir {
            persist_node_meta(dir, next_role)?;
        }
        self.role = next_role;
        self.repl_hub.set_role(next_role, self.last_lsn);
        Ok(())
    }

    /// Apply raw verified WAL frames received from a Primary Leader onto this Follower.
    /// Verifies term fencing, CRC32C, LSN continuity, SHA-256 hash chain, AND completes
    /// full state replay BEFORE advancing `last_lsn` or persisting a bumped leader term!
    pub fn apply_replicated_wal_frames(
        &mut self,
        leader_term: u64,
        raw_frames: &[Vec<u8>],
    ) -> BankResult<Lsn> {
        if leader_term == u64::MAX {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot accept u64::MAX sentinel leader term",
            ));
        }
        if self.role.is_primary() {
            return Err(BankError::new(
                ErrorCode::FencedTerm,
                "cannot apply replicated WAL frames while node is Primary",
            ));
        }
        if leader_term < self.role.term() {
            return Err(BankError::new(
                ErrorCode::FencedTerm,
                format!(
                    "rejected WAL frames from stale leader term {leader_term} < follower term {}",
                    self.role.term()
                ),
            ));
        }
        if raw_frames.is_empty() {
            if leader_term > self.role.term() {
                let next_role = NodeRole::Follower { term: leader_term };
                if let Some(dir) = &self.config.data_dir {
                    persist_node_meta(dir, next_role)?;
                }
                self.role = next_role;
                self.repl_hub.set_role(self.role, self.last_lsn);
            }
            return Ok(self.last_lsn);
        }

        let wal = self.wal.as_mut().ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                "replication requires durable WAL mode (data_dir must be set)",
            )
        })?;
        let decoded = match wal.append_raw_verified_frames(raw_frames) {
            Ok(d) => d,
            Err(e) => {
                if wal.is_poisoned() {
                    self.repl_hub.mark_wal_poisoned();
                }
                return Err(e);
            }
        };
        let new_lsn = wal.last_lsn();
        let new_hash = wal.head_hash();

        // CRITICAL (D-02): Replay EVERY decoded record BEFORE advancing `self.last_lsn`
        // or `self.head_hash`, so on any replay error `metrics().last_lsn` does NOT advance
        // and FollowerReplicator will never ACK unapplied frames to SyncQuorum!
        for rec in decoded {
            self.last_timestamp_ns = self.last_timestamp_ns.max(rec.timestamp_ns);
            self.replay_wal_record(rec)?;
        }

        if leader_term > self.role.term() {
            let next_role = NodeRole::Follower { term: leader_term };
            if let Some(dir) = &self.config.data_dir {
                persist_node_meta(dir, next_role)?;
            }
            self.role = next_role;
        }
        self.last_lsn = new_lsn;
        self.head_hash = new_hash;
        self.wal_batches_committed += 1;
        self.repl_hub.set_role(self.role, self.last_lsn);
        self.maybe_auto_spill_cold()?;
        Ok(self.last_lsn)
    }

    pub fn startup_audit(&self) -> Option<&WalAuditReport> {
        self.startup_audit.as_ref()
    }

    pub fn metrics(&self) -> EngineMetrics {
        let cold_stats = self
            .cold_store
            .as_ref()
            .map(|c| c.stats())
            .unwrap_or_default();
        let hot_count = self.transfers.len() as u64;
        EngineMetrics {
            last_lsn: self.last_lsn,
            head_hash: self.head_hash,
            ledger_count: self.ledgers.len() as u64,
            customer_count: self.customers.len() as u64,
            product_count: self.products.len() as u64,
            account_count: self.accounts.len() as u64,
            transfer_count: hot_count
                + cold_stats.total_cold_transfers
                + self.evicted_transfer_count,
            hot_transfer_count: hot_count,
            cold_transfer_count: cold_stats.total_cold_transfers,
            cold_table_count: cold_stats.table_count as u64,
            cold_index_memory_bytes: cold_stats.index_memory_bytes as u64,
            cdc_acked_lsn: self.cdc_acked_lsn,
            evicted_through_lsn: self.evicted_through_lsn,
            evicted_transfer_count: self.evicted_transfer_count,
            open_pending_count: self.pending_transfers.len() as u64,
            wal_batches_committed: self.wal_batches_committed,
            group_commits_merged: self.group_commits_merged,
            snapshots_created: self.snapshots_created,
            role_is_primary: self.role.is_primary(),
            term: self.role.term(),
            wal_poisoned: self.wal.as_ref().is_some_and(|w| w.is_poisoned()),
            min_sync_replicas: self.config.replication_policy.min_sync_replicas,
        }
    }

    // ========================================================================
    // Ledger (Currency) Registry
    // ========================================================================

    pub fn register_ledger(&mut self, ledger_id: LedgerId, currency: Currency) -> BankResult<()> {
        self.ensure_primary()?;
        if ledger_id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "ledger_id must be non-zero",
            ));
        }
        if let Some(&existing) = self.ledgers.get(&ledger_id) {
            if existing == currency {
                return Ok(());
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "ledger {ledger_id} already registered with currency {existing}, cannot rebind to {currency}"
                ),
            ));
        }

        let ts = self.next_monotonic_ts();
        self.wal_encoder.clear();
        self.wal_encoder.write_u32(ledger_id);
        self.wal_encoder.write_currency(&currency);
        self.persist_wal_record(WalRecordType::RegisterLedger, ts)?;

        self.ledgers.insert(ledger_id, currency);
        self.ledger_order.push(ledger_id);
        Ok(())
    }

    pub fn get_ledger(&self, ledger_id: LedgerId) -> Option<Currency> {
        self.ledgers.get(&ledger_id).copied()
    }

    pub fn list_ledgers(&self) -> Vec<(LedgerId, Currency)> {
        self.ledger_order
            .iter()
            .filter_map(|id| self.ledgers.get(id).map(|c| (*id, *c)))
            .collect()
    }

    // ========================================================================
    // Customer Information File (CIF)
    // ========================================================================

    pub fn create_customer(&mut self, input: CreateCustomerInput) -> BankResult<Customer> {
        self.ensure_primary()?;
        input.validate()?;
        if let Some(&slot) = self.customer_idx.get(&input.id) {
            let existing = &self.customers[slot as usize];
            if input.matches_existing(existing) {
                return Ok(existing.clone());
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "customer {} already exists with different attributes",
                    input.id
                ),
            ));
        }

        let ts = self.next_monotonic_ts();
        let customer = Customer {
            id: input.id,
            customer_type: input.customer_type,
            kyc_tier: input.kyc_tier,
            status: CustomerStatus::Active,
            name: input.name,
            external_ref: input.external_ref,
            daily_debit_limit: input.daily_debit_limit,
            created_at_ns: ts,
            updated_at_ns: ts,
        };

        self.wal_encoder.clear();
        self.wal_encoder.write_customer(&customer);
        self.persist_wal_record(WalRecordType::CreateCustomer, ts)?;

        let slot = self.customers.len() as u32;
        self.customers.push(customer.clone());
        self.customer_idx.insert(customer.id, slot);
        Ok(customer)
    }

    pub fn update_customer(
        &mut self,
        customer_id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<Amount>,
    ) -> BankResult<Customer> {
        self.ensure_primary()?;
        let &slot = self.customer_idx.get(&customer_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::CustomerNotFound,
                format!("customer {customer_id} not found"),
            )
        })?;
        let ts = self.next_monotonic_ts();
        let mut updated = self.customers[slot as usize].clone();
        if let Some(s) = status {
            updated.status = s;
        }
        if let Some(k) = kyc_tier {
            updated.kyc_tier = k;
        }
        if let Some(l) = daily_debit_limit {
            updated.daily_debit_limit = l;
        }
        updated.updated_at_ns = ts;

        self.wal_encoder.clear();
        self.wal_encoder.write_u128(customer_id);
        self.wal_encoder.write_u8(updated.status as u8);
        self.wal_encoder.write_u8(updated.kyc_tier as u8);
        self.wal_encoder.write_u128(updated.daily_debit_limit);
        self.wal_encoder.write_u64(ts);
        self.persist_wal_record(WalRecordType::UpdateCustomer, ts)?;

        self.customers[slot as usize] = updated.clone();
        Ok(updated)
    }

    pub fn get_customer(&self, id: CustomerId) -> Option<&Customer> {
        self.customer_idx
            .get(&id)
            .map(|&slot| &self.customers[slot as usize])
    }

    pub fn list_customers(&self) -> &[Customer] {
        &self.customers
    }

    // ========================================================================
    // Retail Product Catalog
    // ========================================================================

    pub fn create_product(&mut self, input: CreateProductInput) -> BankResult<Product> {
        self.ensure_primary()?;
        input.validate()?;
        if !self.ledgers.contains_key(&input.ledger_id) {
            return Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("ledger {} is not registered", input.ledger_id),
            ));
        }
        if input.interest_gl_account_id != 0 {
            let gl = self
                .get_account(input.interest_gl_account_id)
                .ok_or_else(|| {
                    BankError::new(
                        ErrorCode::AccountNotFound,
                        format!(
                            "interest GL account {} not found",
                            input.interest_gl_account_id
                        ),
                    )
                })?;
            if gl.ledger_id != input.ledger_id {
                return Err(BankError::new(
                    ErrorCode::LedgerMismatch,
                    "interest GL account ledger does not match product ledger",
                ));
            }
            if !gl.flags.contains(AccountFlags::IS_SYSTEM_GL)
                || gl.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || gl.flags.contains(AccountFlags::CLOSED)
                || gl.flags.contains(AccountFlags::MIGRATED)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "interest GL account must be an active non-transit IS_SYSTEM_GL account",
                ));
            }
        }
        if input.fee_income_gl_account_id != 0 {
            let gl = self
                .get_account(input.fee_income_gl_account_id)
                .ok_or_else(|| {
                    BankError::new(
                        ErrorCode::AccountNotFound,
                        format!(
                            "fee income GL account {} not found",
                            input.fee_income_gl_account_id
                        ),
                    )
                })?;
            if gl.ledger_id != input.ledger_id {
                return Err(BankError::new(
                    ErrorCode::LedgerMismatch,
                    "fee income GL account ledger does not match product ledger",
                ));
            }
            if !gl.flags.contains(AccountFlags::IS_SYSTEM_GL)
                || gl.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || gl.flags.contains(AccountFlags::CLOSED)
                || gl.flags.contains(AccountFlags::MIGRATED)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "fee income GL account must be an active non-transit IS_SYSTEM_GL account",
                ));
            }
        }

        if let Some(&slot) = self.product_idx.get(&input.id) {
            let existing = &self.products[slot as usize];
            if input.matches_existing(existing) {
                return Ok(existing.clone());
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "product {} already exists with different attributes",
                    input.id
                ),
            ));
        }

        let ts = self.next_monotonic_ts();
        let product = Product {
            id: input.id,
            code: input.code,
            name: input.name,
            category: input.category,
            ledger_id: input.ledger_id,
            status: ProductStatus::Active,
            annual_interest_rate_ppm: input.annual_interest_rate_ppm,
            day_count: input.day_count,
            min_balance_for_interest: input.min_balance_for_interest,
            monthly_maintenance_fee: input.monthly_maintenance_fee,
            transfer_fee_flat: input.transfer_fee_flat,
            transfer_fee_bps: input.transfer_fee_bps,
            transfer_fee_min: input.transfer_fee_min,
            transfer_fee_max: input.transfer_fee_max,
            default_overdraft_limit: input.default_overdraft_limit,
            min_balance: input.min_balance,
            max_single_debit: input.max_single_debit,
            interest_gl_account_id: input.interest_gl_account_id,
            fee_income_gl_account_id: input.fee_income_gl_account_id,
            created_at_ns: ts,
        };

        self.wal_encoder.clear();
        self.wal_encoder.write_product(&product);
        self.persist_wal_record(WalRecordType::CreateProduct, ts)?;

        let slot = self.products.len() as u32;
        self.products.push(product.clone());
        self.product_idx.insert(product.id, slot);
        Ok(product)
    }

    pub fn get_product(&self, id: ProductId) -> Option<&Product> {
        self.product_idx
            .get(&id)
            .map(|&slot| &self.products[slot as usize])
    }

    pub fn list_products(&self) -> &[Product] {
        &self.products
    }

    // ========================================================================
    // Account & General Ledger Management
    // ========================================================================

    pub fn create_account(&mut self, input: CreateAccountInput) -> BankResult<Account> {
        self.create_account_with_origin(input, ExecutionOrigin::System)
    }

    /// Create an account enforcing privilege boundaries for `ExecutionOrigin::Client`
    /// (blocks `IS_SYSTEM_GL`, `SYSTEM_TRANSIT`, `MIGRATED`, reserved `TRANSIT_GL` IDs,
    /// unconstrained non-Liability accounts, and client overdraft/guardrail bypasses, R2-P0-02, R3-P0-01).
    pub fn create_account_with_origin(
        &mut self,
        input: CreateAccountInput,
        origin: ExecutionOrigin,
    ) -> BankResult<Account> {
        self.ensure_primary()?;
        input.validate()?;

        if input
            .overdraft_limit
            .is_some_and(|v| v > MAX_SAFE_ACCOUNT_BALANCE)
            || input
                .min_balance
                .is_some_and(|v| v > MAX_SAFE_ACCOUNT_BALANCE)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "overdraft_limit / min_balance exceeds MAX_SAFE_ACCOUNT_BALANCE",
            ));
        }

        if origin != ExecutionOrigin::System {
            if input.flags.has_system_reserved() {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "client account creation cannot set IS_SYSTEM_GL, SYSTEM_TRANSIT, or MIGRATED flags",
                ));
            }
            if crate::cluster::shard::is_transit_gl_account(input.id) {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "account id lies in reserved Inter-Shard TRANSIT_GL range",
                ));
            }
            // CRITICAL (R3-P0-01): Prevent unprivileged clients from minting money via
            // unconstrained Asset/Expense/Revenue accounts or missing DEBITS_MUST_NOT_EXCEED_CREDITS!
            if input.account_type != AccountType::Liability
                || !input
                    .flags
                    .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
            {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "client account creation requires AccountType::Liability with DEBITS_MUST_NOT_EXCEED_CREDITS",
                ));
            }
            if input.product_id == 0 && input.overdraft_limit.unwrap_or(0) > 0 {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "client account creation without a product cannot grant overdraft_limit",
                ));
            }
        }

        // Check idempotency BEFORE mutable customer/product active checks (F-08)
        if let Some(&slot) = self.account_idx.get(&input.id) {
            let existing = &self.accounts[slot as usize];
            if input.matches_existing(existing) {
                return Ok(existing.clone());
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "account {} already exists with different attributes",
                    input.id
                ),
            ));
        }

        if !self.ledgers.contains_key(&input.ledger_id) {
            return Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("ledger {} is not registered", input.ledger_id),
            ));
        }
        if input.customer_id != 0 {
            let cust = self.get_customer(input.customer_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::CustomerNotFound,
                    format!("customer {} not found", input.customer_id),
                )
            })?;
            if !cust.is_active() {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("customer {} is not active", input.customer_id),
                ));
            }
        }

        let (inherited_overdraft, inherited_min_bal, inherited_max_debit) = if input.product_id != 0
        {
            let prod = self.get_product(input.product_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::ProductNotFound,
                    format!("product {} not found", input.product_id),
                )
            })?;
            if !prod.is_active() {
                return Err(BankError::new(
                    ErrorCode::ProductInactive,
                    format!("product {} is not active", input.product_id),
                ));
            }
            if prod.ledger_id != input.ledger_id {
                return Err(BankError::new(
                    ErrorCode::LedgerMismatch,
                    format!(
                        "account ledger {} does not match product {} ledger {}",
                        input.ledger_id, prod.id, prod.ledger_id
                    ),
                ));
            }
            // Enforce GAAP account-type compatibility with product category (F-09)
            if prod.category.is_deposit_product() && input.account_type != AccountType::Liability {
                return Err(BankError::new(
                    ErrorCode::ProductMismatch,
                    format!(
                        "deposit product {} requires AccountType::Liability, got {:?}",
                        prod.id, input.account_type
                    ),
                ));
            }
            if prod.category.is_loan_product() && input.account_type != AccountType::Asset {
                return Err(BankError::new(
                    ErrorCode::ProductMismatch,
                    format!(
                        "loan product {} requires AccountType::Asset, got {:?}",
                        prod.id, input.account_type
                    ),
                ));
            }
            // CRITICAL (R3-P0-01): Clients may only tighten (never weaken) product guardrails!
            if origin != ExecutionOrigin::System {
                if !prod.category.is_deposit_product() {
                    return Err(BankError::new(
                        ErrorCode::Forbidden,
                        "client account creation only permits deposit products",
                    ));
                }
                if input
                    .overdraft_limit
                    .is_some_and(|v| v > prod.default_overdraft_limit)
                {
                    return Err(BankError::new(
                        ErrorCode::Forbidden,
                        "client cannot exceed product default_overdraft_limit",
                    ));
                }
                if input.min_balance.is_some_and(|v| v < prod.min_balance) {
                    return Err(BankError::new(
                        ErrorCode::Forbidden,
                        "client cannot lower product min_balance",
                    ));
                }
                if prod.max_single_debit > 0
                    && input
                        .max_single_debit
                        .is_some_and(|v| v == 0 || v > prod.max_single_debit)
                {
                    return Err(BankError::new(
                        ErrorCode::Forbidden,
                        "client cannot weaken product max_single_debit",
                    ));
                }
            }
            (
                prod.default_overdraft_limit,
                prod.min_balance,
                prod.max_single_debit,
            )
        } else {
            (0, 0, 0)
        };

        let ts = self.next_monotonic_ts();
        let account = Account {
            balances: AccountBalances::default(),
            id: input.id,
            customer_id: input.customer_id,
            ledger_id: input.ledger_id,
            product_id: input.product_id,
            account_type: input.account_type,
            flags: input.flags,
            overdraft_limit: input.overdraft_limit.unwrap_or(inherited_overdraft),
            min_balance: input.min_balance.unwrap_or(inherited_min_bal),
            max_single_debit: input.max_single_debit.unwrap_or(inherited_max_debit),
            accrued_interest_nano: 0,
            last_accrual_day: 0,
            last_fee_day: 0,
            daily_debit_day: 0,
            daily_debit_used: 0,
            code: input.code,
            name: input.name,
            created_at_ns: ts,
            updated_at_ns: ts,
        };

        self.wal_encoder.clear();
        self.wal_encoder.write_account(&account);
        self.persist_wal_record(WalRecordType::CreateAccount, ts)?;

        let slot = self.accounts.len() as u32;
        self.accounts.push(account.clone());
        self.account_idx.insert(account.id, slot);
        Ok(account)
    }

    /// Update compliance flags or limits on an existing account (privileged/admin).
    /// Closed accounts are permanently immutable; `SYSTEM_TRANSIT` & `IS_SYSTEM_GL` are immutable;
    /// closing enforces zero net balance, zero pending holds, and zero whole accrued units (`< NANO_SCALE`);
    /// setting `MIGRATED` enforces zero balance & zero pending holds (R2-P0-02, R2-P1-07).
    pub fn update_account(
        &mut self,
        account_id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<Amount>,
        min_balance: Option<Amount>,
        max_single_debit: Option<Amount>,
    ) -> BankResult<Account> {
        self.ensure_primary()?;
        let &slot = self.account_idx.get(&account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("account {account_id} not found"),
            )
        })?;
        let existing = &self.accounts[slot as usize];
        if existing.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                format!(
                    "account {account_id} is permanently CLOSED and cannot be modified or reopened"
                ),
            ));
        }
        // CRITICAL (R3-P2-01): Prevent `update_account` from clearing MIGRATED on an old shard
        // stub (coordinated reverse migration uses `upsert_migrated_account` exclusively).
        if existing.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                format!(
                    "account {account_id} is MIGRATED and cannot be mutated via update_account"
                ),
            ));
        }

        let new_flags = flags.unwrap_or(existing.flags);
        if new_flags.has_unknown_bits() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "account flags 0x{:x} contain undefined bits",
                    new_flags.bits()
                ),
            ));
        }
        // CRITICAL (R2-P0-02): `SYSTEM_TRANSIT` and `IS_SYSTEM_GL` are immutable after account creation!
        if new_flags.contains(AccountFlags::SYSTEM_TRANSIT)
            != existing.flags.contains(AccountFlags::SYSTEM_TRANSIT)
            || new_flags.contains(AccountFlags::IS_SYSTEM_GL)
                != existing.flags.contains(AccountFlags::IS_SYSTEM_GL)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                format!(
                    "cannot mutate immutable IS_SYSTEM_GL/SYSTEM_TRANSIT flags on account {account_id}"
                ),
            ));
        }

        if new_flags.contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
            && new_flags.contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "mutually exclusive balance constraint flags",
            ));
        }

        if new_flags.contains(AccountFlags::MIGRATED)
            && !existing.flags.contains(AccountFlags::MIGRATED)
        {
            if existing.balances.debits_pending != 0 || existing.balances.credits_pending != 0 {
                return Err(BankError::new(
                    ErrorCode::AccountHasPendingTransfers,
                    format!(
                        "cannot mark account {account_id} MIGRATED with open pending transfers"
                    ),
                ));
            }
            if existing.posted_balance()? != 0 {
                return Err(BankError::new(
                    ErrorCode::AccountHasNonZeroBalance,
                    format!("cannot mark account {account_id} MIGRATED with non-zero balance"),
                ));
            }
        }

        if new_flags.contains(AccountFlags::CLOSED) {
            if existing.balances.debits_pending != 0 || existing.balances.credits_pending != 0 {
                return Err(BankError::new(
                    ErrorCode::AccountHasPendingTransfers,
                    format!("cannot close account {account_id} with open pending transfers"),
                ));
            }
            if existing.posted_balance()? != 0 {
                return Err(BankError::new(
                    ErrorCode::AccountHasNonZeroBalance,
                    format!("cannot close account {account_id} with non-zero balance"),
                ));
            }
            // Reject closure if >= 1 whole minor unit of uncapitalized interest remains,
            // while permitting write-off of unpayable sub-cent nano dust (< 10^9) (R2-P1-07).
            if existing.accrued_interest_nano >= crate::types::NANO_SCALE {
                return Err(BankError::new(
                    ErrorCode::AccountHasNonZeroBalance,
                    format!(
                        "cannot close account {account_id} with uncapitalized whole accrued_interest_nano={}",
                        existing.accrued_interest_nano
                    ),
                ));
            }
        }

        let new_overdraft = overdraft_limit.unwrap_or(existing.overdraft_limit);
        let new_min_bal = min_balance.unwrap_or(existing.min_balance);
        let new_max_debit = max_single_debit.unwrap_or(existing.max_single_debit);

        if new_overdraft > MAX_SAFE_ACCOUNT_BALANCE || new_min_bal > MAX_SAFE_ACCOUNT_BALANCE {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "overdraft_limit / min_balance exceeds MAX_SAFE_ACCOUNT_BALANCE",
            ));
        }

        // Enforce that existing balances still satisfy any newly tightened constraints (R2-P0-02).
        if new_flags.contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS) {
            let total_d = checked_add_u128(
                existing.balances.debits_posted,
                existing.balances.debits_pending,
            )?;
            let spendable = checked_add_u128(existing.balances.credits_posted, new_overdraft)?;
            if total_d > spendable {
                return Err(BankError::new(
                    ErrorCode::InsufficientFunds,
                    format!(
                        "account {account_id} current debits {total_d} exceed updated spendable limit {spendable}"
                    ),
                ));
            }
        }
        if new_flags.contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS) {
            let total_c = checked_add_u128(
                existing.balances.credits_posted,
                existing.balances.credits_pending,
            )?;
            if total_c > existing.balances.debits_posted {
                return Err(BankError::new(
                    ErrorCode::ExceedsDebits,
                    format!(
                        "account {account_id} current credits {total_c} exceed debits_posted {}",
                        existing.balances.debits_posted
                    ),
                ));
            }
        }

        let mut updated = existing.clone();
        let ts = self.next_monotonic_ts();
        updated.flags = new_flags;
        updated.overdraft_limit = new_overdraft;
        updated.min_balance = new_min_bal;
        updated.max_single_debit = new_max_debit;
        if new_flags.contains(AccountFlags::CLOSED) || new_flags.contains(AccountFlags::MIGRATED) {
            // Sub-cent dust forfeited on closure, or transferred to destination shard on migration.
            updated.accrued_interest_nano = 0;
        }
        updated.updated_at_ns = ts;

        self.wal_encoder.clear();
        self.wal_encoder.write_u128(account_id);
        self.wal_encoder.write_u32(updated.flags.bits());
        self.wal_encoder.write_u128(updated.overdraft_limit);
        self.wal_encoder.write_u128(updated.min_balance);
        self.wal_encoder.write_u128(updated.max_single_debit);
        self.wal_encoder.write_u64(ts);
        self.persist_wal_record(WalRecordType::UpdateAccount, ts)?;

        self.accounts[slot as usize] = updated.clone();
        Ok(updated)
    }

    /// Privileged online virtual-bucket migration account upsert (`WalRecordType::UpsertMigratedAccount`).
    /// Creates the destination account (bypassing CustomerInactive/ProductInactive checks and
    /// preserving `accrued_interest_nano`, `last_accrual_day`, `last_fee_day`, `daily_debit_day`,
    /// `daily_debit_used`, and `CLOSED` tombstones) OR reactivates a previously `MIGRATED` stub (R2-P0-07, R2-P1-07, R3-P1-02).
    pub fn upsert_migrated_account(&mut self, incoming: Account) -> BankResult<Account> {
        self.ensure_primary()?;
        if incoming.id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "account id must be non-zero",
            ));
        }
        if incoming.flags.has_unknown_bits() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "account flags 0x{:x} contain undefined bits",
                    incoming.flags.bits()
                ),
            ));
        }
        if incoming.flags.has_system_reserved()
            || crate::cluster::shard::is_transit_gl_account(incoming.id)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "upsert_migrated_account cannot target IS_SYSTEM_GL, SYSTEM_TRANSIT, or MIGRATED flags",
            ));
        }
        if incoming
            .flags
            .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
            && incoming
                .flags
                .contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "mutually exclusive balance constraint flags on migrated account",
            ));
        }
        if incoming.overdraft_limit > MAX_SAFE_ACCOUNT_BALANCE
            || incoming.min_balance > MAX_SAFE_ACCOUNT_BALANCE
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "migrated account overdraft_limit / min_balance exceeds MAX_SAFE_ACCOUNT_BALANCE",
            ));
        }
        if !self.ledgers.contains_key(&incoming.ledger_id) {
            return Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("ledger {} is not registered", incoming.ledger_id),
            ));
        }
        let ts = self.next_monotonic_ts();
        let mut acct = incoming;
        acct.balances = AccountBalances::default();
        acct.updated_at_ns = ts;
        if acct.created_at_ns == 0 {
            acct.created_at_ns = ts;
        }
        if acct.flags.contains(AccountFlags::CLOSED)
            && acct.accrued_interest_nano >= crate::types::NANO_SCALE
        {
            return Err(BankError::new(
                ErrorCode::AccountHasNonZeroBalance,
                "cannot upsert CLOSED migrated account with whole accrued_interest_nano",
            ));
        }

        let mut prev_cust_id: CustomerId = 0;
        if let Some(&slot) = self.account_idx.get(&acct.id) {
            let existing = &self.accounts[slot as usize];
            if existing.flags.contains(AccountFlags::IS_SYSTEM_GL)
                || existing.flags.contains(AccountFlags::SYSTEM_TRANSIT)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    format!(
                        "cannot overwrite system GL/transit account {} via migration upsert",
                        acct.id
                    ),
                ));
            }
            if existing.ledger_id != acct.ledger_id || existing.account_type != acct.account_type {
                return Err(BankError::new(
                    ErrorCode::LedgerMismatch,
                    format!(
                        "migrated account {} ledger/type mismatch with existing slot",
                        acct.id
                    ),
                ));
            }
            if existing.flags.contains(AccountFlags::CLOSED)
                && !acct.flags.contains(AccountFlags::CLOSED)
            {
                return Err(BankError::new(
                    ErrorCode::AccountClosed,
                    format!("destination account {} is permanently CLOSED", acct.id),
                ));
            }
            if acct.flags.contains(AccountFlags::CLOSED)
                && (existing.balances.debits_pending != 0
                    || existing.balances.credits_pending != 0
                    || existing.posted_balance()? != 0)
            {
                return Err(BankError::new(
                    ErrorCode::AccountHasNonZeroBalance,
                    format!(
                        "cannot mark existing destination account {} CLOSED with non-zero balance/pending",
                        acct.id
                    ),
                ));
            }
            prev_cust_id = existing.customer_id;
            // Preserve existing cumulative zero-net posted counters on destination stub!
            acct.balances = existing.balances;
            acct.created_at_ns = existing.created_at_ns;
        }

        self.wal_encoder.clear();
        self.wal_encoder.write_account(&acct);
        self.persist_wal_record(WalRecordType::UpsertMigratedAccount, ts)?;

        if let Some(&slot) = self.account_idx.get(&acct.id) {
            self.accounts[slot as usize] = acct.clone();
        } else {
            let slot = self.accounts.len() as u32;
            self.accounts.push(acct.clone());
            self.account_idx.insert(acct.id, slot);
        }
        // Keep CIF-wide `customer_daily_debit` strictly synchronized across live, WAL replay,
        // and Snapshot restore (R3-P1-02 / S-P2-05)!
        if acct.customer_id != 0 {
            self.recompute_customer_daily_debit(acct.customer_id);
        }
        if prev_cust_id != 0 && prev_cust_id != acct.customer_id {
            self.recompute_customer_daily_debit(prev_cust_id);
        }
        Ok(acct)
    }

    fn recompute_customer_daily_debit(&mut self, cid: CustomerId) {
        if cid == 0 {
            return;
        }
        let mut best: Option<(BusinessDay, Amount)> = None;
        for a in &self.accounts {
            if a.customer_id == cid && a.daily_debit_day > 0 && a.daily_debit_used > 0 {
                match best {
                    Some((d, u)) if d == a.daily_debit_day => {
                        best = Some((d, u.saturating_add(a.daily_debit_used)));
                    }
                    Some((d, _)) if a.daily_debit_day > d => {
                        best = Some((a.daily_debit_day, a.daily_debit_used));
                    }
                    None => best = Some((a.daily_debit_day, a.daily_debit_used)),
                    _ => {}
                }
            }
        }
        if let Some(val) = best {
            self.customer_daily_debit.insert(cid, val);
        } else {
            self.customer_daily_debit.remove(&cid);
        }
    }

    fn record_abort_pending_tombstone_mem(&mut self, pending_id: TransferId) {
        if self.aborted_pending_tombstones.insert(pending_id) {
            self.aborted_pending_order.push_back(pending_id);
            let cap = self.config.evicted_idempotency_capacity.max(4_096);
            while self.aborted_pending_order.len() > cap {
                if let Some(old) = self.aborted_pending_order.pop_front() {
                    self.aborted_pending_tombstones.remove(&old);
                }
            }
        }
    }

    /// Paginated & optionally filtered account listing (avoids 16 MiB wire ceiling at scale, R2-P1-02).
    pub fn list_accounts_page(
        &self,
        offset: usize,
        limit: usize,
        bucket_filter: Option<(u16, u16)>,
        required_flags: AccountFlags,
    ) -> (Vec<Account>, bool) {
        let cap = limit.clamp(1, 4_096);
        let mut out = Vec::with_capacity(cap.min(256));
        let mut matched = 0usize;
        let mut has_more = false;
        for a in &self.accounts {
            if required_flags.bits() != 0 && !a.flags.contains(required_flags) {
                continue;
            }
            if let Some((bucket, num_buckets)) = bucket_filter
                && (num_buckets == 0
                    || crate::cluster::shard::bucket_of_account(a.id, num_buckets) != bucket)
            {
                continue;
            }
            if matched < offset {
                matched += 1;
                continue;
            }
            if out.len() < cap {
                out.push(a.clone());
            } else {
                has_more = true;
                break;
            }
        }
        (out, has_more)
    }

    /// Paginated customer listing (avoids 16 MiB wire ceiling at scale, R2-P1-02).
    pub fn list_customers_page(&self, offset: usize, limit: usize) -> (Vec<Customer>, bool) {
        let cap = limit.clamp(1, 4_096);
        if offset >= self.customers.len() {
            return (Vec::new(), false);
        }
        let end = (offset + cap).min(self.customers.len());
        let has_more = end < self.customers.len();
        (self.customers[offset..end].to_vec(), has_more)
    }

    #[inline]
    pub fn get_account(&self, id: AccountId) -> Option<&Account> {
        self.account_idx
            .get(&id)
            .map(|&slot| &self.accounts[slot as usize])
    }

    pub fn list_accounts(&self) -> &[Account] {
        &self.accounts
    }

    #[inline]
    pub fn get_transfer(&self, id: TransferId) -> Option<&Transfer> {
        self.transfer_idx
            .get(&id)
            .map(|&slot| &self.transfers[slot as usize])
    }

    /// Transparent tiered transfer lookup across BOTH hot RAM and on-disk
    /// Bloom-filtered Cold SSTables (applies `reversals` status overlay if reversed).
    pub fn lookup_transfer(&self, id: TransferId) -> BankResult<Option<Transfer>> {
        if let Some(&slot) = self.transfer_idx.get(&id) {
            return Ok(Some(self.transfers[slot as usize].clone()));
        }
        if let Some(cold) = &self.cold_store
            && let Some(mut tx) = cold.get_transfer(id)?
        {
            if self.reversals.contains_key(&id) && tx.status == TransferStatus::Posted {
                tx.status = TransferStatus::Reversed;
            }
            return Ok(Some(tx));
        }
        Ok(None)
    }

    // ========================================================================
    // Beyond-RAM Cold Tier Spilling, Compaction & WAL Segment Pruning
    // ========================================================================

    /// Spill settled historical transfers from hot RAM into an immutable
    /// Bloom-filtered Cold SSTable on disk, keeping all open `PENDING` transfers
    /// and the `retain_recent` newest settled transfers in RAM.
    ///
    /// Crash-Safe Ordering (S-02 & S-03):
    /// 1. Stage `to_cold` WITHOUT mutating `self.transfers` or hot indices.
    /// 2. Write & fsync the new Cold SSTable (+ optional Phase-1 compaction keeping old `.sst`s).
    /// 3. Swap hot RAM + rebuild indices ONLY AFTER disk I/O succeeds.
    /// 4. Atomically write & fsync the new Snapshot referencing the new SSTable(s).
    /// 5. Unlink superseded old `.sst` files ONLY AFTER Snapshot commits!
    pub fn spill_hot_transfers_to_cold(&mut self, retain_recent: usize) -> BankResult<u64> {
        if self.cold_store.is_none() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot spill to cold storage in pure in-memory mode (data_dir is None)",
            ));
        }

        let settled_count = self
            .transfers
            .iter()
            .filter(|t| t.status != TransferStatus::Pending)
            .count();
        if settled_count <= retain_recent {
            return Ok(0);
        }
        let target_spill = settled_count - retain_recent;

        // Stage cloned transfers BEFORE mutating `self.transfers` so ENOSPC/EIO
        // can NEVER leave dangling indices in RAM (S-03).
        let mut to_cold = Vec::with_capacity(target_spill);
        let mut spilled = 0usize;
        for tx in &self.transfers {
            if spilled < target_spill && tx.status != TransferStatus::Pending {
                to_cold.push(tx.clone());
                spilled += 1;
            }
        }

        // Phase 1: Durable SSTable flush + optional non-destructive compaction
        // If `begin_compact_all()` fails (e.g. ENOSPC), roll back `tid` immediately so
        // transfers are NEVER duplicated across hot RAM and ColdStore (S-P1-02)!
        let (flushed_tid, pending_compaction) = {
            let cold = self.cold_store.as_mut().unwrap();
            let tid = cold.flush_transfers(to_cold)?;
            let pending = if self.config.auto_compact_cold_tables > 0
                && cold.stats().table_count >= self.config.auto_compact_cold_tables
            {
                match cold.begin_compact_all() {
                    Ok(p) => p,
                    Err(e) => {
                        cold.rollback_flushed_table(tid);
                        return Err(e);
                    }
                }
            } else {
                None
            };
            (tid, pending)
        };

        // Phase 2: Snapshot BEFORE unlinking old compacted SSTables (S-02).
        // Save prior hot vec so if snapshot fails we roll back compaction, flushed SST, & RAM cleanly (R2-P1-05).
        let mut remaining_hot = Vec::with_capacity(self.transfers.len() - spilled);
        let mut drop_count = 0usize;
        for tx in &self.transfers {
            if drop_count < spilled && tx.status != TransferStatus::Pending {
                drop_count += 1;
            } else {
                remaining_hot.push(tx.clone());
            }
        }

        let prev_transfers = std::mem::replace(&mut self.transfers, remaining_hot);
        self.rebuild_hot_transfer_indices();

        if let Err(snap_err) = self.create_snapshot() {
            self.transfers = prev_transfers;
            self.rebuild_hot_transfer_indices();
            if let Some(cold) = self.cold_store.as_mut() {
                if let Some(pending) = pending_compaction {
                    cold.rollback_compact_all(pending);
                }
                // CRITICAL (R2-P1-05): Also remove & unlink the newly flushed SSTable!
                cold.rollback_flushed_table(flushed_tid);
            }
            return Err(snap_err);
        }

        // Phase 3: Snapshot is durable — now safely unlink superseded compacted SSTables!
        if let Some(pending) = pending_compaction
            && let Some(cold) = self.cold_store.as_mut()
        {
            cold.commit_compact_all(pending)?;
        }
        self.transfers.shrink_to_fit();
        Ok(spilled as u64)
    }

    /// Compact all Cold SSTables into ONE sorted SSTable via two-phase streaming
    /// k-way merge, unlinking old `.sst` files ONLY AFTER the new Snapshot commits (S-02).
    pub fn compact_cold_tables(&mut self) -> BankResult<Option<u64>> {
        let pending = {
            let cold = self.cold_store.as_mut().ok_or_else(|| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    "cold storage requires durable mode (data_dir must be set)",
                )
            })?;
            cold.begin_compact_all()?
        };
        let Some(pending) = pending else {
            return Ok(None);
        };
        let new_tid = pending.new_table_id;
        if let Err(err) = self.create_snapshot() {
            if let Some(cold) = self.cold_store.as_mut() {
                cold.rollback_compact_all(pending);
            }
            return Err(err);
        }
        if let Some(cold) = self.cold_store.as_mut() {
            cold.commit_compact_all(pending)?;
        }
        Ok(Some(new_tid))
    }

    /// Safely prune closed WAL segments strictly older than the safe checkpoint LSN.
    ///
    /// - In `RetentionMode::ColdSstable`: safe LSN = `last_snapshot_lsn`.
    /// - In `RetentionMode::HybridExternalCdc`: safe LSN = `min(last_snapshot_lsn, cdc_acked_lsn)`
    ///   so NO WAL segment is ever deleted before PostgreSQL/CDC has durably committed it!
    pub fn prune_wal(&mut self) -> BankResult<usize> {
        let wal = self.wal.as_mut().ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                "WAL pruning requires durable mode (data_dir must be set)",
            )
        })?;
        let mut safe_lsn = match self.config.retention_mode {
            RetentionMode::ColdSstable => self.last_snapshot_lsn,
            RetentionMode::HybridExternalCdc { .. } => {
                self.last_snapshot_lsn.min(self.cdc_acked_lsn)
            }
        };
        // Never prune WAL segments still needed by active lagging Follower replicas (D-10).
        if let Some(min_follower) = self.repl_hub.min_replica_acked_lsn() {
            safe_lsn = safe_lsn.min(min_follower);
        }
        wal.prune_segments_before(safe_lsn)
    }

    /// Record durable checkpoint acknowledgement from an external CDC sink (e.g. PostgreSQL).
    /// In `HybridExternalCdc` mode, immediately checks whether hot RAM can evict settled
    /// transfers `<= cdc_acked_lsn` and returns the number of evicted hot transfers.
    pub fn ack_cdc_lsn(&mut self, acked_lsn: Lsn) -> BankResult<u64> {
        if acked_lsn > self.cdc_acked_lsn {
            self.cdc_acked_lsn = acked_lsn.min(self.last_lsn);
        }
        if let RetentionMode::HybridExternalCdc { retain_recent } = self.config.retention_mode
            && self.config.max_hot_transfers > 0
            && self.transfers.len() > self.config.max_hot_transfers
        {
            return self.evict_hot_transfers_hybrid(retain_recent);
        }
        Ok(0)
    }

    fn record_evicted_idempotency(&mut self, tx: &Transfer) {
        let cap = self.config.evicted_idempotency_capacity;
        if cap == 0 {
            return;
        }
        let entry = EvictedTransferEntry {
            id: tx.id,
            input_fingerprint: tx.canonical_fingerprint(),
            settled_amount: tx.amount,
            status: tx.status,
            lsn: tx.lsn,
            timestamp_ns: tx.timestamp_ns,
        };
        if self.evicted_idempotency.insert(tx.id, entry).is_none() {
            self.evicted_idempotency_order.push_back(tx.id);
            while self.evicted_idempotency_order.len() > cap {
                if let Some(old_id) = self.evicted_idempotency_order.pop_front() {
                    self.evicted_idempotency.remove(&old_id);
                }
            }
        }
    }

    /// Evict settled transfers from hot RAM that have ALREADY been durably projected
    /// to PostgreSQL (`tx.lsn <= self.cdc_acked_lsn`), retaining open `PENDING` holds,
    /// the `retain_recent` newest settled transfers in RAM, AND compact fingerprints
    /// in `evicted_idempotency` so retries can never double-spend (F-02).
    ///
    /// Decoupled from per-eviction full snapshots to eliminate stop-the-world stalls
    /// and disk burn (A-02).
    pub fn evict_hot_transfers_hybrid(&mut self, retain_recent: usize) -> BankResult<u64> {
        if self.cdc_acked_lsn == 0 {
            return Ok(0);
        }
        let settled_count = self
            .transfers
            .iter()
            .filter(|t| t.status != TransferStatus::Pending)
            .count();
        if settled_count <= retain_recent {
            return Ok(0);
        }
        let max_evict = settled_count - retain_recent;
        let acked = self.cdc_acked_lsn;

        let mut remaining_hot = Vec::with_capacity(self.transfers.len());
        let mut evicted_txs = Vec::with_capacity(max_evict);
        let mut evicted = 0u64;
        let mut max_evicted_lsn = self.evicted_through_lsn;

        for tx in self.transfers.drain(..) {
            if (evicted as usize) < max_evict
                && tx.status != TransferStatus::Pending
                && tx.lsn <= acked
            {
                max_evicted_lsn = max_evicted_lsn.max(tx.lsn);
                evicted_txs.push(tx);
                evicted += 1;
            } else {
                remaining_hot.push(tx);
            }
        }

        self.transfers = remaining_hot;
        if evicted > 0 {
            for tx in &evicted_txs {
                self.record_evicted_idempotency(tx);
            }
            self.transfers.shrink_to_fit();
            self.rebuild_hot_transfer_indices();
            self.evicted_through_lsn = max_evicted_lsn;
            self.evicted_transfer_count += evicted;
            self.hybrid_evictions_since_snapshot += 1;

            let every = self.config.hybrid_snapshot_every_evictions;
            if self.config.data_dir.is_some()
                && every > 0
                && self.hybrid_evictions_since_snapshot >= every
            {
                self.hybrid_evictions_since_snapshot = 0;
                let _ = self.create_snapshot()?;
            }
        }
        Ok(evicted)
    }

    /// Return hot transfers touching `account_id` strictly AFTER `after_lsn`,
    /// ordered chronologically by `(timestamp_ns, lsn, id)` for exact zero-gap,
    /// zero-duplicate RYOW statement merging with PostgreSQL (`lsn <= cdc_checkpoint`).
    pub fn get_hot_transfers_after_lsn(
        &self,
        account_id: AccountId,
        after_lsn: Lsn,
    ) -> BankResult<Vec<Transfer>> {
        if !self.account_idx.contains_key(&account_id) {
            return Err(BankError::new(
                ErrorCode::AccountNotFound,
                format!("account {account_id} not found"),
            ));
        }
        // CRITICAL (F-02): Refuse to return a silent gap if caller's PostgreSQL
        // checkpoint is strictly behind already-evicted LSNs!
        if self.evicted_through_lsn > 0 && after_lsn < self.evicted_through_lsn {
            return Err(BankError::new(
                ErrorCode::EvictedDataUnavailable,
                format!(
                    "requested after_lsn {after_lsn} < evicted_through_lsn {}; PostgreSQL checkpoint must advance to >= {}",
                    self.evicted_through_lsn, self.evicted_through_lsn
                ),
            ));
        }
        let mut out = Vec::new();
        if self.config.index_statements {
            if let Some(slots) = self.account_transfers.get(&account_id) {
                for &s in slots {
                    let tx = &self.transfers[s as usize];
                    if tx.lsn > after_lsn {
                        out.push(tx.clone());
                    }
                }
            }
        } else {
            for tx in &self.transfers {
                if tx.lsn > after_lsn
                    && (tx.debit_account_id == account_id || tx.credit_account_id == account_id)
                {
                    out.push(tx.clone());
                }
            }
        }
        out.sort_unstable_by_key(|t| (t.timestamp_ns, t.lsn, t.id));
        Ok(out)
    }

    fn maybe_auto_spill_cold(&mut self) -> BankResult<()> {
        if self.config.max_hot_transfers == 0
            || self.transfers.len() <= self.config.max_hot_transfers
        {
            return Ok(());
        }
        match self.config.retention_mode {
            RetentionMode::ColdSstable => {
                if self.cold_store.is_some() {
                    let retain = self.config.max_hot_transfers / 4;
                    let _ = self.spill_hot_transfers_to_cold(retain)?;
                }
            }
            RetentionMode::HybridExternalCdc { retain_recent } => {
                if self.cdc_acked_lsn > 0 {
                    let _ = self.evict_hot_transfers_hybrid(retain_recent)?;
                }
            }
        }
        Ok(())
    }

    fn rebuild_hot_transfer_indices(&mut self) {
        self.transfer_idx = FastMap::with_capacity(self.transfers.len().max(64));
        self.pending_transfers.clear();
        self.pending_transfers.shrink_if_sparse(256);
        self.account_transfers.clear();
        self.account_transfers
            .shrink_if_sparse(self.accounts.len().max(64));

        for (i, tx) in self.transfers.iter().enumerate() {
            let slot = i as u32;
            self.transfer_idx.insert(tx.id, slot);
            if tx.status == TransferStatus::Pending {
                self.pending_transfers.insert(tx.id, slot);
            }
            if self.config.index_statements {
                if let Some(list) = self.account_transfers.get_mut(&tx.debit_account_id) {
                    list.push(slot);
                } else {
                    self.account_transfers
                        .insert(tx.debit_account_id, vec![slot]);
                }
                if let Some(list) = self.account_transfers.get_mut(&tx.credit_account_id) {
                    list.push(slot);
                } else {
                    self.account_transfers
                        .insert(tx.credit_account_id, vec![slot]);
                }
            }
        }
    }

    // ========================================================================
    // High-Performance Batch Transfer Execution (Single, Two-Phase, Linked, Reversal)
    // ========================================================================

    /// Execute an external client batch of up to [`MAX_TRANSFER_BATCH_SIZE`] transfers.
    /// Rejects reserved system codes (`FEE`, `INTEREST_*`, `MAINTENANCE_FEE`),
    /// `BYPASS_MIN_BALANCE`, and direct access to `SYSTEM_TRANSIT` clearing accounts.
    pub fn submit_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.submit_transfers_with_origin(inputs, ExecutionOrigin::Client)
    }

    /// Execute a client-initiated cross-shard 2PC transfer batch (allows `SYSTEM_TRANSIT`
    /// clearing while still enforcing active customer, KYC daily limits, and `max_single_debit`).
    pub fn submit_cross_shard_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.submit_transfers_with_origin(inputs, ExecutionOrigin::ClientCrossShard)
    }

    /// Execute a privileged internal/system transfer batch (e.g., 2PC Phase-2 settlement,
    /// shard migration, account closure payouts, bank adjustments).
    pub fn submit_system_transfers(
        &mut self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.submit_transfers_with_origin(inputs, ExecutionOrigin::System)
    }

    pub fn submit_transfers_with_origin(
        &mut self,
        inputs: &[TransferInput],
        origin: ExecutionOrigin,
    ) -> BankResult<Vec<TransferOutcome>> {
        let origins = vec![origin; inputs.len()];
        self.submit_transfers_with_per_leg_origin(inputs, &origins)
    }

    fn submit_transfers_with_per_leg_origin(
        &mut self,
        inputs: &[TransferInput],
        origins: &[ExecutionOrigin],
    ) -> BankResult<Vec<TransferOutcome>> {
        self.ensure_primary()?;
        if inputs.is_empty() {
            return Err(BankError::new(
                ErrorCode::BatchEmpty,
                "transfer batch must not be empty",
            ));
        }
        if inputs.len() > MAX_TRANSFER_BATCH_SIZE {
            return Err(BankError::new(
                ErrorCode::BatchTooLarge,
                format!(
                    "batch size {} exceeds MAX_TRANSFER_BATCH_SIZE ({MAX_TRANSFER_BATCH_SIZE})",
                    inputs.len()
                ),
            ));
        }

        let ts = self.next_monotonic_ts();
        let assigned_lsn = self.last_lsn + 1;
        let mut batch_undo: Vec<UndoOp> = Vec::with_capacity(inputs.len() * 3);
        let mut committed_slots: Vec<u32> = Vec::with_capacity(inputs.len());
        let mut abort_tombstones: Vec<TransferId> = Vec::new();
        let outcomes = self.execute_transfer_slice_tentative(
            inputs,
            origins,
            ts,
            assigned_lsn,
            &mut batch_undo,
            &mut committed_slots,
            &mut abort_tombstones,
        );

        if !committed_slots.is_empty() {
            // Persist all newly committed transfers in ONE WAL frame with immutable
            // creation-time statuses so same-batch [PENDING, POST/VOID_PENDING] and
            // [Posted, REVERSAL] NEVER drift in WAL replay or PostgreSQL CDC (R3-P0-02)!
            // If WAL persistence fails, unwind `batch_undo` so memory never diverges from disk!
            self.wal_encoder.clear();
            self.wal_encoder.write_u32(committed_slots.len() as u32);
            for &slot in &committed_slots {
                let creation_tx = creation_time_transfer_for_wal(&self.transfers[slot as usize]);
                self.wal_encoder.write_transfer(&creation_tx);
            }
            if let Err(io_err) = self.persist_wal_record(WalRecordType::CommitTransferBatch, ts) {
                self.rollback_undo(batch_undo);
                return Err(io_err);
            }
        }

        // Durably persist any 2PC abort tombstones (System VOID_PENDING on missing pending_id)
        // so restarts and failover Followers NEVER accept late-arriving zombie prepares (R3-P1-01).
        for pid in abort_tombstones {
            if !self.aborted_pending_tombstones.contains(&pid) {
                self.wal_encoder.clear();
                self.wal_encoder.write_u128(pid);
                self.persist_wal_record(WalRecordType::RecordAbortPendingTombstone, ts)?;
                self.record_abort_pending_tombstone_mem(pid);
            }
        }

        if !committed_slots.is_empty() {
            self.maybe_auto_spill_cold()?;
        }
        Ok(outcomes)
    }

    /// Group-commit execution across multiple independent client batches in a
    /// single `Wal::append_batch` call (ONE `write_all` + ONE `fdatasync`).
    pub(crate) fn submit_transfer_groups(
        &mut self,
        groups: &[(Vec<TransferInput>, ExecutionOrigin)],
    ) -> Vec<BankResult<Vec<TransferOutcome>>> {
        if let Err(e) = self.ensure_primary() {
            return (0..groups.len())
                .map(|_| Err(BankError::new(e.code, e.message.clone())))
                .collect();
        }
        if groups.len() == 1 {
            return vec![self.submit_transfers_with_origin(&groups[0].0, groups[0].1)];
        }

        let ts = self.next_monotonic_ts();
        let mut results: Vec<Option<BankResult<Vec<TransferOutcome>>>> =
            (0..groups.len()).map(|_| None).collect();
        let mut all_undos: Vec<UndoOp> = Vec::new();
        let mut wal_payloads: Vec<(WalRecordType, Vec<u8>)> = Vec::with_capacity(groups.len());
        let mut pending_tombstones: Vec<TransferId> = Vec::new();
        let mut next_lsn = self.last_lsn;

        for (gi, (inputs, origin)) in groups.iter().enumerate() {
            if inputs.is_empty() {
                results[gi] = Some(Err(BankError::new(
                    ErrorCode::BatchEmpty,
                    "transfer batch must not be empty",
                )));
                continue;
            }
            if inputs.len() > MAX_TRANSFER_BATCH_SIZE {
                results[gi] = Some(Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!("batch size {} exceeds limit", inputs.len()),
                )));
                continue;
            }

            let candidate_lsn = next_lsn + 1;
            let mut committed_slots = Vec::with_capacity(inputs.len());
            let tomb_mark = pending_tombstones.len();
            let origins = vec![*origin; inputs.len()];
            let outcomes = self.execute_transfer_slice_tentative(
                inputs,
                &origins,
                ts,
                candidate_lsn,
                &mut all_undos,
                &mut committed_slots,
                &mut pending_tombstones,
            );

            if !committed_slots.is_empty() {
                next_lsn = candidate_lsn;
                let mut enc = BinWriter::with_capacity(committed_slots.len() * 180 + 4);
                enc.write_u32(committed_slots.len() as u32);
                for &slot in &committed_slots {
                    let creation_tx =
                        creation_time_transfer_for_wal(&self.transfers[slot as usize]);
                    enc.write_transfer(&creation_tx);
                }
                wal_payloads.push((WalRecordType::CommitTransferBatch, enc.into_vec()));
            }
            for &pid in &pending_tombstones[tomb_mark..] {
                next_lsn += 1;
                wal_payloads.push((
                    WalRecordType::RecordAbortPendingTombstone,
                    pid.to_le_bytes().to_vec(),
                ));
            }
            results[gi] = Some(Ok(outcomes));
        }

        if !wal_payloads.is_empty() {
            let prev_lsn = self.last_lsn;
            let wal_res = if let Some(wal) = &mut self.wal {
                let entries: Vec<(WalRecordType, TimestampNs, &[u8])> = wal_payloads
                    .iter()
                    .map(|(rt, p)| (*rt, ts, p.as_slice()))
                    .collect();
                let r = wal.append_batch(&entries);
                if r.is_ok() {
                    self.last_lsn = wal.last_lsn();
                    self.head_hash = wal.head_hash();
                    self.wal_batches_committed += 1;
                    self.group_commits_merged += wal_payloads.len().saturating_sub(1) as u64;
                    let frames = wal.latest_frames_since(prev_lsn);
                    self.repl_hub.publish_frames(self.role.term(), frames);
                } else if wal.is_poisoned() {
                    self.repl_hub.mark_wal_poisoned();
                }
                r
            } else {
                self.last_lsn = next_lsn;
                self.wal_batches_committed += 1;
                self.group_commits_merged += wal_payloads.len().saturating_sub(1) as u64;
                Ok(self.last_lsn)
            };

            if let Err(err) = wal_res {
                self.rollback_undo(all_undos);
                let msg = err.message.clone();
                let code = err.code;
                return (0..groups.len())
                    .map(|_| Err(BankError::new(code, msg.clone())))
                    .collect();
            }
            for pid in pending_tombstones {
                self.record_abort_pending_tombstone_mem(pid);
            }
            // Note: WAL is already durably committed; spill_hot_transfers_to_cold stages
            // before mutating RAM so any disk-full error leaves RAM 100% consistent.
            if let Err(spill_err) = self.maybe_auto_spill_cold() {
                eprintln!("[anvil] warning: post-commit cold spill failed safely: {spill_err}");
            }
        }

        results.into_iter().map(|r| r.unwrap()).collect()
    }

    /// Execute a customer transfer automatically coupled with its Product Catalog
    /// transfer fee as a single atomic linked transfer.
    /// Principal leg runs as `ExecutionOrigin::Client`; auto-generated fee leg runs as `System`.
    pub fn submit_transfer_with_product_fee(
        &mut self,
        principal: TransferInput,
        fee_transfer_id: TransferId,
    ) -> BankResult<(Vec<TransferOutcome>, Amount)> {
        let debit_acct = self
            .get_account(principal.debit_account_id)
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("debit account {} not found", principal.debit_account_id),
                )
            })?;
        if debit_acct.product_id == 0 {
            let outcomes = self.submit_transfers(&[principal])?;
            return Ok((outcomes, 0));
        }
        let product = self
            .get_product(debit_acct.product_id)
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::ProductNotFound,
                    format!("product {} not found", debit_acct.product_id),
                )
            })?
            .clone();

        let (legs, fee) = compose_linked_transfer_with_fee(principal, fee_transfer_id, &product)?;
        let origins: Vec<ExecutionOrigin> = if legs.len() == 2 {
            vec![ExecutionOrigin::Client, ExecutionOrigin::System]
        } else {
            vec![ExecutionOrigin::Client]
        };
        let outcomes = self.submit_transfers_with_per_leg_origin(&legs, &origins)?;
        Ok((outcomes, fee))
    }

    /// Compute exact transfer fee preview for an account without mutating state.
    pub fn preview_transfer_fee(
        &self,
        debit_account_id: AccountId,
        amount: Amount,
    ) -> BankResult<Amount> {
        let acct = self.get_account(debit_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("account {debit_account_id} not found"),
            )
        })?;
        if acct.product_id == 0 {
            return Ok(0);
        }
        let product = self.get_product(acct.product_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::ProductNotFound,
                format!("product {} not found", acct.product_id),
            )
        })?;
        calculate_transfer_fee(amount, product)
    }

    /// Retail Loan Disbursement helper (bank-originated, Admin/System only, R2-P0-03):
    /// debits a customer Loan Asset account attached to an active Loan product and
    /// credits disbursement target (never `SYSTEM_TRANSIT` or `IS_SYSTEM_GL` as loan account).
    pub fn disburse_loan(
        &mut self,
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<TransferOutcome> {
        let loan_acct = self.get_account(loan_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("loan account {loan_account_id} not found"),
            )
        })?;
        if loan_acct.flags.contains(AccountFlags::IS_SYSTEM_GL)
            || loan_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
            || loan_acct.flags.contains(AccountFlags::CLOSED)
            || loan_acct.flags.contains(AccountFlags::MIGRATED)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                format!(
                    "account {loan_account_id} cannot be used as a customer loan account for disbursement"
                ),
            ));
        }
        if loan_acct.account_type != AccountType::Asset {
            return Err(BankError::new(
                ErrorCode::ProductMismatch,
                format!("account {loan_account_id} is not an ASSET loan account"),
            ));
        }
        if loan_acct.product_id == 0 {
            return Err(BankError::new(
                ErrorCode::ProductMismatch,
                format!("loan account {loan_account_id} must be bound to an active LOAN product"),
            ));
        }
        let prod = self
            .get_product(loan_acct.product_id)
            .ok_or_else(|| BankError::new(ErrorCode::ProductNotFound, "loan product not found"))?;
        if !prod.is_active() || !prod.category.is_loan_product() {
            return Err(BankError::new(
                ErrorCode::ProductMismatch,
                format!("account {loan_account_id} product is not an active LOAN product"),
            ));
        }
        let target_acct = self.get_account(target_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("target account {target_account_id} not found"),
            )
        })?;
        if target_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
            || target_acct.flags.contains(AccountFlags::CLOSED)
            || target_acct.flags.contains(AccountFlags::MIGRATED)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                format!("target account {target_account_id} cannot receive loan disbursement"),
            ));
        }
        // CRITICAL (R3-P2-03): Never disburse loans to AML-FROZEN or CLOSED customers!
        for cid in [loan_acct.customer_id, target_acct.customer_id] {
            if cid != 0 {
                let cust = self.get_customer(cid).ok_or_else(|| {
                    BankError::new(
                        ErrorCode::CustomerNotFound,
                        format!("customer {cid} not found for loan disbursement"),
                    )
                })?;
                if !cust.is_active() {
                    return Err(BankError::new(
                        ErrorCode::CustomerInactive,
                        format!("customer {cid} is not active; loan disbursement refused"),
                    ));
                }
            }
        }
        let ledger_id = loan_acct.ledger_id;
        let input = TransferInput {
            id: transfer_id,
            debit_account_id: loan_account_id,
            credit_account_id: target_account_id,
            ledger_id,
            amount,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::LOAN_DISBURSEMENT,
            flags: TransferFlags::NONE,
            memo,
        };
        // Loan disbursement is bank-originated and must not consume customer withdrawal KYC daily limits (F-10).
        Ok(self.submit_system_transfers(&[input])?.pop().unwrap())
    }

    /// Retail Loan Repayment helper: atomically debits customer's funding account
    /// and splits repayment across Loan Principal (`loan_account_id`) and Interest
    /// Income GL (`interest_gl_id`) using a Linked Transfer chain.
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
        let loan_acct = self.get_account(loan_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("loan account {loan_account_id} not found"),
            )
        })?;
        if loan_acct.account_type != AccountType::Asset
            || loan_acct.flags.contains(AccountFlags::IS_SYSTEM_GL)
            || loan_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
        {
            return Err(BankError::new(
                ErrorCode::ProductMismatch,
                format!("account {loan_account_id} is not a customer ASSET loan account"),
            ));
        }
        let ledger_id = loan_acct.ledger_id;
        let interest_gl = if loan_acct.product_id != 0 {
            let prod = self.get_product(loan_acct.product_id).ok_or_else(|| {
                BankError::new(ErrorCode::ProductNotFound, "loan product not found")
            })?;
            if !prod.category.is_loan_product() {
                return Err(BankError::new(
                    ErrorCode::ProductMismatch,
                    format!("account {loan_account_id} product is not a LOAN product"),
                ));
            }
            prod.interest_gl_account_id
        } else {
            0
        };

        let mut legs = Vec::with_capacity(2);
        if principal_amount > 0 {
            legs.push(TransferInput {
                id: principal_tx_id,
                debit_account_id: source_account_id,
                credit_account_id: loan_account_id,
                ledger_id,
                amount: principal_amount,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::LOAN_REPAYMENT_PRINCIPAL,
                flags: if interest_amount > 0 {
                    TransferFlags::LINKED
                } else {
                    TransferFlags::NONE
                },
                memo,
            });
        }
        if interest_amount > 0 {
            if interest_gl == 0 {
                return Err(BankError::new(
                    ErrorCode::AccountNotFound,
                    "loan product has no configured interest_gl_account_id",
                ));
            }
            legs.push(TransferInput {
                id: interest_tx_id,
                debit_account_id: source_account_id,
                credit_account_id: interest_gl,
                ledger_id,
                amount: interest_amount,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::LOAN_REPAYMENT_INTEREST,
                flags: TransferFlags::NONE,
                memo,
            });
        }
        if legs.is_empty() {
            return Err(BankError::new(
                ErrorCode::ZeroAmountTransfer,
                "loan repayment principal_amount + interest_amount must be > 0",
            ));
        }
        self.submit_transfers(&legs)
    }

    /// Generate a deterministic fixed-point declining-balance loan schedule.
    pub fn loan_schedule(
        &self,
        principal: Amount,
        annual_rate_ppm: RatePpm,
        term_months: u32,
    ) -> BankResult<LoanAmortizationSchedule> {
        generate_loan_schedule(principal, annual_rate_ppm, term_months)
    }

    // ========================================================================
    // Pending Expiration, Daily Interest Accrual, Capitalization, Fee Sweep, EOD
    // ========================================================================

    /// Expire all open `PENDING` holds whose `timeout_secs` elapsed at or before `as_of_ts_ns`.
    /// Chunked into `<= EOD_WAL_CHUNK_SIZE` items per WAL frame (A-01).
    pub fn expire_pending_transfers(&mut self, as_of_ts_ns: TimestampNs) -> BankResult<u64> {
        self.ensure_primary()?;
        let effective_ts = if as_of_ts_ns == 0 {
            self.next_monotonic_ts()
        } else {
            if as_of_ts_ns > self.last_timestamp_ns {
                self.last_timestamp_ns = as_of_ts_ns;
            }
            as_of_ts_ns
        };
        let mut expired_ids: Vec<TransferId> = Vec::new();
        for (&tx_id, &slot) in self.pending_transfers.iter() {
            if self.transfers[slot as usize].is_expired_at(effective_ts) {
                expired_ids.push(tx_id);
            }
        }
        expired_ids.sort_unstable();
        if expired_ids.is_empty() {
            return Ok(0);
        }

        let mut total_expired = 0u64;
        for chunk in expired_ids.chunks(EOD_WAL_CHUNK_SIZE) {
            self.wal_encoder.clear();
            self.wal_encoder.write_u64(effective_ts);
            self.wal_encoder.write_u32(chunk.len() as u32);
            for &id in chunk {
                self.wal_encoder.write_u128(id);
            }
            self.persist_wal_record(WalRecordType::ExpirePendingBatch, effective_ts)?;
            self.apply_expire_pending_ids(chunk)?;
            total_expired += chunk.len() as u64;
        }
        Ok(total_expired)
    }

    /// Accrue one day of exact fixed-point interest (in nano-minor-units) for all
    /// active accounts attached to an interest-bearing product.
    /// Chunked into `<= EOD_WAL_CHUNK_SIZE` accounts per WAL frame (A-01).
    pub fn accrue_daily_interest(&mut self, business_day: BusinessDay) -> BankResult<(u64, u128)> {
        self.ensure_primary()?;
        let mut accruals: Vec<(AccountId, u128)> = Vec::new();
        let mut total_nano: u128 = 0;

        for acct in &self.accounts {
            if acct.product_id == 0
                || acct.flags.contains(AccountFlags::CLOSED)
                || acct.flags.contains(AccountFlags::MIGRATED)
                || acct.flags.contains(AccountFlags::IS_SYSTEM_GL)
                || acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || acct.last_accrual_day >= business_day
            {
                continue;
            }
            let Some(&prod_slot) = self.product_idx.get(&acct.product_id) else {
                continue;
            };
            let prod = &self.products[prod_slot as usize];
            if prod.annual_interest_rate_ppm == 0
                || prod.interest_gl_account_id == 0
                || (!prod.category.is_deposit_product() && !prod.category.is_loan_product())
            {
                continue;
            }

            let posted = acct.posted_balance()?;
            if posted <= 0 {
                continue;
            }
            let eligible = posted as u128;
            if prod.category.is_deposit_product() && eligible < prod.min_balance_for_interest {
                continue;
            }

            let delta_nano = calculate_daily_interest_nano(
                eligible,
                prod.annual_interest_rate_ppm,
                prod.day_count,
            )?;
            if delta_nano > 0 {
                checked_add_u128(acct.accrued_interest_nano, delta_nano)?;
                total_nano = checked_add_u128(total_nano, delta_nano)?;
                accruals.push((acct.id, delta_nano));
            }
        }

        if accruals.is_empty() {
            return Ok((0, 0));
        }

        let ts = self.next_monotonic_ts();
        for chunk in accruals.chunks(EOD_WAL_CHUNK_SIZE) {
            self.wal_encoder.clear();
            self.wal_encoder.write_u32(business_day);
            self.wal_encoder.write_u32(chunk.len() as u32);
            for &(acct_id, delta_nano) in chunk {
                self.wal_encoder.write_u128(acct_id);
                self.wal_encoder.write_u128(delta_nano);
            }
            self.persist_wal_record(WalRecordType::AccrueInterestBatch, ts)?;
            self.apply_accrue_interest_batch(business_day, chunk, ts)?;
        }
        Ok((accruals.len() as u64, total_nano))
    }

    /// Capitalize all whole minor units from `accrued_interest_nano` into real
    /// double-entry ledger transfers while preserving sub-unit nano remainders.
    ///
    /// Hardened (F-04, F-07, A-01):
    /// - Full 128-bit SHA-256 system Transfer IDs + batch `seen_ids` + ColdStore check
    /// - Pre-validates freeze flags, GL ledger/status, self-transfer, and balance overflow BEFORE WAL write
    /// - Chunked into `<= EOD_WAL_CHUNK_SIZE` postings per WAL frame!
    pub fn capitalize_interest(&mut self, business_day: BusinessDay) -> BankResult<(u64, Amount)> {
        self.ensure_primary()?;
        let ts = self.next_monotonic_ts();
        let mut candidates: Vec<(AccountId, AccountId, AccountId, LedgerId, u16, Amount, u128)> =
            Vec::new();

        for acct in &self.accounts {
            if acct.product_id == 0
                || acct.flags.contains(AccountFlags::CLOSED)
                || acct.flags.contains(AccountFlags::MIGRATED)
                || acct.flags.contains(AccountFlags::FROZEN)
            {
                continue;
            }
            let (whole, rem_nano) = extract_whole_minor_units(acct.accrued_interest_nano);
            if whole == 0 {
                continue;
            }
            let Some(&prod_slot) = self.product_idx.get(&acct.product_id) else {
                continue;
            };
            let prod = &self.products[prod_slot as usize];
            if prod.interest_gl_account_id == 0 {
                continue;
            }
            let Some(&gl_slot) = self.account_idx.get(&prod.interest_gl_account_id) else {
                continue;
            };
            let gl = &self.accounts[gl_slot as usize];
            if gl.ledger_id != acct.ledger_id
                || gl.flags.contains(AccountFlags::CLOSED)
                || gl.flags.contains(AccountFlags::MIGRATED)
                || gl.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || gl.flags.contains(AccountFlags::FROZEN)
            {
                continue;
            }

            let (debit_id, credit_id, code) = if prod.category.is_deposit_product() {
                if acct.flags.contains(AccountFlags::CREDIT_FROZEN)
                    || gl.flags.contains(AccountFlags::DEBIT_FROZEN)
                {
                    continue;
                }
                (
                    prod.interest_gl_account_id,
                    acct.id,
                    transfer_code::INTEREST_CREDIT,
                )
            } else if prod.category.is_loan_product() {
                if acct.flags.contains(AccountFlags::DEBIT_FROZEN)
                    || gl.flags.contains(AccountFlags::CREDIT_FROZEN)
                {
                    continue;
                }
                (
                    acct.id,
                    prod.interest_gl_account_id,
                    transfer_code::INTEREST_DEBIT,
                )
            } else {
                continue;
            };
            if debit_id == credit_id {
                continue;
            }
            candidates.push((
                acct.id,
                debit_id,
                credit_id,
                acct.ledger_id,
                code,
                whole,
                rem_nano,
            ));
        }

        if candidates.is_empty() {
            return Ok((0, 0));
        }

        let mut total_count = 0u64;
        let mut total_amount: Amount = 0;
        let mut global_seq = 0u64;

        for chunk in candidates.chunks(EOD_WAL_CHUNK_SIZE) {
            let assigned_lsn = self.last_lsn + 1;
            let mut postings: Vec<(AccountId, u128, Transfer)> = Vec::with_capacity(chunk.len());
            let mut seen_ids: HashSet<TransferId> = HashSet::with_capacity(chunk.len());
            // Track cumulative GL balance increments within this chunk to validate BEFORE WAL write (F-07)
            let mut extra_debits: FastMap<AccountId, Amount> = FastMap::with_capacity(64);
            let mut extra_credits: FastMap<AccountId, Amount> = FastMap::with_capacity(64);

            for &(acct_id, debit_id, credit_id, ledger_id, code, whole, rem_nano) in chunk {
                global_seq += 1;
                let tx_id = make_system_transfer_id(
                    b"INT_CAP",
                    business_day,
                    assigned_lsn,
                    global_seq,
                    acct_id,
                );
                if seen_ids.contains(&tx_id)
                    || self.transfer_idx.contains_key(&tx_id)
                    || self.evicted_idempotency.contains_key(&tx_id)
                    || self
                        .cold_store
                        .as_ref()
                        .and_then(|c| c.get_transfer(tx_id).ok().flatten())
                        .is_some()
                {
                    continue;
                }

                // Validate cumulative debit & credit overflow + constraints BEFORE WAL write!
                let d_acct = self.get_account(debit_id).unwrap();
                let c_acct = self.get_account(credit_id).unwrap();
                let prev_d_extra = extra_debits.get(&debit_id).copied().unwrap_or(0);
                let prev_c_extra = extra_credits.get(&credit_id).copied().unwrap_or(0);
                let next_d_extra = checked_add_u128(prev_d_extra, whole)?;
                let next_c_extra = checked_add_u128(prev_c_extra, whole)?;
                d_acct.validate_new_debit(next_d_extra, true, false)?;
                c_acct.validate_new_credit(next_c_extra)?;
                extra_debits.insert(debit_id, next_d_extra);
                extra_credits.insert(credit_id, next_c_extra);
                seen_ids.insert(tx_id);

                let tx = Transfer {
                    id: tx_id,
                    debit_account_id: debit_id,
                    credit_account_id: credit_id,
                    ledger_id,
                    requested_amount: whole,
                    amount: whole,
                    pending_id: 0,
                    timeout_secs: 0,
                    code,
                    flags: TransferFlags::BYPASS_MIN_BALANCE,
                    status: TransferStatus::Posted,
                    lsn: assigned_lsn,
                    timestamp_ns: ts,
                    memo: FixedStr::from_str_trunc(&format!("INTEREST CAP DAY {business_day}")),
                };
                total_amount = checked_add_u128(total_amount, whole)?;
                postings.push((acct_id, rem_nano, tx));
            }

            if postings.is_empty() {
                continue;
            }

            self.wal_encoder.clear();
            self.wal_encoder.write_u32(postings.len() as u32);
            for (acct_id, rem_nano, tx) in &postings {
                self.wal_encoder.write_u128(*acct_id);
                self.wal_encoder.write_u128(*rem_nano);
                self.wal_encoder.write_transfer(tx);
            }
            self.persist_wal_record(WalRecordType::CapitalizeInterestBatch, ts)?;

            total_count += postings.len() as u64;
            self.apply_capitalize_interest_batch(postings)?;
        }

        if total_count > 0 {
            self.maybe_auto_spill_cold()?;
        }
        Ok((total_count, total_amount))
    }

    /// Sweep periodic maintenance fees for all active accounts attached to a product
    /// with `monthly_maintenance_fee > 0` (idempotent per `(account, business_day)`).
    /// Chunked into `<= EOD_WAL_CHUNK_SIZE` sweeps per WAL frame (A-01) with full
    /// pre-WAL validation (F-07) and 128-bit SHA-256 system IDs (F-04).
    pub fn collect_maintenance_fees(
        &mut self,
        business_day: BusinessDay,
    ) -> BankResult<(u64, Amount)> {
        self.ensure_primary()?;
        let ts = self.next_monotonic_ts();
        let mut candidates: Vec<(AccountId, AccountId, LedgerId, Amount, Amount)> = Vec::new();

        for acct in &self.accounts {
            if acct.product_id == 0
                || acct.flags.contains(AccountFlags::CLOSED)
                || acct.flags.contains(AccountFlags::MIGRATED)
                || acct.flags.contains(AccountFlags::FROZEN)
                || acct.flags.contains(AccountFlags::DEBIT_FROZEN)
                || acct.last_fee_day >= business_day
            {
                continue;
            }
            let Some(&prod_slot) = self.product_idx.get(&acct.product_id) else {
                continue;
            };
            let prod = &self.products[prod_slot as usize];
            if prod.monthly_maintenance_fee == 0 || prod.fee_income_gl_account_id == 0 {
                continue;
            }
            let Some(&gl_slot) = self.account_idx.get(&prod.fee_income_gl_account_id) else {
                continue;
            };
            let gl = &self.accounts[gl_slot as usize];
            if gl.ledger_id != acct.ledger_id
                || gl.id == acct.id
                || gl.flags.contains(AccountFlags::CLOSED)
                || gl.flags.contains(AccountFlags::MIGRATED)
                || gl.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || gl.flags.contains(AccountFlags::FROZEN)
                || gl.flags.contains(AccountFlags::CREDIT_FROZEN)
            {
                continue;
            }

            let max_debit = acct.max_debitable_amount(true)?;
            let fee_amt = prod.monthly_maintenance_fee.min(max_debit);
            if fee_amt == 0 {
                continue;
            }
            candidates.push((
                acct.id,
                prod.fee_income_gl_account_id,
                acct.ledger_id,
                prod.monthly_maintenance_fee,
                fee_amt,
            ));
        }

        if candidates.is_empty() {
            return Ok((0, 0));
        }

        let mut total_count = 0u64;
        let mut total_fees: Amount = 0;
        let mut global_seq = 0u64;

        for chunk in candidates.chunks(EOD_WAL_CHUNK_SIZE) {
            let assigned_lsn = self.last_lsn + 1;
            let mut sweeps: Vec<(AccountId, Transfer)> = Vec::with_capacity(chunk.len());
            let mut seen_ids: HashSet<TransferId> = HashSet::with_capacity(chunk.len());
            let mut extra_credits: FastMap<AccountId, Amount> = FastMap::with_capacity(64);

            for &(acct_id, gl_id, ledger_id, req_fee, fee_amt) in chunk {
                global_seq += 1;
                let tx_id = make_system_transfer_id(
                    b"MNT_FEE",
                    business_day,
                    assigned_lsn,
                    global_seq,
                    acct_id,
                );
                if seen_ids.contains(&tx_id)
                    || self.transfer_idx.contains_key(&tx_id)
                    || self.evicted_idempotency.contains_key(&tx_id)
                    || self
                        .cold_store
                        .as_ref()
                        .and_then(|c| c.get_transfer(tx_id).ok().flatten())
                        .is_some()
                {
                    continue;
                }

                // Pre-validate both legs BEFORE persisting WAL (F-07)
                let d_acct = self.get_account(acct_id).unwrap();
                let c_acct = self.get_account(gl_id).unwrap();
                let next_c_extra =
                    checked_add_u128(extra_credits.get(&gl_id).copied().unwrap_or(0), fee_amt)?;
                d_acct.validate_new_debit(fee_amt, true, false)?;
                c_acct.validate_new_credit(next_c_extra)?;
                extra_credits.insert(gl_id, next_c_extra);
                seen_ids.insert(tx_id);

                let tx = Transfer {
                    id: tx_id,
                    debit_account_id: acct_id,
                    credit_account_id: gl_id,
                    ledger_id,
                    requested_amount: req_fee,
                    amount: fee_amt,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::MAINTENANCE_FEE,
                    flags: TransferFlags::BALANCING_DEBIT.union(TransferFlags::BYPASS_MIN_BALANCE),
                    status: TransferStatus::Posted,
                    lsn: assigned_lsn,
                    timestamp_ns: ts,
                    memo: FixedStr::from_str_trunc(&format!("MAINT FEE DAY {business_day}")),
                };
                total_fees = checked_add_u128(total_fees, fee_amt)?;
                sweeps.push((acct_id, tx));
            }

            if sweeps.is_empty() {
                continue;
            }

            self.wal_encoder.clear();
            self.wal_encoder.write_u32(business_day);
            self.wal_encoder.write_u32(sweeps.len() as u32);
            for (acct_id, tx) in &sweeps {
                self.wal_encoder.write_u128(*acct_id);
                self.wal_encoder.write_transfer(tx);
            }
            self.persist_wal_record(WalRecordType::CollectMaintenanceFeeBatch, ts)?;

            total_count += sweeps.len() as u64;
            self.apply_maintenance_fee_batch(business_day, sweeps)?;
        }

        if total_count > 0 {
            self.maybe_auto_spill_cold()?;
        }
        Ok((total_count, total_fees))
    }

    /// Compute complete per-ledger Trial Balance & GAAP accounting equation check
    /// using exact signed 256-bit (`I256`) accumulators so large ledgers can never
    /// overflow `i128` during aggregation (F-03).
    pub fn trial_balance(&self) -> BankResult<TrialBalanceReport> {
        struct AccRow {
            ledger_id: LedgerId,
            currency: Currency,
            account_count: u64,
            total_debits_posted: Amount,
            total_credits_posted: Amount,
            total_debits_pending: Amount,
            total_credits_pending: Amount,
            assets_net: I256,
            expenses_net: I256,
            liabilities_net: I256,
            equity_net: I256,
            revenue_net: I256,
        }

        let mut per_ledger: FastMap<LedgerId, usize> =
            FastMap::with_capacity(self.ledger_order.len());
        let mut acc_rows: Vec<AccRow> = Vec::with_capacity(self.ledger_order.len());

        for &lid in &self.ledger_order {
            if let Some(&currency) = self.ledgers.get(&lid) {
                per_ledger.insert(lid, acc_rows.len());
                acc_rows.push(AccRow {
                    ledger_id: lid,
                    currency,
                    account_count: 0,
                    total_debits_posted: 0,
                    total_credits_posted: 0,
                    total_debits_pending: 0,
                    total_credits_pending: 0,
                    assets_net: I256::ZERO,
                    expenses_net: I256::ZERO,
                    liabilities_net: I256::ZERO,
                    equity_net: I256::ZERO,
                    revenue_net: I256::ZERO,
                });
            }
        }

        for acct in &self.accounts {
            let Some(&idx) = per_ledger.get(&acct.ledger_id) else {
                continue;
            };
            let row = &mut acc_rows[idx];
            row.account_count += 1;
            row.total_debits_posted =
                checked_add_u128(row.total_debits_posted, acct.balances.debits_posted)?;
            row.total_credits_posted =
                checked_add_u128(row.total_credits_posted, acct.balances.credits_posted)?;
            row.total_debits_pending =
                checked_add_u128(row.total_debits_pending, acct.balances.debits_pending)?;
            row.total_credits_pending =
                checked_add_u128(row.total_credits_pending, acct.balances.credits_pending)?;

            let net = acct.posted_balance()?;
            match acct.account_type {
                AccountType::Asset => row.assets_net = row.assets_net.checked_add_i128(net)?,
                AccountType::Expense => {
                    row.expenses_net = row.expenses_net.checked_add_i128(net)?
                }
                AccountType::Liability => {
                    row.liabilities_net = row.liabilities_net.checked_add_i128(net)?
                }
                AccountType::Equity => row.equity_net = row.equity_net.checked_add_i128(net)?,
                AccountType::Revenue => row.revenue_net = row.revenue_net.checked_add_i128(net)?,
            }
        }

        let mut all_balanced = true;
        let mut rows = Vec::with_capacity(acc_rows.len());
        for a in acc_rows {
            let lhs = a.assets_net.checked_add(a.expenses_net)?;
            let rhs = a
                .liabilities_net
                .checked_add(a.equity_net)?
                .checked_add(a.revenue_net)?;
            let balanced = a.total_debits_posted == a.total_credits_posted
                && a.total_debits_pending == a.total_credits_pending
                && lhs == rhs;
            if !balanced {
                all_balanced = false;
            }
            rows.push(LedgerTrialBalance {
                ledger_id: a.ledger_id,
                currency: a.currency,
                account_count: a.account_count,
                total_debits_posted: a.total_debits_posted,
                total_credits_posted: a.total_credits_posted,
                total_debits_pending: a.total_debits_pending,
                total_credits_pending: a.total_credits_pending,
                assets_net: a.assets_net.to_i128_checked()?,
                expenses_net: a.expenses_net.to_i128_checked()?,
                liabilities_net: a.liabilities_net.to_i128_checked()?,
                equity_net: a.equity_net.to_i128_checked()?,
                revenue_net: a.revenue_net.to_i128_checked()?,
            });
        }

        Ok(TrialBalanceReport {
            as_of_lsn: self.last_lsn,
            generated_at_ns: now_ns(),
            ledgers: rows,
            all_balanced,
        })
    }

    /// Execute the full End-of-Day (EOD) banking batch pipeline.
    pub fn run_eod(&mut self, opts: EodOptions) -> BankResult<EodReport> {
        let expired_pending_count = if opts.expire_pending_holds {
            self.expire_pending_transfers(opts.as_of_ts_ns)?
        } else {
            0
        };

        let (accrued_accounts_count, total_accrued_nano) = if opts.accrue_interest {
            self.accrue_daily_interest(opts.business_day)?
        } else {
            (0, 0)
        };

        let (capitalized_transfers_count, total_capitalized_amount) = if opts.capitalize_interest {
            self.capitalize_interest(opts.business_day)?
        } else {
            (0, 0)
        };

        let (maintenance_fees_count, total_maintenance_fees) = if opts.collect_maintenance_fees {
            self.collect_maintenance_fees(opts.business_day)?
        } else {
            (0, 0)
        };

        let trial_balance = self.trial_balance()?;
        if !trial_balance.all_balanced {
            return Err(BankError::new(
                ErrorCode::TrialBalanceImbalance,
                format!(
                    "EOD trial balance failed on business day {}",
                    opts.business_day
                ),
            ));
        }

        let snapshot_lsn = if opts.create_snapshot && self.config.data_dir.is_some() {
            let _ = self.create_snapshot()?;
            Some(self.last_lsn)
        } else {
            None
        };

        Ok(EodReport {
            business_day: opts.business_day,
            expired_pending_count,
            accrued_accounts_count,
            total_accrued_nano,
            capitalized_transfers_count,
            total_capitalized_amount,
            maintenance_fees_count,
            total_maintenance_fees,
            trial_balance,
            snapshot_lsn,
        })
    }

    /// Generate a cryptographically sealed [`AccountStatement`] for `account_id`,
    /// seamlessly merging on-disk Cold SSTable history with hot RAM transfers.
    ///
    /// CRITICAL (F-02): Refuses to emit fabricated partial statements in Hybrid CDC
    /// mode once transfers have been evicted from hot RAM!
    pub fn get_statement(
        &self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        if self.evicted_transfer_count > 0 {
            return Err(BankError::new(
                ErrorCode::EvictedDataUnavailable,
                format!(
                    "cannot generate complete local statement: {} historical transfers evicted through LSN {} in HybridExternalCdc mode; use Hybrid RYOW statement merger with PostgreSQL",
                    self.evicted_transfer_count, self.evicted_through_lsn
                ),
            ));
        }
        let account = self.get_account(account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::AccountNotFound,
                format!("account {account_id} not found"),
            )
        })?;
        let currency = self.get_ledger(account.ledger_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidCurrency,
                format!("ledger {} not found", account.ledger_id),
            )
        })?;

        // Fast path when no cold tables exist: zero-copy slice references straight from RAM
        let has_cold = self
            .cold_store
            .as_ref()
            .map(|c| c.stats().table_count > 0)
            .unwrap_or(false);

        if !has_cold {
            let txs: Vec<&Transfer> = if self.config.index_statements {
                self.account_transfers
                    .get(&account_id)
                    .map(|slots| slots.iter().map(|&s| &self.transfers[s as usize]).collect())
                    .unwrap_or_default()
            } else {
                self.transfers
                    .iter()
                    .filter(|t| {
                        t.debit_account_id == account_id || t.credit_account_id == account_id
                    })
                    .collect()
            };
            return build_account_statement(account, currency, &txs, from_ts_ns, to_ts_ns);
        }

        // Merged Cold SSTables + Hot RAM chronological statement (0..=to_ts_ns for exact opening_balance)
        let mut owned = self
            .cold_store
            .as_ref()
            .unwrap()
            .query_account_transfers(account_id, 0, to_ts_ns)?;

        if self.config.index_statements {
            if let Some(slots) = self.account_transfers.get(&account_id) {
                for &s in slots {
                    owned.push(self.transfers[s as usize].clone());
                }
            }
        } else {
            for t in &self.transfers {
                if t.debit_account_id == account_id || t.credit_account_id == account_id {
                    owned.push(t.clone());
                }
            }
        }
        owned.sort_unstable_by_key(|t| (t.timestamp_ns, t.lsn, t.id));
        let refs: Vec<&Transfer> = owned.iter().collect();
        build_account_statement(account, currency, &refs, from_ts_ns, to_ts_ns)
    }

    /// Persist an atomic, CRC32C + SHA-256 verified binary snapshot of the bank state,
    /// automatically pruning superseded `snap-*.bin` files to prevent unbounded disk burn (A-02).
    pub fn create_snapshot(&mut self) -> BankResult<PathBuf> {
        let dir = self.config.data_dir.clone().ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                "cannot create snapshot in pure in-memory mode (data_dir is None)",
            )
        })?;
        if let Some(wal) = &mut self.wal
            && let Err(e) = wal.sync_all()
        {
            if wal.is_poisoned() {
                self.repl_hub.mark_wal_poisoned();
            }
            return Err(e);
        }

        let cold_table_ids = self
            .cold_store
            .as_ref()
            .map(|c| c.table_ids())
            .unwrap_or_default();

        let evicted_idempotency: Vec<EvictedTransferEntry> = self
            .evicted_idempotency_order
            .iter()
            .filter_map(|id| self.evicted_idempotency.get(id).copied())
            .collect();

        let snap = StateSnapshot {
            lsn: self.last_lsn,
            chain_hash: self.head_hash,
            timestamp_ns: self.next_monotonic_ts(),
            ledgers: self.list_ledgers(),
            customers: self.customers.clone(),
            products: self.products.clone(),
            accounts: self.accounts.clone(),
            transfers: self.transfers.clone(),
            reversals: self.reversals.iter().map(|(&k, &v)| (k, v)).collect(),
            cold_table_ids,
            evicted_through_lsn: self.evicted_through_lsn,
            evicted_transfer_count: self.evicted_transfer_count,
            cdc_acked_lsn: self.cdc_acked_lsn,
            evicted_idempotency,
            aborted_pending_tombstones: self.aborted_pending_order.iter().copied().collect(),
        };
        let path = write_snapshot(&dir, &snap)?;
        self.last_snapshot_lsn = self.last_lsn;
        self.snapshots_created += 1;
        if self.config.snapshot_keep_last > 0 {
            let _ = prune_old_snapshots(&dir, self.config.snapshot_keep_last);
        }
        Ok(path)
    }

    /// Deep mathematical reconciliation verifying EVERY invariant across BOTH hot RAM
    /// and on-disk Cold SSTables:
    /// 1. Full per-ledger Trial Balance (`Debits == Credits`, `PendingDebits == PendingCredits`,
    ///    `Assets + Expenses == Liabilities + Equity + Revenue`)
    /// 2. Recomputes every account's posted & pending balances directly from all Cold SSTable
    ///    + Hot transfers and verifies exact bit-for-bit equality against `AccountBalances`!
    pub fn verify_integrity(&self) -> BankResult<IntegrityReport> {
        let trial_balance = self.trial_balance()?;

        let mut recomputed: FastMap<AccountId, AccountBalances> =
            FastMap::with_capacity(self.accounts.len());
        for acct in &self.accounts {
            recomputed.insert(acct.id, AccountBalances::default());
        }

        let mut open_pending_seen: u64 = 0;
        let mut total_transfers_checked: u64 = 0;

        let mut accumulate = |tx: &Transfer| -> BankResult<()> {
            total_transfers_checked += 1;
            match tx.status {
                TransferStatus::Posted | TransferStatus::Reversed => {
                    if let Some(d) = recomputed.get_mut(&tx.debit_account_id) {
                        d.debits_posted = checked_add_u128(d.debits_posted, tx.amount)?;
                    }
                    if let Some(c) = recomputed.get_mut(&tx.credit_account_id) {
                        c.credits_posted = checked_add_u128(c.credits_posted, tx.amount)?;
                    }
                }
                TransferStatus::Pending => {
                    open_pending_seen += 1;
                    if let Some(d) = recomputed.get_mut(&tx.debit_account_id) {
                        d.debits_pending = checked_add_u128(d.debits_pending, tx.amount)?;
                    }
                    if let Some(c) = recomputed.get_mut(&tx.credit_account_id) {
                        c.credits_pending = checked_add_u128(c.credits_pending, tx.amount)?;
                    }
                }
                TransferStatus::PendingPosted
                | TransferStatus::PendingVoided
                | TransferStatus::VoidRecord => {}
            }
            Ok(())
        };

        if let Some(cold) = &self.cold_store {
            cold.stream_all_transfers(|tx| accumulate(&tx))?;
        }
        for tx in &self.transfers {
            accumulate(tx)?;
        }

        let mut journal_reconciled = true;
        for acct in &self.accounts {
            if let Some(&calc) = recomputed.get(&acct.id) {
                if self.evicted_transfer_count == 0 {
                    if calc != acct.balances {
                        journal_reconciled = false;
                        break;
                    }
                } else {
                    // In Hybrid CDC mode, evicted historical transfers reside in PostgreSQL;
                    // verify open PENDING balances reconcile bit-for-bit locally!
                    if calc.debits_pending != acct.balances.debits_pending
                        || calc.credits_pending != acct.balances.credits_pending
                    {
                        journal_reconciled = false;
                        break;
                    }
                }
            }
        }
        let pending_reconciled = open_pending_seen == self.pending_transfers.len() as u64;
        let ok = trial_balance.all_balanced && journal_reconciled && pending_reconciled;

        Ok(IntegrityReport {
            trial_balance,
            journal_reconciled,
            pending_reconciled,
            total_accounts_checked: self.accounts.len() as u64,
            total_transfers_checked: total_transfers_checked + self.evicted_transfer_count,
            ok,
        })
    }

    // ========================================================================
    // Internal State Transition & Rollback Mechanics
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn execute_transfer_slice_tentative(
        &mut self,
        inputs: &[TransferInput],
        origins: &[ExecutionOrigin],
        ts: TimestampNs,
        assigned_lsn: Lsn,
        batch_undo: &mut Vec<UndoOp>,
        committed_slots: &mut Vec<u32>,
        abort_tombstones: &mut Vec<TransferId>,
    ) -> Vec<TransferOutcome> {
        let mut outcomes: Vec<TransferOutcome> = Vec::with_capacity(inputs.len());
        let mut i = 0usize;

        while i < inputs.len() {
            // Identify contiguous linked chain `[chain_start..=chain_end]`.
            let chain_start = i;
            while i < inputs.len() && inputs[i].flags.contains(TransferFlags::LINKED) {
                i += 1;
            }
            if i >= inputs.len() {
                // Unclosed trailing LINKED chain!
                for inp in &inputs[chain_start..] {
                    outcomes.push(TransferOutcome::Rejected {
                        id: inp.id,
                        code: ErrorCode::UnclosedLinkedChain,
                        message: "trailing transfer has LINKED flag set with no following leg"
                            .to_string(),
                    });
                }
                break;
            }
            let chain_end = i;
            i += 1;

            if chain_start == chain_end {
                // Fast path: unlinked single transfer
                let undo_mark = batch_undo.len();
                let committed_mark = committed_slots.len();
                let inp = &inputs[chain_start];
                let orig = origins[chain_start];
                match self.apply_single_transfer_tentative(
                    inp,
                    orig,
                    ts,
                    assigned_lsn,
                    abort_tombstones.as_slice(),
                    batch_undo,
                    committed_slots,
                ) {
                    Ok(outcome) => outcomes.push(outcome),
                    Err(err) => {
                        let tail = batch_undo.split_off(undo_mark);
                        self.rollback_undo(tail);
                        committed_slots.truncate(committed_mark);
                        // Record durable 2PC abort tombstone if a System VOID_PENDING arrives
                        // before a delayed PENDING prepare (R3-P1-01, EN-P1-01).
                        if orig == ExecutionOrigin::System
                            && inp.flags.contains(TransferFlags::VOID_PENDING)
                            && inp.pending_id != 0
                            && err.code == ErrorCode::TransferNotFound
                            && !self.aborted_pending_tombstones.contains(&inp.pending_id)
                            && !abort_tombstones.contains(&inp.pending_id)
                        {
                            abort_tombstones.push(inp.pending_id);
                        }
                        outcomes.push(TransferOutcome::Rejected {
                            id: inp.id,
                            code: err.code,
                            message: err.message,
                        });
                    }
                }
            } else {
                // Atomic linked chain `[chain_start..=chain_end]`
                let undo_mark = batch_undo.len();
                let committed_mark = committed_slots.len();
                let mut chain_outcomes = Vec::with_capacity(chain_end - chain_start + 1);
                let mut chain_staged_ids: Vec<TransferId> =
                    Vec::with_capacity(chain_end - chain_start + 1);
                let mut failed_at: Option<(usize, BankError)> = None;

                for (offset, inp) in inputs[chain_start..=chain_end].iter().enumerate() {
                    // CRITICAL (R3-P1-03): Reject duplicate TransferId staged inside the same
                    // LINKED chain immediately so rollback never emits bogus IdempotentExists!
                    if chain_staged_ids.contains(&inp.id) {
                        failed_at = Some((
                            offset,
                            BankError::new(
                                ErrorCode::IdempotencyConflict,
                                format!(
                                    "duplicate transfer id {} inside the same LINKED chain",
                                    inp.id
                                ),
                            ),
                        ));
                        break;
                    }
                    let pre_slots = committed_slots.len();
                    match self.apply_single_transfer_tentative(
                        inp,
                        origins[chain_start + offset],
                        ts,
                        assigned_lsn,
                        abort_tombstones.as_slice(),
                        batch_undo,
                        committed_slots,
                    ) {
                        Ok(outcome) => {
                            if committed_slots.len() > pre_slots {
                                chain_staged_ids.push(inp.id);
                            }
                            chain_outcomes.push(outcome);
                        }
                        Err(err) => {
                            failed_at = Some((offset, err));
                            break;
                        }
                    }
                }

                // CRITICAL (R2-P0-05): Enforce all-or-nothing idempotency across LINKED chains!
                // Mixing newly Committed legs with prior IdempotentExists legs (or IdempotentExists
                // legs from different LSNs) allows $0-fee & loan-interest evasion by reusing old IDs!
                if failed_at.is_none() {
                    let mut saw_committed = false;
                    let mut idemp_lsn: Option<Lsn> = None;
                    for (offset, out) in chain_outcomes.iter().enumerate() {
                        match out {
                            TransferOutcome::Committed { .. } => {
                                saw_committed = true;
                                if idemp_lsn.is_some() {
                                    failed_at = Some((
                                        offset,
                                        BankError::new(
                                            ErrorCode::IdempotencyConflict,
                                            "LINKED chain mixes new transfers with previously committed idempotent legs",
                                        ),
                                    ));
                                    break;
                                }
                            }
                            TransferOutcome::IdempotentExists { lsn, .. } => {
                                if saw_committed {
                                    failed_at = Some((
                                        offset,
                                        BankError::new(
                                            ErrorCode::IdempotencyConflict,
                                            "LINKED chain mixes new transfers with previously committed idempotent legs",
                                        ),
                                    ));
                                    break;
                                }
                                if let Some(prev_lsn) = idemp_lsn {
                                    if prev_lsn != *lsn {
                                        failed_at = Some((
                                            offset,
                                            BankError::new(
                                                ErrorCode::IdempotencyConflict,
                                                "LINKED chain idempotent legs belong to different prior commits",
                                            ),
                                        ));
                                        break;
                                    }
                                } else {
                                    idemp_lsn = Some(*lsn);
                                }
                            }
                            TransferOutcome::Rejected { .. } => {}
                        }
                    }
                }

                if let Some((fail_offset, err)) = failed_at {
                    // Roll back all newly staged legs in O(k)!
                    let tail = batch_undo.split_off(undo_mark);
                    self.rollback_undo(tail);
                    committed_slots.truncate(committed_mark);

                    for (offset, inp) in inputs[chain_start..=chain_end].iter().enumerate() {
                        if offset == fail_offset {
                            outcomes.push(TransferOutcome::Rejected {
                                id: inp.id,
                                code: err.code,
                                message: err.message.clone(),
                            });
                        } else if !chain_staged_ids.contains(&inp.id)
                            && let Some(prev @ TransferOutcome::IdempotentExists { .. }) =
                                chain_outcomes.get(offset)
                        {
                            // Never falsely report a pre-existing settled idempotent leg as rolled back (F-10),
                            // while never emitting bogus IdempotentExists for legs staged in this rolled-back chain (R3-P1-03).
                            outcomes.push(prev.clone());
                        } else {
                            outcomes.push(TransferOutcome::Rejected {
                                id: inp.id,
                                code: ErrorCode::LinkedTransferFailed,
                                message: format!(
                                    "rolled back because linked leg {} failed: {}",
                                    inputs[chain_start + fail_offset].id,
                                    err.message
                                ),
                            });
                        }
                    }
                } else {
                    // CRITICAL (R3-P1-04): Stamp `LINKED_MEMBER` onto EVERY newly committed leg
                    // of a multi-leg chain (including the tail leg!) so standalone client reversals
                    // of the tail leg are also blocked!
                    for &slot in &committed_slots[committed_mark..] {
                        self.transfers[slot as usize].flags = self.transfers[slot as usize]
                            .flags
                            .union(TransferFlags::LINKED_MEMBER);
                    }
                    outcomes.extend(chain_outcomes);
                }
            }
        }

        outcomes
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_single_transfer_tentative(
        &mut self,
        input: &TransferInput,
        origin: ExecutionOrigin,
        ts: TimestampNs,
        assigned_lsn: Lsn,
        staged_tombstones: &[TransferId],
        undo: &mut Vec<UndoOp>,
        committed_slots: &mut Vec<u32>,
    ) -> BankResult<TransferOutcome> {
        input.validate_shape()?;

        // Strict idempotency check across hot RAM -> Cold SSTables -> Hybrid evicted index (F-02)
        if let Some(&slot) = self.transfer_idx.get(&input.id) {
            let existing = &self.transfers[slot as usize];
            if existing.matches_input(input) {
                return Ok(TransferOutcome::IdempotentExists {
                    id: existing.id,
                    lsn: existing.lsn,
                    amount: existing.amount,
                    status: existing.status,
                });
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "transfer id {} already exists with different parameters",
                    input.id
                ),
            ));
        }
        if let Some(cold) = &self.cold_store
            && let Some(existing) = cold.get_transfer(input.id)?
        {
            if existing.matches_input(input) {
                let effective_status = if self.reversals.contains_key(&existing.id)
                    && existing.status == TransferStatus::Posted
                {
                    TransferStatus::Reversed
                } else {
                    existing.status
                };
                return Ok(TransferOutcome::IdempotentExists {
                    id: existing.id,
                    lsn: existing.lsn,
                    amount: existing.amount,
                    status: effective_status,
                });
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "transfer id {} already exists in cold archive with different parameters",
                    input.id
                ),
            ));
        }
        if let Some(&evicted) = self.evicted_idempotency.get(&input.id) {
            if input.canonical_fingerprint() == evicted.input_fingerprint {
                let effective_status = if self.reversals.contains_key(&evicted.id)
                    && evicted.status == TransferStatus::Posted
                {
                    TransferStatus::Reversed
                } else {
                    evicted.status
                };
                return Ok(TransferOutcome::IdempotentExists {
                    id: evicted.id,
                    lsn: evicted.lsn,
                    amount: if evicted.settled_amount > 0 {
                        evicted.settled_amount
                    } else {
                        input.amount
                    },
                    status: effective_status,
                });
            }
            return Err(BankError::new(
                ErrorCode::IdempotencyConflict,
                format!(
                    "transfer id {} already exists in evicted Hybrid CDC archive with different parameters",
                    input.id
                ),
            ));
        }

        // CRITICAL (F-01, R2-P2-01): External client requests MUST NOT spoof reserved system codes,
        // BYPASS_MIN_BALANCE, internal SYSTEM_EXEMPT_LIMITS, or reserved 2PC/migration leg IDs!
        if origin != ExecutionOrigin::System {
            if transfer_code::is_system_reserved(input.code) {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemCode,
                    format!(
                        "transfer code {} is reserved for internal system operations",
                        input.code
                    ),
                ));
            }
            if input.flags.contains(TransferFlags::BYPASS_MIN_BALANCE)
                || input.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                || input.flags.contains(TransferFlags::LINKED_MEMBER)
            {
                return Err(BankError::new(
                    ErrorCode::InvalidTransferFlags,
                    "BYPASS_MIN_BALANCE / SYSTEM_EXEMPT_LIMITS / LINKED_MEMBER flags are reserved for privileged system operations",
                ));
            }
        }
        if origin == ExecutionOrigin::Client
            && crate::cluster::shard::is_reserved_coord_leg_id(input.id)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer id uses reserved 2PC/migration coordinator namespace",
            ));
        }

        let is_pending = input.flags.contains(TransferFlags::PENDING);
        let is_post = input.flags.contains(TransferFlags::POST_PENDING);
        let is_void = input.flags.contains(TransferFlags::VOID_PENDING);
        let is_reversal = input.flags.contains(TransferFlags::REVERSAL);

        // CRITICAL (R2-P1-09, EN-P1-01): Reject a delayed PENDING prepare whose ID was already
        // aborted by a persisted OR same-batch/same-wave staged 2PC VOID_PENDING tombstone,
        // eliminating permanent timeout_secs=0 zombie holds!
        if is_pending
            && (self.aborted_pending_tombstones.contains(&input.id)
                || staged_tombstones.contains(&input.id))
        {
            return Err(BankError::new(
                ErrorCode::TransferAlreadySettled,
                format!(
                    "pending transfer {} was already aborted before delayed prepare arrived",
                    input.id
                ),
            ));
        }

        if is_post {
            return self.apply_post_pending(input, origin, ts, assigned_lsn, undo, committed_slots);
        }
        if is_void {
            return self.apply_void_pending(input, origin, ts, assigned_lsn, undo, committed_slots);
        }
        if is_reversal {
            return self.apply_reversal(input, origin, ts, assigned_lsn, undo, committed_slots);
        }

        // Standard Posted or Two-Phase Pending transfer
        let &debit_slot = self
            .account_idx
            .get(&input.debit_account_id)
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("debit account {} not found", input.debit_account_id),
                )
            })?;
        let &credit_slot = self
            .account_idx
            .get(&input.credit_account_id)
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("credit account {} not found", input.credit_account_id),
                )
            })?;

        let debit_acct = &self.accounts[debit_slot as usize];
        let credit_acct = &self.accounts[credit_slot as usize];

        // CRITICAL (D-07): Block external clients from touching cross-shard clearing transit GLs!
        if origin == ExecutionOrigin::Client
            && (debit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || credit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT))
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "direct client transfers touching SYSTEM_TRANSIT clearing accounts are forbidden",
            ));
        }

        // CRITICAL (R3-P0-03): Prevent unprivileged clients from self-disbursing loans by
        // directly debiting a customer Loan Asset account!
        if origin != ExecutionOrigin::System
            && debit_acct.product_id != 0
            && self
                .get_product(debit_acct.product_id)
                .is_some_and(|p| p.category.is_loan_product())
        {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "direct client debit from a loan account is forbidden; use admin disburse_loan",
            ));
        }

        if debit_acct.ledger_id != input.ledger_id || credit_acct.ledger_id != input.ledger_id {
            return Err(BankError::new(
                ErrorCode::LedgerMismatch,
                format!(
                    "ledger mismatch: transfer={} debit={} credit={}",
                    input.ledger_id, debit_acct.ledger_id, credit_acct.ledger_id
                ),
            ));
        }

        // Only privileged System-originated entries may bypass customer KYC limits / min balance!
        let is_system_op = origin == ExecutionOrigin::System;
        let bypass_min = is_system_op && input.flags.contains(TransferFlags::BYPASS_MIN_BALANCE);
        let business_day = timestamp_to_business_day(ts);

        // Validate CLOSED / MIGRATED account status BEFORE BALANCING_DEBIT/CREDIT
        // so a drained migrated/closed account never returns a misleading InsufficientFunds!
        if debit_acct.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                format!("debit account {} is closed", debit_acct.id),
            ));
        }
        if debit_acct.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                format!(
                    "debit account {} was migrated to another shard",
                    debit_acct.id
                ),
            ));
        }
        if credit_acct.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                format!("credit account {} is closed", credit_acct.id),
            ));
        }
        if credit_acct.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                format!(
                    "credit account {} was migrated to another shard",
                    credit_acct.id
                ),
            ));
        }

        let mut effective_amount = input.amount;
        if input.flags.contains(TransferFlags::BALANCING_DEBIT) {
            if debit_acct.flags.contains(AccountFlags::FROZEN)
                || debit_acct.flags.contains(AccountFlags::DEBIT_FROZEN)
            {
                return Err(BankError::new(
                    ErrorCode::AccountFrozen,
                    format!("debit account {} is frozen", debit_acct.id),
                ));
            }
            let max_d = debit_acct.max_debitable_amount(bypass_min)?;
            effective_amount = effective_amount.min(max_d);
            if effective_amount == 0 {
                return Err(BankError::new(
                    ErrorCode::InsufficientFunds,
                    format!(
                        "balancing debit account {} has 0 debitable funds",
                        debit_acct.id
                    ),
                ));
            }
        }
        if input.flags.contains(TransferFlags::BALANCING_CREDIT) {
            if credit_acct.flags.contains(AccountFlags::FROZEN)
                || credit_acct.flags.contains(AccountFlags::CREDIT_FROZEN)
            {
                return Err(BankError::new(
                    ErrorCode::AccountFrozen,
                    format!("credit account {} is frozen", credit_acct.id),
                ));
            }
            let max_c = credit_acct.max_creditable_amount()?;
            effective_amount = effective_amount.min(max_c);
            if effective_amount == 0 {
                return Err(BankError::new(
                    ErrorCode::ExceedsDebits,
                    format!(
                        "balancing credit account {} has 0 creditable headroom",
                        credit_acct.id
                    ),
                ));
            }
        }

        // Debit customer active + CIF-wide KYC daily debit limit check (F-01, F-10)
        if debit_acct.customer_id != 0 && !is_system_op {
            let cust_slot = *self
                .customer_idx
                .get(&debit_acct.customer_id)
                .ok_or_else(|| {
                    BankError::new(
                        ErrorCode::CustomerNotFound,
                        format!("customer {} not found", debit_acct.customer_id),
                    )
                })?;
            let cust = &self.customers[cust_slot as usize];
            if !cust.is_active() {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("debit customer {} is not active", cust.id),
                ));
            }
            if cust.daily_debit_limit > 0 {
                let cif_used_today = self
                    .customer_daily_debit
                    .get(&cust.id)
                    .copied()
                    .filter(|(d, _)| *d == business_day)
                    .map(|(_, u)| u)
                    .unwrap_or(0);
                let acct_used_today = if debit_acct.daily_debit_day == business_day {
                    debit_acct.daily_debit_used
                } else {
                    0
                };
                let used_today = cif_used_today.max(acct_used_today);
                let next_used = checked_add_u128(used_today, effective_amount)?;
                if next_used > cust.daily_debit_limit {
                    return Err(BankError::new(
                        ErrorCode::KycLimitExceeded,
                        format!(
                            "daily debit {} exceeds customer {} KYC limit {}",
                            next_used, cust.id, cust.daily_debit_limit
                        ),
                    ));
                }
            }
        }

        // Credit customer active check (F-09): frozen/closed customers cannot receive client transfers
        if credit_acct.customer_id != 0 && !is_system_op {
            let cust_slot = *self
                .customer_idx
                .get(&credit_acct.customer_id)
                .ok_or_else(|| {
                    BankError::new(
                        ErrorCode::CustomerNotFound,
                        format!("customer {} not found", credit_acct.customer_id),
                    )
                })?;
            let cust = &self.customers[cust_slot as usize];
            if !cust.is_active() {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("credit customer {} is not active", cust.id),
                ));
            }
        }

        // Strict balance invariant & overflow checks
        debit_acct.validate_new_debit(effective_amount, bypass_min, !is_system_op)?;
        credit_acct.validate_new_credit(effective_amount)?;

        let debit_cust_id = debit_acct.customer_id;
        let prev_cif_daily = if debit_cust_id != 0 && !is_system_op {
            Some((
                debit_cust_id,
                self.customer_daily_debit.get(&debit_cust_id).copied(),
            ))
        } else {
            None
        };

        // Snapshot prior account states for O(1) rollback
        undo.push(UndoOp::AccountMutated {
            slot: debit_slot,
            prev_balances: self.accounts[debit_slot as usize].balances,
            prev_daily_day: self.accounts[debit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[debit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[debit_slot as usize].updated_at_ns,
            prev_customer_daily: prev_cif_daily,
        });
        undo.push(UndoOp::AccountMutated {
            slot: credit_slot,
            prev_balances: self.accounts[credit_slot as usize].balances,
            prev_daily_day: self.accounts[credit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[credit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[credit_slot as usize].updated_at_ns,
            prev_customer_daily: None,
        });

        // Apply balanced double-entry balance updates
        let status = if is_pending {
            self.accounts[debit_slot as usize].balances.debits_pending += effective_amount;
            self.accounts[credit_slot as usize].balances.credits_pending += effective_amount;
            TransferStatus::Pending
        } else {
            self.accounts[debit_slot as usize].balances.debits_posted += effective_amount;
            self.accounts[credit_slot as usize].balances.credits_posted += effective_amount;
            TransferStatus::Posted
        };

        if !is_system_op {
            let da = &mut self.accounts[debit_slot as usize];
            if da.daily_debit_day == business_day {
                da.daily_debit_used = da.daily_debit_used.saturating_add(effective_amount);
            } else {
                da.daily_debit_day = business_day;
                da.daily_debit_used = effective_amount;
            }
            if debit_cust_id != 0 {
                let prev_used = self
                    .customer_daily_debit
                    .get(&debit_cust_id)
                    .copied()
                    .filter(|(d, _)| *d == business_day)
                    .map(|(_, u)| u)
                    .unwrap_or(0);
                self.customer_daily_debit.insert(
                    debit_cust_id,
                    (business_day, prev_used.saturating_add(effective_amount)),
                );
            }
        }
        self.accounts[debit_slot as usize].updated_at_ns = ts;
        self.accounts[credit_slot as usize].updated_at_ns = ts;

        // Persist `SYSTEM_EXEMPT_LIMITS` in WAL when this transfer did not count toward daily
        // customer debit limits so live execution, refunds, and WAL replay stay bit-for-bit identical (R2-P0-13)!
        let stored_flags = if is_system_op {
            input.flags.union(TransferFlags::SYSTEM_EXEMPT_LIMITS)
        } else {
            TransferFlags::from_bits(input.flags.user_bits())
        };

        let tx = Transfer {
            id: input.id,
            debit_account_id: input.debit_account_id,
            credit_account_id: input.credit_account_id,
            ledger_id: input.ledger_id,
            requested_amount: input.amount,
            amount: effective_amount,
            pending_id: 0,
            timeout_secs: input.timeout_secs,
            code: input.code,
            flags: stored_flags,
            status,
            lsn: assigned_lsn,
            timestamp_ns: ts,
            memo: input.memo,
        };

        let tx_slot = self.push_transfer_indexed(tx, is_pending, None, undo);
        committed_slots.push(tx_slot);

        Ok(TransferOutcome::Committed {
            id: input.id,
            lsn: assigned_lsn,
            amount: effective_amount,
            status,
        })
    }

    fn apply_post_pending(
        &mut self,
        input: &TransferInput,
        origin: ExecutionOrigin,
        ts: TimestampNs,
        assigned_lsn: Lsn,
        undo: &mut Vec<UndoOp>,
        committed_slots: &mut Vec<u32>,
    ) -> BankResult<TransferOutcome> {
        let Some(&orig_slot) = self.transfer_idx.get(&input.pending_id) else {
            // Check ColdStore & Hybrid evicted index: only already-settled transfers leave hot RAM!
            // Propagate ColdStore I/O / corruption errors rather than masking as TransferNotFound.
            let in_cold = match &self.cold_store {
                Some(c) => c.get_transfer(input.pending_id)?.is_some(),
                None => false,
            };
            if in_cold || self.evicted_idempotency.contains_key(&input.pending_id) {
                return Err(BankError::new(
                    ErrorCode::TransferAlreadySettled,
                    format!(
                        "pending transfer {} was already settled and archived",
                        input.pending_id
                    ),
                ));
            }
            return Err(BankError::new(
                ErrorCode::TransferNotFound,
                format!("pending transfer {} not found", input.pending_id),
            ));
        };
        let orig = self.transfers[orig_slot as usize].clone();

        if orig.status != TransferStatus::Pending {
            return Err(BankError::new(
                ErrorCode::TransferAlreadySettled,
                format!(
                    "transfer {} is not open pending (status={:?})",
                    orig.id, orig.status
                ),
            ));
        }
        if orig.is_expired_at(ts) {
            return Err(BankError::new(
                ErrorCode::TransferExpired,
                format!("pending transfer {} expired before POST_PENDING", orig.id),
            ));
        }

        if (input.debit_account_id != 0 && input.debit_account_id != orig.debit_account_id)
            || (input.credit_account_id != 0 && input.credit_account_id != orig.credit_account_id)
            || (input.ledger_id != 0 && input.ledger_id != orig.ledger_id)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "POST_PENDING account/ledger fields do not match referenced pending transfer",
            ));
        }

        let post_amount = if input.amount == 0 {
            orig.amount
        } else {
            input.amount
        };
        if post_amount == 0 {
            return Err(BankError::new(
                ErrorCode::ZeroAmountTransfer,
                "post amount must be > 0",
            ));
        }
        if post_amount > orig.amount {
            return Err(BankError::new(
                ErrorCode::PostAmountExceedsPending,
                format!(
                    "post amount {} exceeds pending reserved amount {}",
                    post_amount, orig.amount
                ),
            ));
        }

        let debit_slot = *self.account_idx.get(&orig.debit_account_id).unwrap();
        let credit_slot = *self.account_idx.get(&orig.credit_account_id).unwrap();
        let debit_acct = &self.accounts[debit_slot as usize];
        let credit_acct = &self.accounts[credit_slot as usize];

        if origin == ExecutionOrigin::Client
            && (debit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || credit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT))
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "direct client settlement of SYSTEM_TRANSIT transfers is forbidden",
            ));
        }
        // CRITICAL (EN-P1-02): Unprivileged clients MUST NOT settle System-originated
        // PENDING holds (e.g. staged LOAN_DISBURSEMENT / FEE / compliance holds) or debit Loan accounts!
        if origin != ExecutionOrigin::System {
            if transfer_code::is_system_reserved(orig.code) {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemCode,
                    format!(
                        "pending transfer {} uses reserved system code {} and cannot be settled by client",
                        orig.id, orig.code
                    ),
                ));
            }
            if orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                || orig.flags.contains(TransferFlags::BYPASS_MIN_BALANCE)
            {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "system-originated pending transfer {} cannot be settled by unprivileged client",
                        orig.id
                    ),
                ));
            }
            if debit_acct.product_id != 0
                && self
                    .get_product(debit_acct.product_id)
                    .is_some_and(|p| p.category.is_loan_product())
            {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "direct client settlement debiting a loan account is forbidden",
                ));
            }
        }

        // Enforce CLOSED, FROZEN, DEBIT_FROZEN, CREDIT_FROZEN, CustomerStatus & overdraft (F-06)
        if debit_acct.flags.contains(AccountFlags::CLOSED)
            || credit_acct.flags.contains(AccountFlags::CLOSED)
        {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                "cannot post pending transfer on a closed account",
            ));
        }
        if debit_acct.flags.contains(AccountFlags::MIGRATED)
            || credit_acct.flags.contains(AccountFlags::MIGRATED)
        {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                "cannot post pending transfer on a migrated account",
            ));
        }
        // 2PC Phase 2 Commit (`ExecutionOrigin::System` settling a `SYSTEM_TRANSIT` leg whose
        // funds were already reserved in Phase 1) MUST be allowed to settle even if an admin froze
        // the account or lowered overdraft_limit after Phase 1 committed (prevents 2PC wedge, R2-P1-09).
        let is_2pc_transit_commit = origin == ExecutionOrigin::System
            && (debit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || credit_acct.flags.contains(AccountFlags::SYSTEM_TRANSIT));

        if !is_2pc_transit_commit {
            if debit_acct.flags.contains(AccountFlags::FROZEN)
                || debit_acct.flags.contains(AccountFlags::DEBIT_FROZEN)
            {
                return Err(BankError::new(
                    ErrorCode::AccountFrozen,
                    format!("debit account {} is frozen", debit_acct.id),
                ));
            }
            if credit_acct.flags.contains(AccountFlags::FROZEN)
                || credit_acct.flags.contains(AccountFlags::CREDIT_FROZEN)
            {
                return Err(BankError::new(
                    ErrorCode::AccountFrozen,
                    format!("credit account {} is frozen", credit_acct.id),
                ));
            }
        }
        if origin != ExecutionOrigin::System {
            if debit_acct.customer_id != 0
                && let Some(c) = self.get_customer(debit_acct.customer_id)
                && !c.is_active()
            {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("debit customer {} is not active", c.id),
                ));
            }
            if credit_acct.customer_id != 0
                && let Some(c) = self.get_customer(credit_acct.customer_id)
                && !c.is_active()
            {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("credit customer {} is not active", c.id),
                ));
            }
        }

        // Overflow & current balance invariant checks (F-06, R2-P1-14)
        let new_dp = checked_sub_u128(debit_acct.balances.debits_pending, orig.amount)?;
        let new_cp = checked_sub_u128(credit_acct.balances.credits_pending, orig.amount)?;
        let new_d = checked_add_u128(debit_acct.balances.debits_posted, post_amount)?;
        let new_c = checked_add_u128(credit_acct.balances.credits_posted, post_amount)?;
        if checked_add_u128(new_d, new_dp)? > MAX_SAFE_ACCOUNT_BALANCE
            || checked_add_u128(new_c, new_cp)? > MAX_SAFE_ACCOUNT_BALANCE
        {
            return Err(BankError::new(
                ErrorCode::ArithmeticOverflow,
                "POST_PENDING would exceed MAX_SAFE_ACCOUNT_BALANCE",
            ));
        }
        if !is_2pc_transit_commit {
            if debit_acct
                .flags
                .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
            {
                let spendable = checked_add_u128(
                    debit_acct.balances.credits_posted,
                    debit_acct.overdraft_limit,
                )?;
                if checked_add_u128(new_d, new_dp)? > spendable {
                    return Err(BankError::new(
                        ErrorCode::InsufficientFunds,
                        format!(
                            "POST_PENDING exceeds current spendable credits on account {}",
                            debit_acct.id
                        ),
                    ));
                }
            }
            if credit_acct
                .flags
                .contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
                && checked_add_u128(new_c, new_cp)? > credit_acct.balances.debits_posted
            {
                return Err(BankError::new(
                    ErrorCode::ExceedsDebits,
                    format!(
                        "POST_PENDING exceeds posted debits on account {}",
                        credit_acct.id
                    ),
                ));
            }
        }

        let orig_counted_daily = !orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
            && !transfer_code::is_system_reserved(orig.code)
            && orig.code != transfer_code::LOAN_DISBURSEMENT;
        let refund_unused = if orig_counted_daily {
            orig.amount - post_amount
        } else {
            0
        };
        let orig_day = timestamp_to_business_day(orig.timestamp_ns);
        let debit_cust_id = debit_acct.customer_id;
        let prev_cif_daily = if refund_unused > 0 && debit_cust_id != 0 {
            Some((
                debit_cust_id,
                self.customer_daily_debit.get(&debit_cust_id).copied(),
            ))
        } else {
            None
        };

        undo.push(UndoOp::AccountMutated {
            slot: debit_slot,
            prev_balances: self.accounts[debit_slot as usize].balances,
            prev_daily_day: self.accounts[debit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[debit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[debit_slot as usize].updated_at_ns,
            prev_customer_daily: prev_cif_daily,
        });
        undo.push(UndoOp::AccountMutated {
            slot: credit_slot,
            prev_balances: self.accounts[credit_slot as usize].balances,
            prev_daily_day: self.accounts[credit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[credit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[credit_slot as usize].updated_at_ns,
            prev_customer_daily: None,
        });
        undo.push(UndoOp::TransferStatusMutated {
            slot: orig_slot,
            prev_status: orig.status,
            was_in_pending_index: true,
        });

        self.accounts[debit_slot as usize].balances.debits_pending = new_dp;
        self.accounts[debit_slot as usize].balances.debits_posted = new_d;
        // Refund unused portion of partial POST_PENDING to daily debit usage (F-10)
        if refund_unused > 0 && self.accounts[debit_slot as usize].daily_debit_day == orig_day {
            let da = &mut self.accounts[debit_slot as usize];
            da.daily_debit_used = da.daily_debit_used.saturating_sub(refund_unused);
            if debit_cust_id != 0
                && let Some((d, used)) = self.customer_daily_debit.get_mut(&debit_cust_id)
                && *d == orig_day
            {
                *used = used.saturating_sub(refund_unused);
            }
        }
        self.accounts[debit_slot as usize].updated_at_ns = ts;

        self.accounts[credit_slot as usize].balances.credits_pending = new_cp;
        self.accounts[credit_slot as usize].balances.credits_posted = new_c;
        self.accounts[credit_slot as usize].updated_at_ns = ts;

        self.transfers[orig_slot as usize].status = TransferStatus::PendingPosted;
        self.pending_transfers.remove(&orig.id);

        let post_flags = if origin == ExecutionOrigin::System
            || orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
        {
            input.flags.union(TransferFlags::SYSTEM_EXEMPT_LIMITS)
        } else {
            TransferFlags::from_bits(input.flags.user_bits())
        };

        let tx = Transfer {
            id: input.id,
            debit_account_id: orig.debit_account_id,
            credit_account_id: orig.credit_account_id,
            ledger_id: orig.ledger_id,
            requested_amount: input.amount,
            amount: post_amount,
            pending_id: orig.id,
            timeout_secs: 0,
            code: if input.code == 0 {
                orig.code
            } else {
                input.code
            },
            flags: post_flags,
            status: TransferStatus::Posted,
            lsn: assigned_lsn,
            timestamp_ns: ts,
            memo: if input.memo.is_empty() {
                orig.memo
            } else {
                input.memo
            },
        };

        let tx_slot = self.push_transfer_indexed(tx, false, None, undo);
        committed_slots.push(tx_slot);

        Ok(TransferOutcome::Committed {
            id: input.id,
            lsn: assigned_lsn,
            amount: post_amount,
            status: TransferStatus::Posted,
        })
    }

    fn apply_void_pending(
        &mut self,
        input: &TransferInput,
        origin: ExecutionOrigin,
        ts: TimestampNs,
        assigned_lsn: Lsn,
        undo: &mut Vec<UndoOp>,
        committed_slots: &mut Vec<u32>,
    ) -> BankResult<TransferOutcome> {
        let Some(&orig_slot) = self.transfer_idx.get(&input.pending_id) else {
            // Check ColdStore & Hybrid evicted index first: already-settled transfers MUST
            // return TransferAlreadySettled (and NEVER plant a bogus abort tombstone, R3-P1-01)!
            // Propagate ColdStore I/O / corruption errors rather than masking as TransferNotFound.
            let in_cold = match &self.cold_store {
                Some(c) => c.get_transfer(input.pending_id)?.is_some(),
                None => false,
            };
            if in_cold || self.evicted_idempotency.contains_key(&input.pending_id) {
                return Err(BankError::new(
                    ErrorCode::TransferAlreadySettled,
                    format!(
                        "pending transfer {} was already settled and archived",
                        input.pending_id
                    ),
                ));
            }
            return Err(BankError::new(
                ErrorCode::TransferNotFound,
                format!("pending transfer {} not found", input.pending_id),
            ));
        };
        let orig = self.transfers[orig_slot as usize].clone();

        if orig.status != TransferStatus::Pending {
            return Err(BankError::new(
                ErrorCode::TransferAlreadySettled,
                format!(
                    "transfer {} is not open pending (status={:?})",
                    orig.id, orig.status
                ),
            ));
        }
        if input.amount != 0 && input.amount != orig.amount {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "VOID_PENDING amount must be 0 or match pending amount exactly",
            ));
        }
        if (input.debit_account_id != 0 && input.debit_account_id != orig.debit_account_id)
            || (input.credit_account_id != 0 && input.credit_account_id != orig.credit_account_id)
            || (input.ledger_id != 0 && input.ledger_id != orig.ledger_id)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "VOID_PENDING account/ledger fields do not match referenced pending transfer",
            ));
        }

        let debit_slot = *self.account_idx.get(&orig.debit_account_id).unwrap();
        let credit_slot = *self.account_idx.get(&orig.credit_account_id).unwrap();

        if origin == ExecutionOrigin::Client
            && (self.accounts[debit_slot as usize]
                .flags
                .contains(AccountFlags::SYSTEM_TRANSIT)
                || self.accounts[credit_slot as usize]
                    .flags
                    .contains(AccountFlags::SYSTEM_TRANSIT))
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "direct client voiding of SYSTEM_TRANSIT transfers is forbidden",
            ));
        }
        // CRITICAL (EN-P1-02): Unprivileged clients MUST NOT cancel System-originated
        // PENDING holds (e.g. fee, garnishment, compliance, or staged loan holds)!
        if origin != ExecutionOrigin::System {
            if transfer_code::is_system_reserved(orig.code) {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemCode,
                    format!(
                        "pending transfer {} uses reserved system code {} and cannot be voided by client",
                        orig.id, orig.code
                    ),
                ));
            }
            if orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                || orig.flags.contains(TransferFlags::BYPASS_MIN_BALANCE)
            {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "system-originated pending transfer {} cannot be voided by unprivileged client",
                        orig.id
                    ),
                ));
            }
        }

        let new_dp = checked_sub_u128(
            self.accounts[debit_slot as usize].balances.debits_pending,
            orig.amount,
        )?;
        let new_cp = checked_sub_u128(
            self.accounts[credit_slot as usize].balances.credits_pending,
            orig.amount,
        )?;

        let orig_day = timestamp_to_business_day(orig.timestamp_ns);
        let debit_cust_id = self.accounts[debit_slot as usize].customer_id;
        let prev_cif_daily = if debit_cust_id != 0 {
            Some((
                debit_cust_id,
                self.customer_daily_debit.get(&debit_cust_id).copied(),
            ))
        } else {
            None
        };

        undo.push(UndoOp::AccountMutated {
            slot: debit_slot,
            prev_balances: self.accounts[debit_slot as usize].balances,
            prev_daily_day: self.accounts[debit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[debit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[debit_slot as usize].updated_at_ns,
            prev_customer_daily: prev_cif_daily,
        });
        undo.push(UndoOp::AccountMutated {
            slot: credit_slot,
            prev_balances: self.accounts[credit_slot as usize].balances,
            prev_daily_day: self.accounts[credit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[credit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[credit_slot as usize].updated_at_ns,
            prev_customer_daily: None,
        });
        undo.push(UndoOp::TransferStatusMutated {
            slot: orig_slot,
            prev_status: orig.status,
            was_in_pending_index: true,
        });

        self.accounts[debit_slot as usize].balances.debits_pending = new_dp;
        // CRITICAL (R2-P0-13): Refund cancelled hold amount back to daily debit allowance
        // ONLY if the original pending hold actually incremented `daily_debit_used`!
        let orig_counted_daily = !orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
            && !transfer_code::is_system_reserved(orig.code)
            && orig.code != transfer_code::LOAN_DISBURSEMENT;
        if orig_counted_daily && self.accounts[debit_slot as usize].daily_debit_day == orig_day {
            let da = &mut self.accounts[debit_slot as usize];
            da.daily_debit_used = da.daily_debit_used.saturating_sub(orig.amount);
            if debit_cust_id != 0
                && let Some((d, used)) = self.customer_daily_debit.get_mut(&debit_cust_id)
                && *d == orig_day
            {
                *used = used.saturating_sub(orig.amount);
            }
        }
        self.accounts[debit_slot as usize].updated_at_ns = ts;
        self.accounts[credit_slot as usize].balances.credits_pending = new_cp;
        self.accounts[credit_slot as usize].updated_at_ns = ts;

        self.transfers[orig_slot as usize].status = TransferStatus::PendingVoided;
        self.pending_transfers.remove(&orig.id);

        let tx = Transfer {
            id: input.id,
            debit_account_id: orig.debit_account_id,
            credit_account_id: orig.credit_account_id,
            ledger_id: orig.ledger_id,
            requested_amount: input.amount,
            amount: orig.amount,
            pending_id: orig.id,
            timeout_secs: 0,
            code: if input.code == 0 {
                orig.code
            } else {
                input.code
            },
            flags: input.flags,
            status: TransferStatus::VoidRecord,
            lsn: assigned_lsn,
            timestamp_ns: ts,
            memo: if input.memo.is_empty() {
                orig.memo
            } else {
                input.memo
            },
        };

        let tx_slot = self.push_transfer_indexed(tx, false, None, undo);
        committed_slots.push(tx_slot);

        Ok(TransferOutcome::Committed {
            id: input.id,
            lsn: assigned_lsn,
            amount: orig.amount,
            status: TransferStatus::VoidRecord,
        })
    }

    fn apply_reversal(
        &mut self,
        input: &TransferInput,
        origin: ExecutionOrigin,
        ts: TimestampNs,
        assigned_lsn: Lsn,
        undo: &mut Vec<UndoOp>,
        committed_slots: &mut Vec<u32>,
    ) -> BankResult<TransferOutcome> {
        let (orig_hot_slot, orig) = if let Some(&slot) = self.transfer_idx.get(&input.pending_id) {
            (Some(slot), self.transfers[slot as usize].clone())
        } else if let Some(cold) = &self.cold_store
            && let Some(tx) = cold.get_transfer(input.pending_id)?
        {
            (None, tx)
        } else if self.evicted_idempotency.contains_key(&input.pending_id) {
            return Err(BankError::new(
                ErrorCode::EvictedDataUnavailable,
                format!(
                    "original transfer {} was evicted from hot RAM in Hybrid CDC mode and cannot be reversed locally",
                    input.pending_id
                ),
            ));
        } else {
            return Err(BankError::new(
                ErrorCode::TransferNotFound,
                format!(
                    "original transfer {} not found for reversal",
                    input.pending_id
                ),
            ));
        };

        // CRITICAL (F-05): Block reversal-of-reversal chains!
        if orig.flags.contains(TransferFlags::REVERSAL) {
            return Err(BankError::new(
                ErrorCode::ReversalNotAllowed,
                format!(
                    "transfer {} is already a REVERSAL contra-entry and cannot be reversed again",
                    orig.id
                ),
            ));
        }
        // CRITICAL (F-05, R2-P1-14, EN-P1-03): Block standalone client reversal of system-originated
        // transfers, system fee/interest, loan disbursements/repayments, adjustments, and LINKED legs!
        if origin != ExecutionOrigin::System {
            if orig.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS) {
                return Err(BankError::new(
                    ErrorCode::ReversalNotAllowed,
                    format!(
                        "system-originated transfer {} cannot be reversed by unprivileged client",
                        orig.id
                    ),
                ));
            }
            if transfer_code::is_system_reserved(orig.code)
                || matches!(
                    orig.code,
                    transfer_code::LOAN_DISBURSEMENT
                        | transfer_code::LOAN_REPAYMENT_PRINCIPAL
                        | transfer_code::LOAN_REPAYMENT_INTEREST
                        | transfer_code::ADJUSTMENT
                )
            {
                return Err(BankError::new(
                    ErrorCode::ReversalNotAllowed,
                    format!(
                        "transfer {} (code={}) cannot be reversed standalone by client",
                        orig.id, orig.code
                    ),
                ));
            }
            if orig.flags.contains(TransferFlags::LINKED)
                || orig.flags.contains(TransferFlags::LINKED_MEMBER)
            {
                return Err(BankError::new(
                    ErrorCode::ReversalNotAllowed,
                    format!(
                        "linked transfer leg {} cannot be reversed standalone by client",
                        orig.id
                    ),
                ));
            }
        }

        if orig.status != TransferStatus::Posted {
            return Err(BankError::new(
                ErrorCode::TransferAlreadyReversed,
                format!(
                    "transfer {} cannot be reversed from status {:?}",
                    orig.id, orig.status
                ),
            ));
        }
        if self.reversals.contains_key(&orig.id) {
            return Err(BankError::new(
                ErrorCode::TransferAlreadyReversed,
                format!("transfer {} has already been reversed", orig.id),
            ));
        }

        // Contra-entry swaps debit and credit accounts
        let rev_debit_id = orig.credit_account_id;
        let rev_credit_id = orig.debit_account_id;
        let rev_amount = orig.amount;

        if (input.debit_account_id != 0 && input.debit_account_id != rev_debit_id)
            || (input.credit_account_id != 0 && input.credit_account_id != rev_credit_id)
            || (input.ledger_id != 0 && input.ledger_id != orig.ledger_id)
            || (input.amount != 0 && input.amount != rev_amount)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "REVERSAL parameters do not match contra-entry of original transfer",
            ));
        }

        let rev_debit_slot = *self.account_idx.get(&rev_debit_id).unwrap();
        let rev_credit_slot = *self.account_idx.get(&rev_credit_id).unwrap();

        if origin != ExecutionOrigin::System {
            let rd = &self.accounts[rev_debit_slot as usize];
            let rc = &self.accounts[rev_credit_slot as usize];
            if rd.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || rc.flags.contains(AccountFlags::SYSTEM_TRANSIT)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "direct client reversal of SYSTEM_TRANSIT transfers is forbidden",
                ));
            }
            if rd.product_id != 0
                && self
                    .get_product(rd.product_id)
                    .is_some_and(|p| p.category.is_loan_product())
            {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "client reversal debiting a loan account is forbidden",
                ));
            }
            if rd.customer_id != 0
                && let Some(c) = self.get_customer(rd.customer_id)
                && !c.is_active()
            {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("reversal debit customer {} is not active", c.id),
                ));
            }
            if rc.customer_id != 0
                && let Some(c) = self.get_customer(rc.customer_id)
                && !c.is_active()
            {
                return Err(BankError::new(
                    ErrorCode::CustomerInactive,
                    format!("reversal credit customer {} is not active", c.id),
                ));
            }
            rd.validate_new_debit(rev_amount, false, true)?;
            rc.validate_new_credit(rev_amount)?;
        } else {
            self.accounts[rev_debit_slot as usize].validate_new_debit(rev_amount, true, false)?;
            self.accounts[rev_credit_slot as usize].validate_new_credit(rev_amount)?;
        }

        undo.push(UndoOp::AccountMutated {
            slot: rev_debit_slot,
            prev_balances: self.accounts[rev_debit_slot as usize].balances,
            prev_daily_day: self.accounts[rev_debit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[rev_debit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[rev_debit_slot as usize].updated_at_ns,
            prev_customer_daily: None,
        });
        undo.push(UndoOp::AccountMutated {
            slot: rev_credit_slot,
            prev_balances: self.accounts[rev_credit_slot as usize].balances,
            prev_daily_day: self.accounts[rev_credit_slot as usize].daily_debit_day,
            prev_daily_used: self.accounts[rev_credit_slot as usize].daily_debit_used,
            prev_updated_at_ns: self.accounts[rev_credit_slot as usize].updated_at_ns,
            prev_customer_daily: None,
        });
        if let Some(orig_slot) = orig_hot_slot {
            undo.push(UndoOp::TransferStatusMutated {
                slot: orig_slot,
                prev_status: orig.status,
                was_in_pending_index: false,
            });
            self.transfers[orig_slot as usize].status = TransferStatus::Reversed;
        }

        self.accounts[rev_debit_slot as usize]
            .balances
            .debits_posted += rev_amount;
        self.accounts[rev_debit_slot as usize].updated_at_ns = ts;
        self.accounts[rev_credit_slot as usize]
            .balances
            .credits_posted += rev_amount;
        self.accounts[rev_credit_slot as usize].updated_at_ns = ts;

        self.reversals.insert(orig.id, input.id);

        let tx = Transfer {
            id: input.id,
            debit_account_id: rev_debit_id,
            credit_account_id: rev_credit_id,
            ledger_id: orig.ledger_id,
            requested_amount: input.amount,
            amount: rev_amount,
            pending_id: orig.id,
            timeout_secs: 0,
            code: if input.code == 0 {
                transfer_code::REVERSAL
            } else {
                input.code
            },
            flags: input.flags,
            status: TransferStatus::Posted,
            lsn: assigned_lsn,
            timestamp_ns: ts,
            memo: if input.memo.is_empty() {
                FixedStr::from_str_trunc(&format!("REVERSAL OF {}", orig.id))
            } else {
                input.memo
            },
        };

        let tx_slot = self.push_transfer_indexed(tx, false, Some(orig.id), undo);
        committed_slots.push(tx_slot);

        Ok(TransferOutcome::Committed {
            id: input.id,
            lsn: assigned_lsn,
            amount: rev_amount,
            status: TransferStatus::Posted,
        })
    }

    fn push_transfer_indexed(
        &mut self,
        tx: Transfer,
        is_pending: bool,
        reversed_orig: Option<TransferId>,
        undo: &mut Vec<UndoOp>,
    ) -> u32 {
        let tx_id = tx.id;
        let debit_id = tx.debit_account_id;
        let credit_id = tx.credit_account_id;
        let slot = self.transfers.len() as u32;
        self.transfers.push(tx);
        self.transfer_idx.insert(tx_id, slot);
        if is_pending {
            self.pending_transfers.insert(tx_id, slot);
        }
        if self.config.index_statements {
            if let Some(list) = self.account_transfers.get_mut(&debit_id) {
                list.push(slot);
            } else {
                self.account_transfers.insert(debit_id, vec![slot]);
            }
            if let Some(list) = self.account_transfers.get_mut(&credit_id) {
                list.push(slot);
            } else {
                self.account_transfers.insert(credit_id, vec![slot]);
            }
        }
        undo.push(UndoOp::TransferPushed {
            id: tx_id,
            debit_account_id: debit_id,
            credit_account_id: credit_id,
            inserted_pending: is_pending,
            inserted_reversal_orig: reversed_orig,
        });
        slot
    }

    fn rollback_undo(&mut self, ops: Vec<UndoOp>) {
        for op in ops.into_iter().rev() {
            match op {
                UndoOp::AccountMutated {
                    slot,
                    prev_balances,
                    prev_daily_day,
                    prev_daily_used,
                    prev_updated_at_ns,
                    prev_customer_daily,
                } => {
                    let a = &mut self.accounts[slot as usize];
                    a.balances = prev_balances;
                    a.daily_debit_day = prev_daily_day;
                    a.daily_debit_used = prev_daily_used;
                    a.updated_at_ns = prev_updated_at_ns;
                    if let Some((cid, prev_entry)) = prev_customer_daily {
                        if let Some(entry) = prev_entry {
                            self.customer_daily_debit.insert(cid, entry);
                        } else {
                            self.customer_daily_debit.remove(&cid);
                        }
                    }
                }
                UndoOp::TransferStatusMutated {
                    slot,
                    prev_status,
                    was_in_pending_index,
                } => {
                    let tx_id = self.transfers[slot as usize].id;
                    self.transfers[slot as usize].status = prev_status;
                    if was_in_pending_index {
                        self.pending_transfers.insert(tx_id, slot);
                    }
                }
                UndoOp::TransferPushed {
                    id,
                    debit_account_id,
                    credit_account_id,
                    inserted_pending,
                    inserted_reversal_orig,
                } => {
                    self.transfers.pop();
                    self.transfer_idx.remove(&id);
                    if inserted_pending {
                        self.pending_transfers.remove(&id);
                    }
                    if let Some(orig_id) = inserted_reversal_orig {
                        self.reversals.remove(&orig_id);
                    }
                    if self.config.index_statements {
                        if let Some(list) = self.account_transfers.get_mut(&debit_account_id) {
                            list.pop();
                        }
                        if let Some(list) = self.account_transfers.get_mut(&credit_account_id) {
                            list.pop();
                        }
                    }
                }
            }
        }
    }

    fn persist_wal_record(
        &mut self,
        record_type: WalRecordType,
        timestamp_ns: TimestampNs,
    ) -> BankResult<Lsn> {
        if let Some(wal) = &mut self.wal {
            let prev_lsn = self.last_lsn;
            let lsn = match wal.append(record_type, timestamp_ns, self.wal_encoder.as_slice()) {
                Ok(lsn) => lsn,
                Err(e) => {
                    if wal.is_poisoned() {
                        self.repl_hub.mark_wal_poisoned();
                    }
                    return Err(e);
                }
            };
            self.last_lsn = lsn;
            self.head_hash = wal.head_hash();
            self.wal_batches_committed += 1;
            let frames = wal.latest_frames_since(prev_lsn);
            self.repl_hub.publish_frames(self.role.term(), frames);
            Ok(lsn)
        } else {
            self.last_lsn += 1;
            self.wal_batches_committed += 1;
            Ok(self.last_lsn)
        }
    }

    // ========================================================================
    // Deterministic WAL Replay & Snapshot Restoration
    // ========================================================================

    fn restore_snapshot(&mut self, snap: StateSnapshot) {
        self.last_lsn = snap.lsn;
        self.head_hash = snap.chain_hash;

        for (lid, cur) in snap.ledgers {
            self.ledgers.insert(lid, cur);
            self.ledger_order.push(lid);
        }
        for c in snap.customers {
            let slot = self.customers.len() as u32;
            self.customer_idx.insert(c.id, slot);
            self.customers.push(c);
        }
        for p in snap.products {
            let slot = self.products.len() as u32;
            self.product_idx.insert(p.id, slot);
            self.products.push(p);
        }
        for a in snap.accounts {
            if a.customer_id != 0 && a.daily_debit_day > 0 && a.daily_debit_used > 0 {
                match self.customer_daily_debit.get_mut(&a.customer_id) {
                    Some((d, u)) if *d == a.daily_debit_day => {
                        *u = u.saturating_add(a.daily_debit_used);
                    }
                    Some((d, u)) if a.daily_debit_day > *d => {
                        *d = a.daily_debit_day;
                        *u = a.daily_debit_used;
                    }
                    None => {
                        self.customer_daily_debit
                            .insert(a.customer_id, (a.daily_debit_day, a.daily_debit_used));
                    }
                    _ => {}
                }
            }
            let slot = self.accounts.len() as u32;
            self.account_idx.insert(a.id, slot);
            self.accounts.push(a);
        }
        for t in snap.transfers {
            let slot = self.transfers.len() as u32;
            self.transfer_idx.insert(t.id, slot);
            if t.status == TransferStatus::Pending {
                self.pending_transfers.insert(t.id, slot);
            }
            if self.config.index_statements {
                if let Some(list) = self.account_transfers.get_mut(&t.debit_account_id) {
                    list.push(slot);
                } else {
                    self.account_transfers
                        .insert(t.debit_account_id, vec![slot]);
                }
                if let Some(list) = self.account_transfers.get_mut(&t.credit_account_id) {
                    list.push(slot);
                } else {
                    self.account_transfers
                        .insert(t.credit_account_id, vec![slot]);
                }
            }
            self.transfers.push(t);
        }
        for (orig_id, rev_id) in snap.reversals {
            self.reversals.insert(orig_id, rev_id);
        }
        for entry in snap.evicted_idempotency {
            if self.evicted_idempotency.insert(entry.id, entry).is_none() {
                self.evicted_idempotency_order.push_back(entry.id);
            }
        }
        for pid in snap.aborted_pending_tombstones {
            self.record_abort_pending_tombstone_mem(pid);
        }
    }

    fn replay_wal_record(&mut self, rec: WalRecord) -> BankResult<()> {
        let mut r = BinReader::new(&rec.payload);
        match rec.record_type {
            WalRecordType::RegisterLedger => {
                let lid = r.read_u32()?;
                let cur = r.read_currency()?;
                if !self.ledgers.contains_key(&lid) {
                    self.ledgers.insert(lid, cur);
                    self.ledger_order.push(lid);
                }
            }
            WalRecordType::CreateCustomer => {
                let c = r.read_customer()?;
                let slot = self.customers.len() as u32;
                self.customer_idx.insert(c.id, slot);
                self.customers.push(c);
            }
            WalRecordType::UpdateCustomer => {
                let id = r.read_u128()?;
                let status = CustomerStatus::from_u8(r.read_u8()?)?;
                let kyc_tier = KycTier::from_u8(r.read_u8()?)?;
                let daily_limit = r.read_u128()?;
                let ts = r.read_u64()?;
                let &slot = self.customer_idx.get(&id).ok_or_else(|| {
                    BankError::new(ErrorCode::CorruptRecord, "replay UpdateCustomer missing id")
                })?;
                let c = &mut self.customers[slot as usize];
                c.status = status;
                c.kyc_tier = kyc_tier;
                c.daily_debit_limit = daily_limit;
                c.updated_at_ns = ts;
            }
            WalRecordType::CreateProduct => {
                let p = r.read_product()?;
                let slot = self.products.len() as u32;
                self.product_idx.insert(p.id, slot);
                self.products.push(p);
            }
            WalRecordType::CreateAccount => {
                let a = r.read_account()?;
                let slot = self.accounts.len() as u32;
                self.account_idx.insert(a.id, slot);
                self.accounts.push(a);
            }
            WalRecordType::UpdateAccount => {
                let id = r.read_u128()?;
                let flags = AccountFlags::from_bits(r.read_u32()?);
                let overdraft = r.read_u128()?;
                let min_bal = r.read_u128()?;
                let max_debit = r.read_u128()?;
                let ts = r.read_u64()?;
                let &slot = self.account_idx.get(&id).ok_or_else(|| {
                    BankError::new(ErrorCode::CorruptRecord, "replay UpdateAccount missing id")
                })?;
                let a = &mut self.accounts[slot as usize];
                a.flags = flags;
                a.overdraft_limit = overdraft;
                a.min_balance = min_bal;
                a.max_single_debit = max_debit;
                if flags.contains(AccountFlags::CLOSED) || flags.contains(AccountFlags::MIGRATED) {
                    a.accrued_interest_nano = 0;
                }
                a.updated_at_ns = ts;
            }
            WalRecordType::UpsertMigratedAccount => {
                let mut a = r.read_account()?;
                let new_cid = a.customer_id;
                let mut prev_cid: CustomerId = 0;
                if let Some(&slot) = self.account_idx.get(&a.id) {
                    prev_cid = self.accounts[slot as usize].customer_id;
                    let prev_bal = self.accounts[slot as usize].balances;
                    let prev_created = self.accounts[slot as usize].created_at_ns;
                    a.balances = prev_bal;
                    a.created_at_ns = prev_created;
                    self.accounts[slot as usize] = a;
                } else {
                    let slot = self.accounts.len() as u32;
                    self.account_idx.insert(a.id, slot);
                    self.accounts.push(a);
                }
                if new_cid != 0 {
                    self.recompute_customer_daily_debit(new_cid);
                }
                if prev_cid != 0 && prev_cid != new_cid {
                    self.recompute_customer_daily_debit(prev_cid);
                }
            }
            WalRecordType::RecordAbortPendingTombstone => {
                let pid = r.read_u128()?;
                self.record_abort_pending_tombstone_mem(pid);
            }
            WalRecordType::CommitTransferBatch => {
                let count = r.read_u32_count(100)?;
                for _ in 0..count {
                    let tx = r.read_transfer()?;
                    self.apply_committed_transfer_replay(tx)?;
                }
            }
            WalRecordType::AccrueInterestBatch => {
                let day = r.read_u32()?;
                let count = r.read_u32_count(32)?;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push((r.read_u128()?, r.read_u128()?));
                }
                self.apply_accrue_interest_batch(day, &items, rec.timestamp_ns)?;
            }
            WalRecordType::CapitalizeInterestBatch => {
                let count = r.read_u32_count(132)?;
                let mut postings = Vec::with_capacity(count);
                for _ in 0..count {
                    let acct_id = r.read_u128()?;
                    let rem_nano = r.read_u128()?;
                    let tx = r.read_transfer()?;
                    postings.push((acct_id, rem_nano, tx));
                }
                self.apply_capitalize_interest_batch(postings)?;
            }
            WalRecordType::ExpirePendingBatch => {
                let _ts = r.read_u64()?;
                let count = r.read_u32_count(16)?;
                let mut ids = Vec::with_capacity(count);
                for _ in 0..count {
                    ids.push(r.read_u128()?);
                }
                self.apply_expire_pending_ids(&ids)?;
            }
            WalRecordType::CollectMaintenanceFeeBatch => {
                let day = r.read_u32()?;
                let count = r.read_u32_count(116)?;
                let mut sweeps = Vec::with_capacity(count);
                for _ in 0..count {
                    let acct_id = r.read_u128()?;
                    let tx = r.read_transfer()?;
                    sweeps.push((acct_id, tx));
                }
                self.apply_maintenance_fee_batch(day, sweeps)?;
            }
        }
        Ok(())
    }

    fn apply_committed_transfer_replay(&mut self, tx: Transfer) -> BankResult<()> {
        let debit_slot = *self.account_idx.get(&tx.debit_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::CorruptRecord,
                "replay transfer missing debit account",
            )
        })?;
        let credit_slot = *self.account_idx.get(&tx.credit_account_id).ok_or_else(|| {
            BankError::new(
                ErrorCode::CorruptRecord,
                "replay transfer missing credit account",
            )
        })?;

        let is_post = tx.flags.contains(TransferFlags::POST_PENDING);
        let is_void = tx.flags.contains(TransferFlags::VOID_PENDING);
        let is_pending = tx.flags.contains(TransferFlags::PENDING);
        let is_reversal = tx.flags.contains(TransferFlags::REVERSAL);

        if is_post {
            let orig_slot = *self.transfer_idx.get(&tx.pending_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::CorruptRecord,
                    "replay POST_PENDING missing original",
                )
            })?;
            let orig_amount = self.transfers[orig_slot as usize].amount;
            let orig_day =
                timestamp_to_business_day(self.transfers[orig_slot as usize].timestamp_ns);
            self.accounts[debit_slot as usize].balances.debits_pending = checked_sub_u128(
                self.accounts[debit_slot as usize].balances.debits_pending,
                orig_amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_pending = checked_sub_u128(
                self.accounts[credit_slot as usize].balances.credits_pending,
                orig_amount,
            )?;
            self.accounts[debit_slot as usize].balances.debits_posted = checked_add_u128(
                self.accounts[debit_slot as usize].balances.debits_posted,
                tx.amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_posted = checked_add_u128(
                self.accounts[credit_slot as usize].balances.credits_posted,
                tx.amount,
            )?;
            let orig_counted_daily = !self.transfers[orig_slot as usize]
                .flags
                .contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                && !transfer_code::is_system_reserved(self.transfers[orig_slot as usize].code)
                && self.transfers[orig_slot as usize].code != transfer_code::LOAN_DISBURSEMENT;
            let refund_unused = if orig_counted_daily {
                orig_amount.saturating_sub(tx.amount)
            } else {
                0
            };
            if refund_unused > 0 && self.accounts[debit_slot as usize].daily_debit_day == orig_day {
                let debit_cust_id = self.accounts[debit_slot as usize].customer_id;
                let da = &mut self.accounts[debit_slot as usize];
                da.daily_debit_used = da.daily_debit_used.saturating_sub(refund_unused);
                if debit_cust_id != 0
                    && let Some((d, used)) = self.customer_daily_debit.get_mut(&debit_cust_id)
                    && *d == orig_day
                {
                    *used = used.saturating_sub(refund_unused);
                }
            }
            self.transfers[orig_slot as usize].status = TransferStatus::PendingPosted;
            self.pending_transfers.remove(&tx.pending_id);
        } else if is_void {
            let orig_slot = *self.transfer_idx.get(&tx.pending_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::CorruptRecord,
                    "replay VOID_PENDING missing original",
                )
            })?;
            let orig_amount = self.transfers[orig_slot as usize].amount;
            let orig_day =
                timestamp_to_business_day(self.transfers[orig_slot as usize].timestamp_ns);
            let orig_counted_daily = !self.transfers[orig_slot as usize]
                .flags
                .contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                && !transfer_code::is_system_reserved(self.transfers[orig_slot as usize].code)
                && self.transfers[orig_slot as usize].code != transfer_code::LOAN_DISBURSEMENT;
            self.accounts[debit_slot as usize].balances.debits_pending = checked_sub_u128(
                self.accounts[debit_slot as usize].balances.debits_pending,
                orig_amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_pending = checked_sub_u128(
                self.accounts[credit_slot as usize].balances.credits_pending,
                orig_amount,
            )?;
            if orig_counted_daily && self.accounts[debit_slot as usize].daily_debit_day == orig_day
            {
                let debit_cust_id = self.accounts[debit_slot as usize].customer_id;
                let da = &mut self.accounts[debit_slot as usize];
                da.daily_debit_used = da.daily_debit_used.saturating_sub(orig_amount);
                if debit_cust_id != 0
                    && let Some((d, used)) = self.customer_daily_debit.get_mut(&debit_cust_id)
                    && *d == orig_day
                {
                    *used = used.saturating_sub(orig_amount);
                }
            }
            self.transfers[orig_slot as usize].status = TransferStatus::PendingVoided;
            self.pending_transfers.remove(&tx.pending_id);
        } else if is_reversal {
            self.accounts[debit_slot as usize].balances.debits_posted = checked_add_u128(
                self.accounts[debit_slot as usize].balances.debits_posted,
                tx.amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_posted = checked_add_u128(
                self.accounts[credit_slot as usize].balances.credits_posted,
                tx.amount,
            )?;
            if let Some(&orig_slot) = self.transfer_idx.get(&tx.pending_id) {
                self.transfers[orig_slot as usize].status = TransferStatus::Reversed;
            }
            self.reversals.insert(tx.pending_id, tx.id);
        } else if is_pending {
            self.accounts[debit_slot as usize].balances.debits_pending = checked_add_u128(
                self.accounts[debit_slot as usize].balances.debits_pending,
                tx.amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_pending = checked_add_u128(
                self.accounts[credit_slot as usize].balances.credits_pending,
                tx.amount,
            )?;
        } else {
            self.accounts[debit_slot as usize].balances.debits_posted = checked_add_u128(
                self.accounts[debit_slot as usize].balances.debits_posted,
                tx.amount,
            )?;
            self.accounts[credit_slot as usize].balances.credits_posted = checked_add_u128(
                self.accounts[credit_slot as usize].balances.credits_posted,
                tx.amount,
            )?;
        }

        // Exact parity with live execution via persisted `SYSTEM_EXEMPT_LIMITS` bit (R2-P0-13, R2-P1-02)
        let is_system_exempt = tx.flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
            || transfer_code::is_system_reserved(tx.code)
            || tx.code == transfer_code::LOAN_DISBURSEMENT;
        if !is_post && !is_void && !is_reversal && !is_system_exempt {
            let day = timestamp_to_business_day(tx.timestamp_ns);
            let debit_cust_id = self.accounts[debit_slot as usize].customer_id;
            let da = &mut self.accounts[debit_slot as usize];
            if da.daily_debit_day == day {
                da.daily_debit_used = da.daily_debit_used.saturating_add(tx.amount);
            } else {
                da.daily_debit_day = day;
                da.daily_debit_used = tx.amount;
            }
            if debit_cust_id != 0 {
                let prev_used = self
                    .customer_daily_debit
                    .get(&debit_cust_id)
                    .copied()
                    .filter(|(d, _)| *d == day)
                    .map(|(_, u)| u)
                    .unwrap_or(0);
                self.customer_daily_debit
                    .insert(debit_cust_id, (day, prev_used.saturating_add(tx.amount)));
            }
        }
        self.accounts[debit_slot as usize].updated_at_ns = tx.timestamp_ns;
        self.accounts[credit_slot as usize].updated_at_ns = tx.timestamp_ns;

        let mut dummy_undo = Vec::new();
        self.push_transfer_indexed(tx, is_pending, None, &mut dummy_undo);
        Ok(())
    }

    fn apply_expire_pending_ids(&mut self, ids: &[TransferId]) -> BankResult<()> {
        for &id in ids {
            let Some(&slot) = self.transfer_idx.get(&id) else {
                continue;
            };
            if self.transfers[slot as usize].status != TransferStatus::Pending {
                continue;
            }
            let amt = self.transfers[slot as usize].amount;
            let orig_day = timestamp_to_business_day(self.transfers[slot as usize].timestamp_ns);
            let debit_id = self.transfers[slot as usize].debit_account_id;
            let credit_id = self.transfers[slot as usize].credit_account_id;
            let d_slot = *self.account_idx.get(&debit_id).unwrap();
            let c_slot = *self.account_idx.get(&credit_id).unwrap();

            self.accounts[d_slot as usize].balances.debits_pending =
                checked_sub_u128(self.accounts[d_slot as usize].balances.debits_pending, amt)?;
            self.accounts[c_slot as usize].balances.credits_pending =
                checked_sub_u128(self.accounts[c_slot as usize].balances.credits_pending, amt)?;
            let orig_counted_daily = !self.transfers[slot as usize]
                .flags
                .contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
                && !transfer_code::is_system_reserved(self.transfers[slot as usize].code)
                && self.transfers[slot as usize].code != transfer_code::LOAN_DISBURSEMENT;
            // Refund expired pending hold back to daily debit usage ONLY if originally counted (R2-P0-13)
            let debit_cust_id = self.accounts[d_slot as usize].customer_id;
            if orig_counted_daily && self.accounts[d_slot as usize].daily_debit_day == orig_day {
                let da = &mut self.accounts[d_slot as usize];
                da.daily_debit_used = da.daily_debit_used.saturating_sub(amt);
                if debit_cust_id != 0
                    && let Some((d, used)) = self.customer_daily_debit.get_mut(&debit_cust_id)
                    && *d == orig_day
                {
                    *used = used.saturating_sub(amt);
                }
            }
            self.transfers[slot as usize].status = TransferStatus::PendingVoided;
            self.pending_transfers.remove(&id);
        }
        Ok(())
    }

    fn apply_accrue_interest_batch(
        &mut self,
        business_day: BusinessDay,
        accruals: &[(AccountId, u128)],
        ts: TimestampNs,
    ) -> BankResult<()> {
        for &(acct_id, delta_nano) in accruals {
            let &slot = self.account_idx.get(&acct_id).ok_or_else(|| {
                BankError::new(ErrorCode::CorruptRecord, "accrual replay missing account")
            })?;
            let acct = &mut self.accounts[slot as usize];
            acct.accrued_interest_nano = checked_add_u128(acct.accrued_interest_nano, delta_nano)?;
            acct.last_accrual_day = business_day;
            acct.updated_at_ns = ts;
        }
        Ok(())
    }

    fn apply_capitalize_interest_batch(
        &mut self,
        postings: Vec<(AccountId, u128, Transfer)>,
    ) -> BankResult<()> {
        for (acct_id, rem_nano, tx) in postings {
            let &slot = self.account_idx.get(&acct_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::CorruptRecord,
                    "capitalize replay missing account",
                )
            })?;
            self.accounts[slot as usize].accrued_interest_nano = rem_nano;
            self.apply_committed_transfer_replay(tx)?;
        }
        Ok(())
    }

    fn apply_maintenance_fee_batch(
        &mut self,
        business_day: BusinessDay,
        sweeps: Vec<(AccountId, Transfer)>,
    ) -> BankResult<()> {
        for (acct_id, tx) in sweeps {
            let &slot = self.account_idx.get(&acct_id).ok_or_else(|| {
                BankError::new(
                    ErrorCode::CorruptRecord,
                    "maintenance fee replay missing account",
                )
            })?;
            self.accounts[slot as usize].last_fee_day = business_day;
            self.apply_committed_transfer_replay(tx)?;
        }
        Ok(())
    }
}

/// Cryptographically collision-free 128-bit system Transfer ID for EOD
/// capitalization and maintenance fee sweeps (F-04: replaces 64-bit XOR fold).
fn make_system_transfer_id(
    tag: &[u8],
    business_day: BusinessDay,
    lsn: Lsn,
    batch_seq: u64,
    account_id: AccountId,
) -> TransferId {
    let mut h = Sha256::new();
    h.update(b"ANVIL_SYS_XFER_V2");
    h.update(tag);
    h.update(&business_day.to_le_bytes());
    h.update(&lsn.to_le_bytes());
    h.update(&batch_seq.to_le_bytes());
    h.update(&account_id.to_le_bytes());
    let digest = h.finalize();
    // Reserve high byte `0xFE` as internal system transfer namespace while keeping
    // 120 bits of cryptographic SHA-256 entropy (collision probability < 2^-120).
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[15] = 0xFE;
    u128::from_le_bytes(raw)
}

/// Atomically persist node fencing `(role, term)` metadata to `dir/meta.bin` (D-03).
fn persist_node_meta(dir: &Path, role: NodeRole) -> BankResult<()> {
    fs::create_dir_all(dir)?;
    let mut buf = [0u8; NODE_META_SIZE];
    buf[0..4].copy_from_slice(&NODE_META_MAGIC);
    buf[4] = NODE_META_VERSION;
    buf[5] = if role.is_primary() { 1 } else { 2 };
    buf[6..14].copy_from_slice(&role.term().to_le_bytes());
    let crc = crc32c(&buf[0..14]);
    buf[14..18].copy_from_slice(&crc.to_le_bytes());

    let tmp_path = dir.join("meta.bin.tmp");
    let final_path = dir.join("meta.bin");
    let mut f = File::create(&tmp_path)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, &final_path)?;
    fsync_dir(dir)?;
    Ok(())
}

/// Load and CRC32C-verify persisted node fencing `(role, term)` metadata if present.
fn load_node_meta(dir: &Path) -> BankResult<Option<NodeRole>> {
    let path = dir.join("meta.bin");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path)?;
    if raw.len() != NODE_META_SIZE || raw[0..4] != NODE_META_MAGIC || raw[4] != NODE_META_VERSION {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            format!("corrupt node metadata file '{}'", path.display()),
        ));
    }
    let stored_crc = u32::from_le_bytes(raw[14..18].try_into().unwrap());
    if crc32c(&raw[0..14]) != stored_crc {
        return Err(BankError::new(
            ErrorCode::ChecksumMismatch,
            format!("node metadata '{}' CRC32C mismatch", path.display()),
        ));
    }
    let term = u64::from_le_bytes(raw[6..14].try_into().unwrap());
    match raw[5] {
        1 => Ok(Some(NodeRole::Primary { term })),
        2 => Ok(Some(NodeRole::Follower { term })),
        v => Err(BankError::new(
            ErrorCode::CorruptRecord,
            format!("invalid node role byte {v} in meta.bin"),
        )),
    }
}

// ============================================================================
// Multi-Client Group-Commit Actor Service (`BankService`)
// ============================================================================

/// Command messages accepted by the single-threaded core banking actor.
pub enum EngineCommand {
    RegisterLedger {
        ledger_id: LedgerId,
        currency: Currency,
        reply: SyncSender<BankResult<()>>,
    },
    ListLedgers {
        reply: SyncSender<Vec<(LedgerId, Currency)>>,
    },
    CreateCustomer {
        input: CreateCustomerInput,
        reply: SyncSender<BankResult<Customer>>,
    },
    GetCustomer {
        id: CustomerId,
        reply: SyncSender<Option<Customer>>,
    },
    ListCustomers {
        reply: SyncSender<Vec<Customer>>,
    },
    ListCustomersPage {
        offset: usize,
        limit: usize,
        reply: SyncSender<(Vec<Customer>, bool)>,
    },
    UpdateCustomer {
        id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<Amount>,
        reply: SyncSender<BankResult<Customer>>,
    },
    CreateProduct {
        input: CreateProductInput,
        reply: SyncSender<BankResult<Product>>,
    },
    GetProduct {
        id: ProductId,
        reply: SyncSender<Option<Product>>,
    },
    ListProducts {
        reply: SyncSender<Vec<Product>>,
    },
    CreateAccount {
        input: CreateAccountInput,
        origin: ExecutionOrigin,
        reply: SyncSender<BankResult<Account>>,
    },
    UpsertMigratedAccount {
        account: Account,
        reply: SyncSender<BankResult<Account>>,
    },
    GetAccount {
        id: AccountId,
        reply: SyncSender<Option<Account>>,
    },
    ListAccounts {
        reply: SyncSender<Vec<Account>>,
    },
    ListAccountsPage {
        offset: usize,
        limit: usize,
        bucket_filter: Option<(u16, u16)>,
        required_flags: AccountFlags,
        reply: SyncSender<(Vec<Account>, bool)>,
    },
    UpdateAccount {
        id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<Amount>,
        min_balance: Option<Amount>,
        max_single_debit: Option<Amount>,
        reply: SyncSender<BankResult<Account>>,
    },
    SubmitTransfers {
        inputs: Vec<TransferInput>,
        reply: SyncSender<BankResult<Vec<TransferOutcome>>>,
    },
    SubmitCrossShardTransfers {
        inputs: Vec<TransferInput>,
        reply: SyncSender<BankResult<Vec<TransferOutcome>>>,
    },
    SubmitSystemTransfers {
        inputs: Vec<TransferInput>,
        reply: SyncSender<BankResult<Vec<TransferOutcome>>>,
    },
    SubmitTransferWithFee {
        principal: TransferInput,
        fee_transfer_id: TransferId,
        reply: SyncSender<BankResult<(Vec<TransferOutcome>, Amount)>>,
    },
    GetTransfer {
        id: TransferId,
        reply: SyncSender<BankResult<Option<Transfer>>>,
    },
    DisburseLoan {
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
        reply: SyncSender<BankResult<TransferOutcome>>,
    },
    RepayLoan {
        principal_tx_id: TransferId,
        interest_tx_id: TransferId,
        source_account_id: AccountId,
        loan_account_id: AccountId,
        principal_amount: Amount,
        interest_amount: Amount,
        memo: FixedStr<64>,
        reply: SyncSender<BankResult<Vec<TransferOutcome>>>,
    },
    LoanSchedule {
        principal: Amount,
        annual_rate_ppm: RatePpm,
        term_months: u32,
        reply: SyncSender<BankResult<LoanAmortizationSchedule>>,
    },
    GetStatement {
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
        reply: SyncSender<BankResult<AccountStatement>>,
    },
    TrialBalance {
        reply: SyncSender<BankResult<TrialBalanceReport>>,
    },
    RunEod {
        options: EodOptions,
        reply: SyncSender<BankResult<EodReport>>,
    },
    CreateSnapshot {
        reply: SyncSender<BankResult<PathBuf>>,
    },
    VerifyIntegrity {
        reply: SyncSender<BankResult<IntegrityReport>>,
    },
    Metrics {
        reply: SyncSender<EngineMetrics>,
    },
    ApplyReplicatedFrames {
        leader_term: u64,
        raw_frames: Vec<Vec<u8>>,
        reply: SyncSender<BankResult<Lsn>>,
    },
    PromoteToPrimary {
        new_term: u64,
        reply: SyncSender<BankResult<()>>,
    },
    DemoteToFollower {
        new_term: u64,
        reply: SyncSender<BankResult<()>>,
    },
    SpillColdStorage {
        retain_recent: usize,
        reply: SyncSender<BankResult<u64>>,
    },
    CompactColdStorage {
        reply: SyncSender<BankResult<Option<u64>>>,
    },
    PruneWal {
        reply: SyncSender<BankResult<usize>>,
    },
    AckCdcLsn {
        acked_lsn: Lsn,
        reply: SyncSender<BankResult<u64>>,
    },
    GetHotTransfersAfterLsn {
        account_id: AccountId,
        after_lsn: Lsn,
        reply: SyncSender<BankResult<Vec<Transfer>>>,
    },
    Shutdown {
        checkpoint: bool,
        reply: SyncSender<BankResult<()>>,
    },
}

/// Cloneable thread-safe handle communicating with the single-threaded
/// group-commit core banking actor, with optional RPO=0 `SyncQuorum` waiting.
#[derive(Clone)]
pub struct BankClient {
    tx: SyncSender<EngineCommand>,
    repl_hub: Arc<ReplicationHub>,
    repl_policy: ReplicationPolicy,
}

impl BankClient {
    pub fn replication_hub(&self) -> Arc<ReplicationHub> {
        Arc::clone(&self.repl_hub)
    }

    fn wait_quorum_if_enabled(&self) -> BankResult<()> {
        if self.repl_policy.min_sync_replicas == 0 {
            return Ok(());
        }
        let target_lsn = self.metrics()?.last_lsn;
        self.repl_hub.wait_for_quorum(
            target_lsn,
            self.repl_policy.min_sync_replicas,
            self.repl_policy.quorum_timeout,
        )
    }

    fn wait_quorum_for_lsn(&self, target_lsn: Lsn) -> BankResult<()> {
        if self.repl_policy.min_sync_replicas == 0 || target_lsn == 0 {
            return Ok(());
        }
        self.repl_hub.wait_for_quorum(
            target_lsn,
            self.repl_policy.min_sync_replicas,
            self.repl_policy.quorum_timeout,
        )
    }
    fn send_cmd(&self, cmd: EngineCommand) -> BankResult<()> {
        self.tx.send(cmd).map_err(|_| {
            BankError::new(
                ErrorCode::EngineShuttingDown,
                "core banking engine thread has stopped",
            )
        })
    }

    pub fn register_ledger(&self, ledger_id: LedgerId, currency: Currency) -> BankResult<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::RegisterLedger {
            ledger_id,
            currency,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()
    }

    pub fn list_ledgers(&self) -> BankResult<Vec<(LedgerId, Currency)>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListLedgers { reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn create_customer(&self, input: CreateCustomerInput) -> BankResult<Customer> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::CreateCustomer { input, reply })?;
        let c = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(c)
    }

    pub fn get_customer(&self, id: CustomerId) -> BankResult<Option<Customer>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetCustomer { id, reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn list_customers(&self) -> BankResult<Vec<Customer>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListCustomers { reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn list_customers_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> BankResult<(Vec<Customer>, bool)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListCustomersPage {
            offset,
            limit,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn update_customer(
        &self,
        id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<Amount>,
    ) -> BankResult<Customer> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::UpdateCustomer {
            id,
            status,
            kyc_tier,
            daily_debit_limit,
            reply,
        })?;
        let c = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(c)
    }

    pub fn create_product(&self, input: CreateProductInput) -> BankResult<Product> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::CreateProduct { input, reply })?;
        let p = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(p)
    }

    pub fn get_product(&self, id: ProductId) -> BankResult<Option<Product>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetProduct { id, reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn list_products(&self) -> BankResult<Vec<Product>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListProducts { reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn create_account(&self, input: CreateAccountInput) -> BankResult<Account> {
        self.create_account_with_origin(input, ExecutionOrigin::System)
    }

    pub fn create_account_with_origin(
        &self,
        input: CreateAccountInput,
        origin: ExecutionOrigin,
    ) -> BankResult<Account> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::CreateAccount {
            input,
            origin,
            reply,
        })?;
        let a = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(a)
    }

    pub fn upsert_migrated_account(&self, account: Account) -> BankResult<Account> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::UpsertMigratedAccount { account, reply })?;
        let a = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(a)
    }

    pub fn get_account(&self, id: AccountId) -> BankResult<Option<Account>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetAccount { id, reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn list_accounts(&self) -> BankResult<Vec<Account>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListAccounts { reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn list_accounts_page(
        &self,
        offset: usize,
        limit: usize,
        bucket_filter: Option<(u16, u16)>,
        required_flags: AccountFlags,
    ) -> BankResult<(Vec<Account>, bool)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ListAccountsPage {
            offset,
            limit,
            bucket_filter,
            required_flags,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn update_account(
        &self,
        id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<Amount>,
        min_balance: Option<Amount>,
        max_single_debit: Option<Amount>,
    ) -> BankResult<Account> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::UpdateAccount {
            id,
            flags,
            overdraft_limit,
            min_balance,
            max_single_debit,
            reply,
        })?;
        let a = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(a)
    }

    fn max_outcome_lsn(outcomes: &[TransferOutcome]) -> Lsn {
        // Wait for SyncQuorum on BOTH newly Committed AND IdempotentExists transfers
        // so retrying a prior QuorumTimeout transfer still blocks until quorum-durable (D-01)!
        outcomes
            .iter()
            .filter_map(|o| match o {
                TransferOutcome::Committed { lsn, .. }
                | TransferOutcome::IdempotentExists { lsn, .. } => Some(*lsn),
                TransferOutcome::Rejected { .. } => None,
            })
            .max()
            .unwrap_or(0)
    }

    pub fn submit_transfers(&self, inputs: Vec<TransferInput>) -> BankResult<Vec<TransferOutcome>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::SubmitTransfers { inputs, reply })?;
        let outcomes = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            self.wait_quorum_for_lsn(Self::max_outcome_lsn(&outcomes))?;
        }
        Ok(outcomes)
    }

    pub fn submit_cross_shard_transfers(
        &self,
        inputs: Vec<TransferInput>,
    ) -> BankResult<Vec<TransferOutcome>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::SubmitCrossShardTransfers { inputs, reply })?;
        let outcomes = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            self.wait_quorum_for_lsn(Self::max_outcome_lsn(&outcomes))?;
        }
        Ok(outcomes)
    }

    pub fn submit_system_transfers(
        &self,
        inputs: Vec<TransferInput>,
    ) -> BankResult<Vec<TransferOutcome>> {
        let has_void = inputs
            .iter()
            .any(|i| i.flags.contains(TransferFlags::VOID_PENDING));
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::SubmitSystemTransfers { inputs, reply })?;
        let outcomes = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            let max_lsn = Self::max_outcome_lsn(&outcomes);
            if max_lsn > 0 {
                self.wait_quorum_for_lsn(max_lsn)?;
            }
            // Wait for SyncQuorum on durable `RecordAbortPendingTombstone` frames too (R3-P1-01)!
            if has_void
                && outcomes.iter().any(|o| {
                    matches!(
                        o,
                        TransferOutcome::Rejected {
                            code: ErrorCode::TransferNotFound,
                            ..
                        }
                    )
                })
            {
                self.wait_quorum_if_enabled()?;
            }
        }
        Ok(outcomes)
    }

    pub fn submit_transfer_with_fee(
        &self,
        principal: TransferInput,
        fee_transfer_id: TransferId,
    ) -> BankResult<(Vec<TransferOutcome>, Amount)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::SubmitTransferWithFee {
            principal,
            fee_transfer_id,
            reply,
        })?;
        let (outcomes, fee) = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            self.wait_quorum_for_lsn(Self::max_outcome_lsn(&outcomes))?;
        }
        Ok((outcomes, fee))
    }

    pub fn get_transfer(&self, id: TransferId) -> BankResult<Option<Transfer>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetTransfer { id, reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn disburse_loan(
        &self,
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<TransferOutcome> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::DisburseLoan {
            transfer_id,
            loan_account_id,
            target_account_id,
            amount,
            memo,
            reply,
        })?;
        let outcome = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            let lsn = Self::max_outcome_lsn(std::slice::from_ref(&outcome));
            self.wait_quorum_for_lsn(lsn)?;
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn repay_loan(
        &self,
        principal_tx_id: TransferId,
        interest_tx_id: TransferId,
        source_account_id: AccountId,
        loan_account_id: AccountId,
        principal_amount: Amount,
        interest_amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<Vec<TransferOutcome>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::RepayLoan {
            principal_tx_id,
            interest_tx_id,
            source_account_id,
            loan_account_id,
            principal_amount,
            interest_amount,
            memo,
            reply,
        })?;
        let outcomes = rx.recv().map_err(|_| shutdown_err())??;
        if self.repl_policy.min_sync_replicas > 0 {
            self.wait_quorum_for_lsn(Self::max_outcome_lsn(&outcomes))?;
        }
        Ok(outcomes)
    }

    /// Stateless fixed-point loan amortization calculation executes directly on
    /// the caller thread (never serializes or HOL-blocks the `anvil-core` actor, A-04).
    pub fn loan_schedule(
        &self,
        principal: Amount,
        annual_rate_ppm: RatePpm,
        term_months: u32,
    ) -> BankResult<LoanAmortizationSchedule> {
        generate_loan_schedule(principal, annual_rate_ppm, term_months)
    }

    pub fn get_statement(
        &self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetStatement {
            account_id,
            from_ts_ns,
            to_ts_ns,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn trial_balance(&self) -> BankResult<TrialBalanceReport> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::TrialBalance { reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn run_eod(&self, options: EodOptions) -> BankResult<EodReport> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::RunEod { options, reply })?;
        let report = rx.recv().map_err(|_| shutdown_err())??;
        self.wait_quorum_if_enabled()?;
        Ok(report)
    }

    pub fn create_snapshot(&self) -> BankResult<PathBuf> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::CreateSnapshot { reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn verify_integrity(&self) -> BankResult<IntegrityReport> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::VerifyIntegrity { reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn metrics(&self) -> BankResult<EngineMetrics> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::Metrics { reply })?;
        rx.recv().map_err(|_| shutdown_err())
    }

    pub fn apply_replicated_frames(
        &self,
        leader_term: u64,
        raw_frames: Vec<Vec<u8>>,
    ) -> BankResult<Lsn> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::ApplyReplicatedFrames {
            leader_term,
            raw_frames,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn promote_to_primary(&self, new_term: u64) -> BankResult<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::PromoteToPrimary { new_term, reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn demote_to_follower(&self, new_term: u64) -> BankResult<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::DemoteToFollower { new_term, reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn spill_cold_storage(&self, retain_recent: usize) -> BankResult<u64> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::SpillColdStorage {
            retain_recent,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn compact_cold_storage(&self) -> BankResult<Option<u64>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::CompactColdStorage { reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn prune_wal(&self) -> BankResult<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::PruneWal { reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn ack_cdc_lsn(&self, acked_lsn: Lsn) -> BankResult<u64> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::AckCdcLsn { acked_lsn, reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn get_hot_transfers_after_lsn(
        &self,
        account_id: AccountId,
        after_lsn: Lsn,
    ) -> BankResult<Vec<Transfer>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::GetHotTransfersAfterLsn {
            account_id,
            after_lsn,
            reply,
        })?;
        rx.recv().map_err(|_| shutdown_err())?
    }

    pub fn shutdown(&self, checkpoint: bool) -> BankResult<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(EngineCommand::Shutdown { checkpoint, reply })?;
        rx.recv().map_err(|_| shutdown_err())?
    }
}

fn shutdown_err() -> BankError {
    BankError::new(
        ErrorCode::EngineShuttingDown,
        "core banking engine channel closed",
    )
}

/// Owns the dedicated core-banking thread with group-commit batching.
pub struct BankService {
    client: BankClient,
    handle: Option<JoinHandle<()>>,
}

impl BankService {
    /// Start the core banking engine on a dedicated OS thread with bounded
    /// backpressure (`channel_bound`) and group-commit coalescing (`max_group_commit`).
    pub fn start(
        engine: CoreBankEngine,
        channel_bound: usize,
        max_group_commit: usize,
    ) -> BankResult<Self> {
        let (tx, rx) = mpsc::sync_channel::<EngineCommand>(channel_bound.max(64));
        let max_group = max_group_commit.max(1);
        let repl_hub = engine.replication_hub();
        let repl_policy = engine.replication_policy();

        let handle = thread::Builder::new()
            .name("anvil-core".to_string())
            .spawn(move || {
                let mut engine = engine;
                let mut pending_cmds: VecDeque<EngineCommand> = VecDeque::with_capacity(max_group);
                let mut deferred_reads: VecDeque<EngineCommand> =
                    VecDeque::with_capacity(max_group);
                let mut transfer_inputs: Vec<(Vec<TransferInput>, ExecutionOrigin)> =
                    Vec::with_capacity(max_group);
                let mut transfer_replies: Vec<SyncSender<BankResult<Vec<TransferOutcome>>>> =
                    Vec::with_capacity(max_group);

                let is_pure_read = |c: &EngineCommand| {
                    matches!(
                        c,
                        EngineCommand::ListLedgers { .. }
                            | EngineCommand::GetCustomer { .. }
                            | EngineCommand::ListCustomers { .. }
                            | EngineCommand::ListCustomersPage { .. }
                            | EngineCommand::GetProduct { .. }
                            | EngineCommand::ListProducts { .. }
                            | EngineCommand::GetAccount { .. }
                            | EngineCommand::ListAccounts { .. }
                            | EngineCommand::ListAccountsPage { .. }
                            | EngineCommand::GetTransfer { .. }
                            | EngineCommand::GetStatement { .. }
                            | EngineCommand::TrialBalance { .. }
                            | EngineCommand::Metrics { .. }
                            | EngineCommand::GetHotTransfersAfterLsn { .. }
                    )
                };

                while let Ok(first) = rx.recv() {
                    pending_cmds.push_back(first);
                    while pending_cmds.len() < max_group {
                        match rx.try_recv() {
                            Ok(cmd) => pending_cmds.push_back(cmd),
                            Err(_) => break,
                        }
                    }

                    let mut should_exit = false;
                    while let Some(front) = pending_cmds.pop_front() {
                        // Partition drained wave (A-04): coalesce ALL `SubmitTransfers` /
                        // `SubmitSystemTransfers` commands up to the next non-read barrier
                        // into ONE group-commit fsync, serving interleaved concurrent reads
                        // immediately after (preserves strict linearizability + full coalescing!).
                        if matches!(
                            front,
                            EngineCommand::SubmitTransfers { .. }
                                | EngineCommand::SubmitCrossShardTransfers { .. }
                                | EngineCommand::SubmitSystemTransfers { .. }
                        ) {
                            transfer_inputs.clear();
                            transfer_replies.clear();
                            deferred_reads.clear();

                            match front {
                                EngineCommand::SubmitTransfers { inputs, reply } => {
                                    transfer_inputs.push((inputs, ExecutionOrigin::Client));
                                    transfer_replies.push(reply);
                                }
                                EngineCommand::SubmitCrossShardTransfers { inputs, reply } => {
                                    transfer_inputs
                                        .push((inputs, ExecutionOrigin::ClientCrossShard));
                                    transfer_replies.push(reply);
                                }
                                EngineCommand::SubmitSystemTransfers { inputs, reply } => {
                                    transfer_inputs.push((inputs, ExecutionOrigin::System));
                                    transfer_replies.push(reply);
                                }
                                _ => unreachable!(),
                            }

                            while let Some(peek) = pending_cmds.front() {
                                if matches!(
                                    peek,
                                    EngineCommand::SubmitTransfers { .. }
                                        | EngineCommand::SubmitCrossShardTransfers { .. }
                                        | EngineCommand::SubmitSystemTransfers { .. }
                                ) {
                                    match pending_cmds.pop_front().unwrap() {
                                        EngineCommand::SubmitTransfers { inputs, reply } => {
                                            transfer_inputs.push((inputs, ExecutionOrigin::Client));
                                            transfer_replies.push(reply);
                                        }
                                        EngineCommand::SubmitCrossShardTransfers {
                                            inputs,
                                            reply,
                                        } => {
                                            transfer_inputs
                                                .push((inputs, ExecutionOrigin::ClientCrossShard));
                                            transfer_replies.push(reply);
                                        }
                                        EngineCommand::SubmitSystemTransfers { inputs, reply } => {
                                            transfer_inputs.push((inputs, ExecutionOrigin::System));
                                            transfer_replies.push(reply);
                                        }
                                        _ => unreachable!(),
                                    }
                                } else if is_pure_read(peek) {
                                    deferred_reads.push_back(pending_cmds.pop_front().unwrap());
                                } else {
                                    // Stop coalescing across DDL/admin mutation barriers
                                    break;
                                }
                            }

                            let batch_results = engine.submit_transfer_groups(&transfer_inputs);
                            for (reply, res) in transfer_replies.drain(..).zip(batch_results) {
                                let _ = reply.send(res);
                            }
                            // Re-prepend deferred concurrent reads right after this write wave
                            while let Some(r_cmd) = deferred_reads.pop_back() {
                                pending_cmds.push_front(r_cmd);
                            }
                            continue;
                        }

                        match front {
                            EngineCommand::RegisterLedger {
                                ledger_id,
                                currency,
                                reply,
                            } => {
                                let _ = reply.send(engine.register_ledger(ledger_id, currency));
                            }
                            EngineCommand::ListLedgers { reply } => {
                                let _ = reply.send(engine.list_ledgers());
                            }
                            EngineCommand::CreateCustomer { input, reply } => {
                                let _ = reply.send(engine.create_customer(input));
                            }
                            EngineCommand::GetCustomer { id, reply } => {
                                let _ = reply.send(engine.get_customer(id).cloned());
                            }
                            EngineCommand::ListCustomers { reply } => {
                                let _ = reply.send(engine.list_customers().to_vec());
                            }
                            EngineCommand::ListCustomersPage {
                                offset,
                                limit,
                                reply,
                            } => {
                                let _ = reply.send(engine.list_customers_page(offset, limit));
                            }
                            EngineCommand::UpdateCustomer {
                                id,
                                status,
                                kyc_tier,
                                daily_debit_limit,
                                reply,
                            } => {
                                let _ = reply.send(engine.update_customer(
                                    id,
                                    status,
                                    kyc_tier,
                                    daily_debit_limit,
                                ));
                            }
                            EngineCommand::CreateProduct { input, reply } => {
                                let _ = reply.send(engine.create_product(input));
                            }
                            EngineCommand::GetProduct { id, reply } => {
                                let _ = reply.send(engine.get_product(id).cloned());
                            }
                            EngineCommand::ListProducts { reply } => {
                                let _ = reply.send(engine.list_products().to_vec());
                            }
                            EngineCommand::CreateAccount {
                                input,
                                origin,
                                reply,
                            } => {
                                let _ =
                                    reply.send(engine.create_account_with_origin(input, origin));
                            }
                            EngineCommand::UpsertMigratedAccount { account, reply } => {
                                let _ = reply.send(engine.upsert_migrated_account(account));
                            }
                            EngineCommand::GetAccount { id, reply } => {
                                let _ = reply.send(engine.get_account(id).cloned());
                            }
                            EngineCommand::ListAccounts { reply } => {
                                let _ = reply.send(engine.list_accounts().to_vec());
                            }
                            EngineCommand::ListAccountsPage {
                                offset,
                                limit,
                                bucket_filter,
                                required_flags,
                                reply,
                            } => {
                                let _ = reply.send(engine.list_accounts_page(
                                    offset,
                                    limit,
                                    bucket_filter,
                                    required_flags,
                                ));
                            }
                            EngineCommand::UpdateAccount {
                                id,
                                flags,
                                overdraft_limit,
                                min_balance,
                                max_single_debit,
                                reply,
                            } => {
                                let _ = reply.send(engine.update_account(
                                    id,
                                    flags,
                                    overdraft_limit,
                                    min_balance,
                                    max_single_debit,
                                ));
                            }
                            EngineCommand::SubmitTransfers { .. }
                            | EngineCommand::SubmitCrossShardTransfers { .. }
                            | EngineCommand::SubmitSystemTransfers { .. } => unreachable!(),
                            EngineCommand::SubmitTransferWithFee {
                                principal,
                                fee_transfer_id,
                                reply,
                            } => {
                                let _ =
                                    reply.send(engine.submit_transfer_with_product_fee(
                                        principal,
                                        fee_transfer_id,
                                    ));
                            }
                            EngineCommand::GetTransfer { id, reply } => {
                                let _ = reply.send(engine.lookup_transfer(id));
                            }
                            EngineCommand::DisburseLoan {
                                transfer_id,
                                loan_account_id,
                                target_account_id,
                                amount,
                                memo,
                                reply,
                            } => {
                                let _ = reply.send(engine.disburse_loan(
                                    transfer_id,
                                    loan_account_id,
                                    target_account_id,
                                    amount,
                                    memo,
                                ));
                            }
                            EngineCommand::RepayLoan {
                                principal_tx_id,
                                interest_tx_id,
                                source_account_id,
                                loan_account_id,
                                principal_amount,
                                interest_amount,
                                memo,
                                reply,
                            } => {
                                let _ = reply.send(engine.repay_loan(
                                    principal_tx_id,
                                    interest_tx_id,
                                    source_account_id,
                                    loan_account_id,
                                    principal_amount,
                                    interest_amount,
                                    memo,
                                ));
                            }
                            EngineCommand::LoanSchedule {
                                principal,
                                annual_rate_ppm,
                                term_months,
                                reply,
                            } => {
                                let _ = reply.send(engine.loan_schedule(
                                    principal,
                                    annual_rate_ppm,
                                    term_months,
                                ));
                            }
                            EngineCommand::GetStatement {
                                account_id,
                                from_ts_ns,
                                to_ts_ns,
                                reply,
                            } => {
                                let _ = reply
                                    .send(engine.get_statement(account_id, from_ts_ns, to_ts_ns));
                            }
                            EngineCommand::TrialBalance { reply } => {
                                let _ = reply.send(engine.trial_balance());
                            }
                            EngineCommand::RunEod { options, reply } => {
                                let _ = reply.send(engine.run_eod(options));
                            }
                            EngineCommand::CreateSnapshot { reply } => {
                                let _ = reply.send(engine.create_snapshot());
                            }
                            EngineCommand::VerifyIntegrity { reply } => {
                                let _ = reply.send(engine.verify_integrity());
                            }
                            EngineCommand::Metrics { reply } => {
                                let _ = reply.send(engine.metrics());
                            }
                            EngineCommand::ApplyReplicatedFrames {
                                leader_term,
                                raw_frames,
                                reply,
                            } => {
                                let _ = reply.send(
                                    engine.apply_replicated_wal_frames(leader_term, &raw_frames),
                                );
                            }
                            EngineCommand::PromoteToPrimary { new_term, reply } => {
                                let _ = reply.send(engine.promote_to_primary(new_term));
                            }
                            EngineCommand::DemoteToFollower { new_term, reply } => {
                                let _ = reply.send(engine.demote_to_follower(new_term));
                            }
                            EngineCommand::SpillColdStorage {
                                retain_recent,
                                reply,
                            } => {
                                let _ =
                                    reply.send(engine.spill_hot_transfers_to_cold(retain_recent));
                            }
                            EngineCommand::CompactColdStorage { reply } => {
                                let _ = reply.send(engine.compact_cold_tables());
                            }
                            EngineCommand::PruneWal { reply } => {
                                let _ = reply.send(engine.prune_wal());
                            }
                            EngineCommand::AckCdcLsn { acked_lsn, reply } => {
                                let _ = reply.send(engine.ack_cdc_lsn(acked_lsn));
                            }
                            EngineCommand::GetHotTransfersAfterLsn {
                                account_id,
                                after_lsn,
                                reply,
                            } => {
                                let _ = reply.send(
                                    engine.get_hot_transfers_after_lsn(account_id, after_lsn),
                                );
                            }
                            EngineCommand::Shutdown { checkpoint, reply } => {
                                engine.repl_hub.close();
                                let res = if checkpoint && engine.config.data_dir.is_some() {
                                    engine.create_snapshot().map(|_| ())
                                } else if let Some(wal) = &mut engine.wal {
                                    wal.sync_all()
                                } else {
                                    Ok(())
                                };
                                let _ = reply.send(res);
                                should_exit = true;
                                break;
                            }
                        }
                    }

                    if should_exit {
                        break;
                    }
                }
            })?;

        Ok(Self {
            client: BankClient {
                tx,
                repl_hub,
                repl_policy,
            },
            handle: Some(handle),
        })
    }

    pub fn client(&self) -> BankClient {
        self.client.clone()
    }

    pub fn replication_hub(&self) -> Arc<ReplicationHub> {
        self.client.replication_hub()
    }

    pub fn shutdown(mut self, checkpoint: bool) -> BankResult<()> {
        let res = self.client.shutdown(checkpoint);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        res
    }
}

impl Drop for BankService {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = self.client.shutdown(false);
            let _ = h.join();
        }
    }
}

/// Normalize a newly committed `Transfer` back to its immutable creation-time `TransferStatus`
/// before WAL serialization so same-batch `[PENDING, POST_PENDING/VOID_PENDING]` or
/// `[Posted, REVERSAL]` sequences NEVER write mutated post-settlement statuses into WAL
/// (which would cause PostgreSQL CDC CTEs to skip settlement, R3-P0-02).
fn creation_time_transfer_for_wal(tx: &Transfer) -> Transfer {
    let mut copy = tx.clone();
    copy.status = if tx.flags.contains(TransferFlags::PENDING) {
        TransferStatus::Pending
    } else if tx.flags.contains(TransferFlags::VOID_PENDING) {
        TransferStatus::VoidRecord
    } else {
        TransferStatus::Posted
    };
    copy
}
