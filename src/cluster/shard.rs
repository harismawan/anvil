//! Elastic Horizontal Sharding Router + Hardened mTLS/RBAC Shard Endpoints +
//! Online Virtual-Bucket Resharding + Automatic Primary->Follower Failover +
//! Crash-Safe Durable Two-Phase Commit (2PC) Cross-Shard Coordinator.
//!
//! # Second-Pass Hardening Guarantees
//! - **`R2-P0-06` (Durable Bucket Fence)**: `BucketGate` fences any bucket with an unresolved
//!   `active_migration` across crashes/errors until `recover_in_flight_migration()` completes.
//! - **`R2-P0-07` & `R2-P1-07` (Atomic 2PC Migration + Lossless Metadata)**: Online bucket
//!   migrations execute via 2PC (`PENDING` -> `POST_PENDING`/`VOID_PENDING`) using
//!   `transfer_code::SHARD_MIGRATION`, preserve `accrued_interest_nano` / `last_accrual_day` /
//!   `last_fee_day` / `daily_debit_*` / `CLOSED` tombstones via `upsert_migrated_account`, and
//!   route through `with_shard_failover`.
//! - **`R2-P0-08` (Zero Double-Spend Across Migrations)**: `CoordinatorLog` checks 2PC AND
//!   routed local-transfer idempotency fingerprints BEFORE `d_shard == c_shard`.
//! - **`R2-P0-09` (Non-Destructive Topology Reload)**: `ShardedCluster::new` NEVER silently
//!   overwrites `cluster-topo.bin` on mismatch; `open_with_remote_template` automatically
//!   reconstructs dynamically added remote shards on router restart.
//! - **`R2-P0-10` (Fenced Failover & Demotion)**: Rejects stale zombie Primaries (`m.term <=
//!   current_topo_term`), forbids term regression, demotes old Primary on forced failover via
//!   `DemoteToFollower`, and detects `wal_poisoned` Primaries.
//! - **`R2-P0-11` (Race-Free Connection Pool)**: `RemotePoolState` guards `(active_idx, pool_gen,
//!   conns)` under ONE `Mutex` and drops any `desynced` socket.
//! - **`R2-P0-13` (Cross-Shard Compliance)**: 2PC Phase 1 executes via `submit_cross_shard_transfers`
//!   (`ExecutionOrigin::ClientCrossShard`), enforcing customer active status, KYC limits & `max_single_debit`.
//! - **`R2-P1-02`, `R2-P1-08`, `R2-P1-11`**: Paginated shard enumeration (`list_accounts_page` /
//!   `list_customers_page`), serialized DDL (`schema_lock`), clone-persist-swap topology commits,
//!   and single-buffer rollback/poisoned `CoordinatorLog` with `fsync_dir`.

use crate::cdc::pg_wire::{PgConfig, PgPool};
use crate::cdc::postgres::{PostgresSink, build_hybrid_ryow_statement};
use crate::cluster::topology::{
    ClusterTopology, DEFAULT_VIRTUAL_BUCKETS, InFlightBucketMigration, MigratingAccountPlan,
    ShardGroupMeta,
};
use crate::domain::account::{Account, AccountFlags, AccountType, CreateAccountInput};
use crate::domain::customer::{CreateCustomerInput, Customer, CustomerStatus, KycTier};
use crate::domain::eod::TrialBalanceReport;
use crate::domain::fee::compose_linked_transfer_with_fee;
use crate::domain::product::{CreateProductInput, Product};
use crate::domain::statement::AccountStatement;
use crate::domain::transfer::{
    Transfer, TransferFlags, TransferInput, TransferStatus, transfer_code,
};
use crate::engine::{
    BankClient, EngineMetrics, ExecutionOrigin, MAX_TRANSFER_BATCH_SIZE, TransferOutcome,
};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{FastMap, Sha256, crc32c, crc32c_update};
use crate::protocol::binary::BinaryClient;
use crate::protocol::{NetEndpoint, canonical_socket_addr};
use crate::storage::codec::{BinReader, BinWriter};
use crate::storage::wal::{acquire_dir_lock, fsync_dir};
use crate::types::{
    AccountId, Amount, Currency, CustomerId, FixedStr, I256, LedgerId, Lsn, ProductId,
    SignedAmount, TimestampNs, TransferId, checked_add_u128, now_ns, signed_diff_u128,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

const COORD_MAGIC: [u8; 4] = *b"A2PC";
const COORD_LOCAL_MAGIC: [u8; 4] = *b"ALOC";
const COORD_VERSION: u8 = 1;
const MAX_COORD_RECORD_BYTES: usize = 1024 * 1024;
const PAGE_LIMIT: u32 = 1_024;

/// Reserved System GL AccountId prefix for Inter-Shard Clearing Transit accounts.
pub const TRANSIT_GL_PREFIX: u128 = 0xFFFF_0000_0000_0000_0000_0000_0000_0000;
const TRANSIT_GL_MASK: u128 = 0xFFFF_0000_0000_0000_0000_0000_0000_0000;

/// Reserved high-byte namespace for 2PC Coordinator generated leg TransferIds (`0xFD..`).
pub const COORD_LEG_NAMESPACE_BYTE: u8 = 0xFD;

/// Reserved high-byte namespace for Online Bucket Migration leg TransferIds (`0xFC..`).
pub const MIGRATION_LEG_NAMESPACE_BYTE: u8 = 0xFC;

#[inline]
pub const fn is_transit_gl_account(account_id: AccountId) -> bool {
    (account_id & TRANSIT_GL_MASK) == TRANSIT_GL_PREFIX
}

#[inline]
pub const fn is_reserved_coord_leg_id(tx_id: TransferId) -> bool {
    let hi = tx_id.to_le_bytes()[15];
    hi == COORD_LEG_NAMESPACE_BYTE || hi == MIGRATION_LEG_NAMESPACE_BYTE
}

#[inline]
pub const fn transit_gl_account_id(ledger_id: LedgerId) -> AccountId {
    TRANSIT_GL_PREFIX | (ledger_id as u128)
}

#[inline]
pub const fn splitmix_account_id(account_id: AccountId) -> u64 {
    let mut x =
        (account_id as u64) ^ ((account_id >> 64) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
pub const fn bucket_of_account(account_id: AccountId, num_buckets: u16) -> u16 {
    (splitmix_account_id(account_id) % (num_buckets as u64)) as u16
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardStrategy {
    Modulo,
    Hash,
    VirtualBuckets { num_buckets: u16 },
}

impl ShardStrategy {
    pub const fn virtual_buckets_default() -> Self {
        Self::VirtualBuckets {
            num_buckets: DEFAULT_VIRTUAL_BUCKETS,
        }
    }

    pub const fn kind_code(self) -> u8 {
        match self {
            Self::Modulo => 0,
            Self::Hash => 1,
            Self::VirtualBuckets { .. } => 2,
        }
    }

    pub const fn num_buckets(self) -> u16 {
        match self {
            Self::VirtualBuckets { num_buckets } => num_buckets,
            _ => 0,
        }
    }

    #[inline]
    pub fn route(self, account_id: AccountId, num_shards: usize) -> usize {
        debug_assert!(num_shards > 0);
        match self {
            Self::Modulo => (account_id as usize) % num_shards,
            Self::Hash => (splitmix_account_id(account_id) as usize) % num_shards,
            Self::VirtualBuckets { num_buckets } => {
                (bucket_of_account(account_id, num_buckets.max(1)) as usize) % num_shards
            }
        }
    }
}

// ============================================================================
// Hardened ShardEndpoint (TLS 1.3 / mTLS + RBAC + Generation-Safe HA Pool)
// ============================================================================

#[derive(Clone)]
pub struct RemoteShardConfig {
    pub addrs: Vec<NetEndpoint>,
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub server_name: Option<String>,
    pub auth_token: Option<String>,
    /// Optional per-connect IP allowlist (defeats DNS-rebinding SSRF on dynamically added shards).
    pub allowed_ips: Option<Vec<IpAddr>>,
}

impl RemoteShardConfig {
    pub fn single(addr: SocketAddr) -> Self {
        Self::single_endpoint(NetEndpoint::from_socket_addr_raw(addr))
    }

    pub fn ha(addrs: Vec<SocketAddr>) -> Self {
        Self::ha_endpoints(
            addrs
                .into_iter()
                .map(NetEndpoint::from_socket_addr_raw)
                .collect(),
        )
    }

    pub fn single_endpoint(ep: NetEndpoint) -> Self {
        Self {
            addrs: vec![ep],
            tls: None,
            server_name: None,
            auth_token: None,
            allowed_ips: None,
        }
    }

    pub fn ha_endpoints(eps: Vec<NetEndpoint>) -> Self {
        Self {
            addrs: eps,
            tls: None,
            server_name: None,
            auth_token: None,
            allowed_ips: None,
        }
    }

    pub fn with_tls(
        mut self,
        tls: Arc<rustls::ClientConfig>,
        server_name: impl Into<String>,
    ) -> Self {
        self.tls = Some(tls);
        self.server_name = Some(server_name.into());
        self
    }

    pub fn with_tls_opt_sni(
        mut self,
        tls: Arc<rustls::ClientConfig>,
        server_name: Option<String>,
    ) -> Self {
        self.tls = Some(tls);
        self.server_name = server_name;
        self
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    pub fn with_allowed_ips(mut self, allowed_ips: Option<Vec<IpAddr>>) -> Self {
        self.allowed_ips = allowed_ips;
        self
    }
}

/// Template used by `ShardedCluster::open_with_remote_template` to reconstruct
/// dynamically added remote shards from persisted `cluster-topo.bin` on restart (R2-P0-09).
#[derive(Clone, Default)]
pub struct RemoteShardTemplate {
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub server_name: Option<String>,
    pub auth_token: Option<String>,
    pub allowed_ips: Option<Vec<IpAddr>>,
}

/// Generation-tagged connection pool state for remote shard endpoints (R2-P0-11).
pub struct RemotePoolState {
    active_idx: usize,
    pool_gen: u64,
    conns: Vec<BinaryClient>,
}

pub enum ShardEndpoint {
    Local(BankClient),
    LocalHa {
        nodes: Vec<BankClient>,
        active_idx: Mutex<usize>,
    },
    Remote {
        config: RemoteShardConfig,
        pool: Mutex<RemotePoolState>,
    },
}

impl ShardEndpoint {
    pub fn local(client: BankClient) -> Self {
        Self::Local(client)
    }

    pub fn local_ha(nodes: Vec<BankClient>) -> BankResult<Self> {
        if nodes.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "ShardEndpoint::local_ha requires at least 1 node",
            ));
        }
        Ok(Self::LocalHa {
            nodes,
            active_idx: Mutex::new(0),
        })
    }

    pub fn remote(addr: SocketAddr) -> Self {
        Self::Remote {
            config: RemoteShardConfig::single(addr),
            pool: Mutex::new(RemotePoolState {
                active_idx: 0,
                pool_gen: 1,
                conns: Vec::with_capacity(8),
            }),
        }
    }

    pub fn remote_with_config(config: RemoteShardConfig) -> BankResult<Self> {
        if config.addrs.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "RemoteShardConfig requires at least 1 replica address",
            ));
        }
        for ep in &config.addrs {
            ep.validate()?;
        }
        // Reject duplicate replica addresses within a single shard group (D-P2-03)
        for i in 0..config.addrs.len() {
            if config.addrs[i + 1..].contains(&config.addrs[i]) {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "duplicate replica address '{}' inside shard replica list",
                        config.addrs[i]
                    ),
                ));
            }
        }
        Ok(Self::Remote {
            config,
            pool: Mutex::new(RemotePoolState {
                active_idx: 0,
                pool_gen: 1,
                conns: Vec::with_capacity(8),
            }),
        })
    }

    pub fn replica_endpoint(&self, idx: usize) -> Option<NetEndpoint> {
        match self {
            Self::Remote { config, .. } => config.addrs.get(idx).cloned(),
            Self::Local(_) | Self::LocalHa { .. } => None,
        }
    }

    pub fn replica_endpoints(&self) -> Vec<NetEndpoint> {
        match self {
            Self::Remote { config, .. } => config.addrs.clone(),
            Self::Local(_) | Self::LocalHa { .. } => Vec::new(),
        }
    }

    pub fn replica_socket_addr(&self, idx: usize) -> Option<SocketAddr> {
        self.replica_endpoint(idx)
            .and_then(|ep| ep.socket_addr_literal())
    }

    pub fn replica_count(&self) -> usize {
        match self {
            Self::Local(_) => 1,
            Self::LocalHa { nodes, .. } => nodes.len(),
            Self::Remote { config, .. } => config.addrs.len(),
        }
    }

    pub fn active_primary_idx(&self) -> usize {
        match self {
            Self::Local(_) => 0,
            Self::LocalHa { active_idx, .. } => *active_idx.lock().unwrap(),
            Self::Remote { pool, .. } => pool.lock().unwrap().active_idx,
        }
    }

    pub fn replica_addr_strings(&self) -> Vec<String> {
        match self {
            Self::Local(_) | Self::LocalHa { .. } => Vec::new(),
            Self::Remote { config, .. } => config.addrs.iter().map(|a| a.to_string()).collect(),
        }
    }

    pub fn active_addr_string(&self) -> String {
        match self {
            Self::Local(_) => "local://in-process".to_string(),
            Self::LocalHa { active_idx, .. } => {
                format!("local-ha://replica-{}", *active_idx.lock().unwrap())
            }
            Self::Remote { config, pool } => {
                let idx = pool.lock().unwrap().active_idx;
                config
                    .addrs
                    .get(idx)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            }
        }
    }

    /// Atomically switch active primary index, increment `pool_gen`, and flush all stale
    /// connections under ONE lock (eliminates TOCTOU pool poisoning, R2-P0-11).
    pub fn switch_primary(&self, new_idx: usize) -> BankResult<()> {
        if new_idx >= self.replica_count() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "replica index {new_idx} out of range (count={})",
                    self.replica_count()
                ),
            ));
        }
        match self {
            Self::Local(_) => Ok(()),
            Self::LocalHa { active_idx, .. } => {
                *active_idx.lock().unwrap() = new_idx;
                Ok(())
            }
            Self::Remote { pool, .. } => {
                let mut st = pool.lock().unwrap();
                st.active_idx = new_idx;
                st.pool_gen = st.pool_gen.wrapping_add(1);
                st.conns.clear();
                Ok(())
            }
        }
    }

    fn connect_remote_idx(
        cfg: &RemoteShardConfig,
        idx: usize,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> BankResult<BinaryClient> {
        let ep = &cfg.addrs[idx];
        let mut client = if let Some(tls_cfg) = &cfg.tls {
            BinaryClient::connect_tls_endpoint(
                ep,
                cfg.server_name.as_deref(),
                Arc::clone(tls_cfg),
                connect_timeout,
                io_timeout,
                cfg.allowed_ips.as_deref(),
            )
            .map_err(|e| {
                if e.code == ErrorCode::Forbidden {
                    e
                } else {
                    BankError::new(
                        ErrorCode::ShardUnavailable,
                        format!("TLS connect to shard {ep} failed: {e}"),
                    )
                }
            })?
        } else {
            BinaryClient::connect_endpoint(
                ep,
                connect_timeout,
                io_timeout,
                cfg.allowed_ips.as_deref(),
            )
            .map_err(|e| {
                if e.code == ErrorCode::Forbidden {
                    e
                } else {
                    BankError::new(
                        ErrorCode::ShardUnavailable,
                        format!("connect to shard {ep} failed: {e}"),
                    )
                }
            })?
        };
        if let Some(tok) = &cfg.auth_token {
            client.authenticate(tok)?;
        }
        Ok(client)
    }

    fn active_local_client(&self) -> Option<BankClient> {
        match self {
            Self::Local(c) => Some(c.clone()),
            Self::LocalHa { nodes, active_idx } => {
                let idx = *active_idx.lock().unwrap();
                nodes.get(idx).cloned()
            }
            Self::Remote { .. } => None,
        }
    }

    fn with_remote<T, F>(&self, mut f: F) -> BankResult<T>
    where
        F: FnMut(&mut BinaryClient) -> BankResult<T>,
    {
        let Self::Remote { config, pool } = self else {
            unreachable!()
        };
        let (target_idx, conn_gen, maybe_cli) = {
            let mut st = pool.lock().unwrap();
            (st.active_idx, st.pool_gen, st.conns.pop())
        };
        let mut client = match maybe_cli {
            Some(c) if !c.is_desynced() => c,
            _ => Self::connect_remote_idx(
                config,
                target_idx,
                Duration::from_secs(3),
                Duration::from_secs(30),
            )?,
        };

        match f(&mut client) {
            Ok(v) => {
                if !client.is_desynced() {
                    let mut st = pool.lock().unwrap();
                    if st.pool_gen == conn_gen && st.active_idx == target_idx {
                        st.conns.push(client);
                    }
                }
                Ok(v)
            }
            // Retry once on client-side transport disconnect (`is_desynced()` is strictly false
            // on remote server WAL-poisoned `StorageIo` wire errors, D-P2-01 / N-P1-03)!
            Err(e)
                if client.is_desynced()
                    && matches!(e.code, ErrorCode::ShardUnavailable | ErrorCode::StorageIo) =>
            {
                let (cur_idx, cur_gen) = {
                    let st = pool.lock().unwrap();
                    (st.active_idx, st.pool_gen)
                };
                let mut fresh = Self::connect_remote_idx(
                    config,
                    cur_idx,
                    Duration::from_secs(3),
                    Duration::from_secs(30),
                )?;
                let r = f(&mut fresh);
                if !fresh.is_desynced() {
                    let mut st = pool.lock().unwrap();
                    if st.pool_gen == cur_gen && st.active_idx == cur_idx {
                        st.conns.push(fresh);
                    }
                }
                r
            }
            Err(e) => {
                // CRITICAL (R2-P1-02): NEVER return a desynced connection back into `pool`!
                if !client.is_desynced() {
                    let mut st = pool.lock().unwrap();
                    if st.pool_gen == conn_gen && st.active_idx == target_idx {
                        st.conns.push(client);
                    }
                }
                Err(e)
            }
        }
    }

    /// Fast-timeout health probe for a specific replica index (`0..replica_count()`).
    pub fn probe_replica_metrics(&self, replica_idx: usize) -> BankResult<EngineMetrics> {
        match self {
            Self::Local(c) => {
                if replica_idx != 0 {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                c.metrics()
            }
            Self::LocalHa { nodes, .. } => {
                let node = nodes.get(replica_idx).ok_or_else(|| {
                    BankError::new(ErrorCode::InvalidInput, "invalid replica index")
                })?;
                node.metrics()
            }
            Self::Remote { config, .. } => {
                if replica_idx >= config.addrs.len() {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                let mut cli = Self::connect_remote_idx(
                    config,
                    replica_idx,
                    Duration::from_millis(1_500),
                    Duration::from_secs(3),
                )?;
                cli.metrics()
            }
        }
    }

    pub fn promote_replica(&self, replica_idx: usize, new_term: u64) -> BankResult<()> {
        match self {
            Self::Local(c) => {
                if replica_idx != 0 {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                c.promote_to_primary(new_term)
            }
            Self::LocalHa { nodes, .. } => {
                let node = nodes.get(replica_idx).ok_or_else(|| {
                    BankError::new(ErrorCode::InvalidInput, "invalid replica index")
                })?;
                node.promote_to_primary(new_term)
            }
            Self::Remote { config, .. } => {
                if replica_idx >= config.addrs.len() {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                let mut cli = Self::connect_remote_idx(
                    config,
                    replica_idx,
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                )?;
                cli.promote_to_primary(new_term)
            }
        }
    }

    pub fn demote_replica(&self, replica_idx: usize, new_term: u64) -> BankResult<()> {
        match self {
            Self::Local(c) => {
                if replica_idx != 0 {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                c.demote_to_follower(new_term)
            }
            Self::LocalHa { nodes, .. } => {
                let node = nodes.get(replica_idx).ok_or_else(|| {
                    BankError::new(ErrorCode::InvalidInput, "invalid replica index")
                })?;
                node.demote_to_follower(new_term)
            }
            Self::Remote { config, .. } => {
                if replica_idx >= config.addrs.len() {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                let mut cli = Self::connect_remote_idx(
                    config,
                    replica_idx,
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                )?;
                cli.demote_to_follower(new_term)
            }
        }
    }

    pub fn follow_leader_replica(
        &self,
        replica_idx: usize,
        new_term: u64,
        leader_addr: SocketAddr,
    ) -> BankResult<()> {
        let ep = NetEndpoint::from_socket_addr(leader_addr)?;
        self.follow_leader_replica_endpoint(replica_idx, new_term, &ep)
    }

    pub fn follow_leader_replica_endpoint(
        &self,
        replica_idx: usize,
        new_term: u64,
        leader_ep: &NetEndpoint,
    ) -> BankResult<()> {
        match self {
            Self::Local(_) | Self::LocalHa { .. } => self.demote_replica(replica_idx, new_term),
            Self::Remote { config, .. } => {
                if replica_idx >= config.addrs.len() {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "invalid replica index",
                    ));
                }
                let mut cli = Self::connect_remote_idx(
                    config,
                    replica_idx,
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                )?;
                cli.follow_leader_endpoint(new_term, leader_ep)
            }
        }
    }

    pub fn ping(&self) -> BankResult<()> {
        if let Some(c) = self.active_local_client() {
            c.metrics().map(|_| ())
        } else {
            self.with_remote(|c| c.ping())
        }
    }

    pub fn register_ledger(&self, ledger_id: LedgerId, currency: Currency) -> BankResult<()> {
        if let Some(c) = self.active_local_client() {
            c.register_ledger(ledger_id, currency)
        } else {
            self.with_remote(|c| c.register_ledger(ledger_id, currency))
        }
    }

    pub fn list_ledgers(&self) -> BankResult<Vec<(LedgerId, Currency)>> {
        if let Some(c) = self.active_local_client() {
            c.list_ledgers()
        } else {
            self.with_remote(|c| c.list_ledgers())
        }
    }

    pub fn create_customer(&self, input: &CreateCustomerInput) -> BankResult<Customer> {
        if let Some(c) = self.active_local_client() {
            c.create_customer(input.clone())
        } else {
            self.with_remote(|c| c.create_customer(input))
        }
    }

    pub fn update_customer(
        &self,
        id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<Amount>,
    ) -> BankResult<Customer> {
        if let Some(c) = self.active_local_client() {
            c.update_customer(id, status, kyc_tier, daily_debit_limit)
        } else {
            self.with_remote(|c| c.update_customer(id, status, kyc_tier, daily_debit_limit))
        }
    }

    pub fn list_all_customers(&self) -> BankResult<Vec<Customer>> {
        if let Some(c) = self.active_local_client() {
            return c.list_customers();
        }
        let mut out = Vec::new();
        let mut offset = 0u32;
        loop {
            let (page, has_more) =
                self.with_remote(|c| c.list_customers_page(offset, PAGE_LIMIT))?;
            let n = page.len() as u32;
            out.extend(page);
            if !has_more || n == 0 {
                break;
            }
            offset = offset.saturating_add(n);
        }
        Ok(out)
    }

    pub fn create_product(&self, input: &CreateProductInput) -> BankResult<Product> {
        if let Some(c) = self.active_local_client() {
            c.create_product(input.clone())
        } else {
            self.with_remote(|c| c.create_product(input))
        }
    }

    pub fn list_products(&self) -> BankResult<Vec<Product>> {
        if let Some(c) = self.active_local_client() {
            c.list_products()
        } else {
            self.with_remote(|c| c.list_products())
        }
    }

    pub fn create_account(&self, input: &CreateAccountInput) -> BankResult<Account> {
        self.create_account_with_origin(input, ExecutionOrigin::System)
    }

    pub fn create_account_with_origin(
        &self,
        input: &CreateAccountInput,
        origin: ExecutionOrigin,
    ) -> BankResult<Account> {
        // Mirror R3-P0-01 client constraints BEFORE remote admin-token dispatch so
        // remote Router -> Shard links cannot bypass engine-level client guardrails!
        if origin != ExecutionOrigin::System {
            if input.flags.has_system_reserved() {
                return Err(BankError::new(
                    ErrorCode::Forbidden,
                    "client account creation cannot set IS_SYSTEM_GL, SYSTEM_TRANSIT, or MIGRATED",
                ));
            }
            if is_transit_gl_account(input.id) {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "account id lies in reserved Inter-Shard TRANSIT_GL range",
                ));
            }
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
        if let Some(c) = self.active_local_client() {
            c.create_account_with_origin(input.clone(), origin)
        } else {
            if origin != ExecutionOrigin::System && input.product_id != 0 {
                let prod = self.with_remote(|c| c.get_product(input.product_id))?;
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
            self.with_remote(|c| c.create_account(input))
        }
    }

    pub fn upsert_migrated_account(&self, acct: &Account) -> BankResult<Account> {
        if let Some(c) = self.active_local_client() {
            c.upsert_migrated_account(acct.clone())
        } else {
            self.with_remote(|c| c.upsert_migrated_account(acct))
        }
    }

    pub fn get_account(&self, id: AccountId) -> BankResult<Account> {
        if let Some(c) = self.active_local_client() {
            c.get_account(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::AccountNotFound,
                    format!("account {id} not found"),
                )
            })
        } else {
            self.with_remote(|c| c.get_account(id))
        }
    }

    pub fn get_transfer(&self, id: TransferId) -> BankResult<Transfer> {
        if let Some(c) = self.active_local_client() {
            c.get_transfer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::TransferNotFound,
                    format!("transfer {id} not found"),
                )
            })
        } else {
            self.with_remote(|c| c.get_transfer(id))
        }
    }

    pub fn get_customer(&self, id: CustomerId) -> BankResult<Customer> {
        if let Some(c) = self.active_local_client() {
            c.get_customer(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::CustomerNotFound,
                    format!("customer {id} not found"),
                )
            })
        } else {
            self.with_remote(|c| c.get_customer(id))
        }
    }

    pub fn get_product(&self, id: ProductId) -> BankResult<Product> {
        if let Some(c) = self.active_local_client() {
            c.get_product(id)?.ok_or_else(|| {
                BankError::new(
                    ErrorCode::ProductNotFound,
                    format!("product {id} not found"),
                )
            })
        } else {
            self.with_remote(|c| c.get_product(id))
        }
    }

    pub fn get_account_statement(
        &self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        if let Some(c) = self.active_local_client() {
            c.get_statement(account_id, from_ts_ns, to_ts_ns)
        } else {
            self.with_remote(|c| c.get_account_statement(account_id, from_ts_ns, to_ts_ns))
        }
    }

    pub fn get_hot_transfers_after_lsn(
        &self,
        account_id: AccountId,
        after_lsn: Lsn,
    ) -> BankResult<Vec<Transfer>> {
        if let Some(c) = self.active_local_client() {
            c.get_hot_transfers_after_lsn(account_id, after_lsn)
        } else {
            self.with_remote(|c| c.get_hot_transfers_after_lsn(account_id, after_lsn))
        }
    }

    pub fn disburse_loan(
        &self,
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<TransferOutcome> {
        if let Some(c) = self.active_local_client() {
            c.disburse_loan(
                transfer_id,
                loan_account_id,
                target_account_id,
                amount,
                memo,
            )
        } else {
            self.with_remote(|c| {
                c.disburse_loan(
                    transfer_id,
                    loan_account_id,
                    target_account_id,
                    amount,
                    memo,
                )
            })
        }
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
        if let Some(c) = self.active_local_client() {
            c.repay_loan(
                principal_tx_id,
                interest_tx_id,
                source_account_id,
                loan_account_id,
                principal_amount,
                interest_amount,
                memo,
            )
        } else {
            self.with_remote(|c| {
                c.repay_loan(
                    principal_tx_id,
                    interest_tx_id,
                    source_account_id,
                    loan_account_id,
                    principal_amount,
                    interest_amount,
                    memo,
                )
            })
        }
    }

    pub fn submit_transfer_with_fee(
        &self,
        principal: &TransferInput,
        fee_transfer_id: TransferId,
    ) -> BankResult<(Vec<TransferOutcome>, Amount)> {
        if let Some(c) = self.active_local_client() {
            c.submit_transfer_with_fee(principal.clone(), fee_transfer_id)
        } else {
            self.with_remote(|c| c.submit_transfer_with_fee(principal, fee_transfer_id))
        }
    }

    pub fn update_account(
        &self,
        id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<Amount>,
        min_balance: Option<Amount>,
        max_single_debit: Option<Amount>,
    ) -> BankResult<Account> {
        if let Some(c) = self.active_local_client() {
            c.update_account(id, flags, overdraft_limit, min_balance, max_single_debit)
        } else {
            self.with_remote(|c| {
                c.update_account(id, flags, overdraft_limit, min_balance, max_single_debit)
            })
        }
    }

    /// Paginated filtered account enumeration (never hits 16 MiB wire cap at scale, R2-P1-02).
    pub fn list_all_accounts_filtered(
        &self,
        bucket_filter: Option<(u16, u16)>,
        required_flags: AccountFlags,
    ) -> BankResult<Vec<Account>> {
        if let Some(c) = self.active_local_client() {
            let mut out = Vec::new();
            let mut offset = 0usize;
            loop {
                let (page, has_more) = c.list_accounts_page(
                    offset,
                    PAGE_LIMIT as usize,
                    bucket_filter,
                    required_flags,
                )?;
                let n = page.len();
                out.extend(page);
                if !has_more || n == 0 {
                    break;
                }
                offset += n;
            }
            return Ok(out);
        }
        let mut out = Vec::new();
        let mut offset = 0u32;
        loop {
            let (page, has_more) = self.with_remote(|c| {
                c.list_accounts_page(offset, PAGE_LIMIT, bucket_filter, required_flags)
            })?;
            let n = page.len() as u32;
            out.extend(page);
            if !has_more || n == 0 {
                break;
            }
            offset = offset.saturating_add(n);
        }
        Ok(out)
    }

    pub fn submit_transfers(&self, inputs: &[TransferInput]) -> BankResult<Vec<TransferOutcome>> {
        if let Some(c) = self.active_local_client() {
            c.submit_transfers(inputs.to_vec())
        } else {
            self.with_remote(|c| c.submit_transfers(inputs))
        }
    }

    /// Cross-shard 2PC Phase 1 clearing submission: permits `SYSTEM_TRANSIT` counterparty
    /// while STILL enforcing customer active status, KYC daily limit, and `max_single_debit` (R2-P0-13).
    pub fn submit_cross_shard_transfers(
        &self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        if let Some(c) = self.active_local_client() {
            c.submit_cross_shard_transfers(inputs.to_vec())
        } else {
            self.with_remote(|c| c.submit_cross_shard_transfers(inputs))
        }
    }

    pub fn submit_system_transfers(
        &self,
        inputs: &[TransferInput],
    ) -> BankResult<Vec<TransferOutcome>> {
        if let Some(c) = self.active_local_client() {
            c.submit_system_transfers(inputs.to_vec())
        } else {
            self.with_remote(|c| c.submit_system_transfers(inputs))
        }
    }

    pub fn trial_balance(&self) -> BankResult<TrialBalanceReport> {
        if let Some(c) = self.active_local_client() {
            c.trial_balance()
        } else {
            self.with_remote(|c| c.trial_balance())
        }
    }

    pub fn metrics(&self) -> BankResult<EngineMetrics> {
        if let Some(c) = self.active_local_client() {
            c.metrics()
        } else {
            self.with_remote(|c| c.metrics())
        }
    }

    pub fn promote_to_primary(&self, new_term: u64) -> BankResult<()> {
        if let Some(c) = self.active_local_client() {
            c.promote_to_primary(new_term)
        } else {
            self.with_remote(|c| c.promote_to_primary(new_term))
        }
    }
}

// ============================================================================
// Crash-Safe Durable 2PC + Routed-Idempotency Coordinator WAL (`CoordinatorLog`)
// ============================================================================

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordTxState {
    Preparing = 1,
    Committing = 2,
    Committed = 3,
    Aborting = 4,
    Aborted = 5,
}

impl CoordTxState {
    fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Preparing),
            2 => Ok(Self::Committing),
            3 => Ok(Self::Committed),
            4 => Ok(Self::Aborting),
            5 => Ok(Self::Aborted),
            _ => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("invalid CoordTxState: {v}"),
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoordTxRecord {
    pub tx_id: TransferId,
    pub state: CoordTxState,
    pub debit_shard: u32,
    pub credit_shard: u32,
    pub debit_account_id: AccountId,
    pub credit_account_id: AccountId,
    pub ledger_id: LedgerId,
    pub amount: Amount,
    pub code: u16,
    pub memo: FixedStr<64>,
    pub debit_prepare_id: TransferId,
    pub credit_prepare_id: TransferId,
    pub debit_post_id: TransferId,
    pub credit_post_id: TransferId,
    pub debit_void_id: TransferId,
    pub credit_void_id: TransferId,
    pub timestamp_ns: u64,
}

impl CoordTxRecord {
    fn from_input(input: &TransferInput, debit_shard: usize, credit_shard: usize) -> Self {
        Self {
            tx_id: input.id,
            state: CoordTxState::Preparing,
            debit_shard: debit_shard as u32,
            credit_shard: credit_shard as u32,
            debit_account_id: input.debit_account_id,
            credit_account_id: input.credit_account_id,
            ledger_id: input.ledger_id,
            amount: input.amount,
            code: input.code,
            memo: input.memo,
            debit_prepare_id: derive_leg_id(input.id, b"PREP_D"),
            credit_prepare_id: derive_leg_id(input.id, b"PREP_C"),
            debit_post_id: derive_leg_id(input.id, b"POST_D"),
            credit_post_id: derive_leg_id(input.id, b"POST_C"),
            debit_void_id: derive_leg_id(input.id, b"VOID_D"),
            credit_void_id: derive_leg_id(input.id, b"VOID_C"),
            timestamp_ns: now_ns(),
        }
    }

    fn matches_input(&self, input: &TransferInput) -> bool {
        self.tx_id == input.id
            && self.debit_account_id == input.debit_account_id
            && self.credit_account_id == input.credit_account_id
            && self.ledger_id == input.ledger_id
            && self.amount == input.amount
            && self.code == input.code
            && input.flags == TransferFlags::NONE
            && input.pending_id == 0
            && input.timeout_secs == 0
    }

    fn encode(&self, w: &mut BinWriter) {
        w.write_u128(self.tx_id);
        w.write_u8(self.state as u8);
        w.write_u32(self.debit_shard);
        w.write_u32(self.credit_shard);
        w.write_u128(self.debit_account_id);
        w.write_u128(self.credit_account_id);
        w.write_u32(self.ledger_id);
        w.write_u128(self.amount);
        w.write_u16(self.code);
        w.write_fixed_str(&self.memo);
        w.write_u128(self.debit_prepare_id);
        w.write_u128(self.credit_prepare_id);
        w.write_u128(self.debit_post_id);
        w.write_u128(self.credit_post_id);
        w.write_u128(self.debit_void_id);
        w.write_u128(self.credit_void_id);
        w.write_u64(self.timestamp_ns);
    }

    fn decode(r: &mut BinReader<'_>) -> BankResult<Self> {
        Ok(Self {
            tx_id: r.read_u128()?,
            state: CoordTxState::from_u8(r.read_u8()?)?,
            debit_shard: r.read_u32()?,
            credit_shard: r.read_u32()?,
            debit_account_id: r.read_u128()?,
            credit_account_id: r.read_u128()?,
            ledger_id: r.read_u32()?,
            amount: r.read_u128()?,
            code: r.read_u16()?,
            memo: r.read_fixed_str::<64>()?,
            debit_prepare_id: r.read_u128()?,
            credit_prepare_id: r.read_u128()?,
            debit_post_id: r.read_u128()?,
            credit_post_id: r.read_u128()?,
            debit_void_id: r.read_u128()?,
            credit_void_id: r.read_u128()?,
            timestamp_ns: r.read_u64()?,
        })
    }
}

/// Lifecycle state of a write-ahead routed local transfer in `VirtualBuckets` clusters (D-P0-02).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTxState {
    /// Persisted write-ahead BEFORE submitting to `origin_shard`; crash retries probe
    /// `origin_shard` first so migrated retries can NEVER double-spend!
    Intent = 1,
    /// Durably committed on `origin_shard`.
    Committed = 2,
    /// Rejected without committing on `origin_shard` (clears the intent entry).
    Rejected = 3,
}

impl LocalTxState {
    fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Intent),
            2 => Ok(Self::Committed),
            3 => Ok(Self::Rejected),
            _ => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("unknown LocalTxState discriminant: {v}"),
            )),
        }
    }
}

/// Compact durable write-ahead record for routed local transfers in `VirtualBuckets` clusters,
/// eliminating `Local -> Cross-Shard` and `Local -> Local` double-spends even across crashes
/// and online bucket migrations (R2-P0-08, D-P0-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalRoutedRecord {
    pub tx_id: TransferId,
    pub state: LocalTxState,
    pub origin_shard: u32,
    pub fingerprint: [u8; 16],
    pub lsn: Lsn,
    pub amount: Amount,
    pub status: TransferStatus,
}

impl LocalRoutedRecord {
    fn encode(&self, w: &mut BinWriter) {
        w.write_u128(self.tx_id);
        w.write_u8(self.state as u8);
        w.write_u32(self.origin_shard);
        w.write_bytes(&self.fingerprint);
        w.write_u64(self.lsn);
        w.write_u128(self.amount);
        w.write_u8(self.status as u8);
    }

    fn decode(r: &mut BinReader<'_>) -> BankResult<Self> {
        match r.remaining() {
            // Backward compatibility: legacy v1 ALOC payload is exact 57 bytes (committed-only).
            57 => {
                let tx_id = r.read_u128()?;
                let fp_bytes = r.read_exact(16)?;
                let mut fingerprint = [0u8; 16];
                fingerprint.copy_from_slice(fp_bytes);
                let lsn = r.read_u64()?;
                let amount = r.read_u128()?;
                let status = TransferStatus::from_u8(r.read_u8()?)?;
                Ok(Self {
                    tx_id,
                    state: LocalTxState::Committed,
                    origin_shard: 0,
                    fingerprint,
                    lsn,
                    amount,
                    status,
                })
            }
            // Current v2 ALOC payload is exact 62 bytes.
            62 => {
                let tx_id = r.read_u128()?;
                let state = LocalTxState::from_u8(r.read_u8()?)?;
                let origin_shard = r.read_u32()?;
                let fp_bytes = r.read_exact(16)?;
                let mut fingerprint = [0u8; 16];
                fingerprint.copy_from_slice(fp_bytes);
                let lsn = r.read_u64()?;
                let amount = r.read_u128()?;
                let status = TransferStatus::from_u8(r.read_u8()?)?;
                Ok(Self {
                    tx_id,
                    state,
                    origin_shard,
                    fingerprint,
                    lsn,
                    amount,
                    status,
                })
            }
            n => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("corrupt ALOC record payload length {n} (expected 57 or 62)"),
            )),
        }
    }
}

fn derive_leg_id(tx_id: TransferId, domain_tag: &[u8]) -> TransferId {
    let mut h = Sha256::new();
    h.update(b"ANVIL_2PC_LEG_V2");
    h.update(domain_tag);
    h.update(&tx_id.to_le_bytes());
    let digest = h.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[15] = COORD_LEG_NAMESPACE_BYTE;
    u128::from_le_bytes(raw)
}

fn derive_migration_leg_id(
    migration_epoch: u64,
    account_id: AccountId,
    domain_tag: &[u8],
) -> TransferId {
    let mut h = Sha256::new();
    h.update(b"ANVIL_MIG_LEG_V1");
    h.update(domain_tag);
    h.update(&migration_epoch.to_le_bytes());
    h.update(&account_id.to_le_bytes());
    let digest = h.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[15] = MIGRATION_LEG_NAMESPACE_BYTE;
    u128::from_le_bytes(raw)
}

struct CoordFile {
    file: File,
    file_size: u64,
    dirty_unsynced: bool,
}

struct PendingCoordWrite {
    seq: u64,
    bytes: Vec<u8>,
    force_sync: bool,
    tx_update: Option<CoordTxRecord>,
    local_updates: Vec<LocalRoutedRecord>,
}

struct CoordLogState {
    poisoned: bool,
    flushing: bool,
    next_seq: u64,
    flushed_seq: u64,
    pending: Vec<PendingCoordWrite>,
    failed_seqs: HashMap<u64, (ErrorCode, String)>,
    records: FastMap<TransferId, CoordTxRecord>,
    local_records: FastMap<TransferId, LocalRoutedRecord>,
}

struct CoordLeaderGuard<'a> {
    log: &'a CoordinatorLog,
    finished: bool,
    in_flight_range: Option<(u64, u64)>,
}

impl Drop for CoordLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut st = self.log.state.lock().unwrap_or_else(|e| e.into_inner());
            st.poisoned = true;
            if let Some((min_seq, max_seq)) = self.in_flight_range {
                for seq in min_seq..=max_seq {
                    st.failed_seqs.insert(
                        seq,
                        (
                            ErrorCode::StorageIo,
                            "CoordinatorLog leader panicked during group-commit flush".to_string(),
                        ),
                    );
                }
                st.flushed_seq = st.flushed_seq.max(max_seq);
            }
            st.flushing = false;
            self.log.cv.notify_all();
        }
    }
}

/// Durable CRC32C-protected append-only log for 2PC coordinator decisions & routed
/// local-transfer idempotency fingerprints, featuring exclusive OS `LOCK`, `fsync_dir`
/// on creation, Leader-Follower group-commit `fdatasync`, single-buffer write with
/// truncate rollback, and I/O poisoning (D-05, R2-P1-11).
pub struct CoordinatorLog {
    _lock_file: Option<File>,
    io_file: Mutex<Option<CoordFile>>,
    sync_on_write: bool,
    state: Mutex<CoordLogState>,
    cv: Condvar,
}

impl CoordinatorLog {
    pub fn open(dir: Option<&Path>, sync_on_write: bool) -> BankResult<Self> {
        let mut records = FastMap::with_capacity(256);
        let mut local_records = FastMap::with_capacity(1_024);

        let (lock_file, file) = if let Some(d) = dir {
            let lock = acquire_dir_lock(d)?;
            let path = d.join("coord-2pc.log");
            let existed = path.exists();
            let mut valid_end = 0usize;
            if existed {
                let raw = fs::read(&path)?;
                let mut pos = 0usize;
                while pos + 13 <= raw.len() {
                    let magic = &raw[pos..pos + 4];
                    let is_2pc = magic == COORD_MAGIC;
                    let is_loc = magic == COORD_LOCAL_MAGIC;
                    if (!is_2pc && !is_loc) || raw[pos + 4] != COORD_VERSION {
                        if raw[pos..].iter().all(|&b| b == 0) {
                            break;
                        }
                        return Err(BankError::new(
                            ErrorCode::CorruptRecord,
                            "corrupt 2PC coordinator log magic/version",
                        ));
                    }
                    let len =
                        u32::from_le_bytes(raw[pos + 5..pos + 9].try_into().unwrap()) as usize;
                    if len > MAX_COORD_RECORD_BYTES {
                        return Err(BankError::new(
                            ErrorCode::CorruptRecord,
                            format!("2PC coordinator record length {len} exceeds safety cap"),
                        ));
                    }
                    let crc = u32::from_le_bytes(raw[pos + 9..pos + 13].try_into().unwrap());
                    let end = pos + 13 + len;
                    if end > raw.len() {
                        break;
                    }
                    let payload = &raw[pos + 13..end];
                    if crc32c_update(crc32c(&raw[pos..pos + 9]), payload) != crc {
                        return Err(BankError::new(
                            ErrorCode::ChecksumMismatch,
                            "2PC coordinator log CRC32C mismatch",
                        ));
                    }
                    if is_2pc {
                        let rec = CoordTxRecord::decode(&mut BinReader::new(payload))?;
                        records.insert(rec.tx_id, rec);
                    } else {
                        let rec = LocalRoutedRecord::decode(&mut BinReader::new(payload))?;
                        if rec.state == LocalTxState::Rejected {
                            local_records.remove(&rec.tx_id);
                        } else {
                            local_records.insert(rec.tx_id, rec);
                        }
                    }
                    pos = end;
                    valid_end = pos;
                }
                if valid_end < raw.len() {
                    let tf = OpenOptions::new().write(true).open(&path)?;
                    tf.set_len(valid_end as u64)?;
                    tf.sync_all()?;
                }
            }
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)?;
            if !existed {
                fsync_dir(d)?;
            }
            let file_size = valid_end as u64;
            f.seek(SeekFrom::Start(file_size))?;
            (
                Some(lock),
                Some(CoordFile {
                    file: f,
                    file_size,
                    dirty_unsynced: false,
                }),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            _lock_file: lock_file,
            io_file: Mutex::new(file),
            sync_on_write,
            state: Mutex::new(CoordLogState {
                poisoned: false,
                flushing: false,
                next_seq: 1,
                flushed_seq: 0,
                pending: Vec::new(),
                failed_seqs: HashMap::new(),
                records,
                local_records,
            }),
            cv: Condvar::new(),
        })
    }

    pub fn get(&self, tx_id: TransferId) -> Option<CoordTxRecord> {
        self.state.lock().unwrap().records.get(&tx_id).cloned()
    }

    pub fn get_local(&self, tx_id: TransferId) -> Option<LocalRoutedRecord> {
        self.state
            .lock()
            .unwrap()
            .local_records
            .get(&tx_id)
            .copied()
    }

    pub fn get_both(
        &self,
        tx_id: TransferId,
    ) -> (Option<CoordTxRecord>, Option<LocalRoutedRecord>) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.records.get(&tx_id).cloned(),
            st.local_records.get(&tx_id).copied(),
        )
    }

    /// Check in ONE lock whether every transfer in `inputs` is already `LocalTxState::Committed`.
    /// Returns `Ok(Some(cached_outcomes))` if all are committed with matching fingerprints,
    /// `Err(IdempotencyConflict)` if any committed leg has a mismatched fingerprint, or
    /// `Ok(None)` immediately on the first non-committed leg (1 lock vs N locks).
    pub fn check_all_committed_local(
        &self,
        inputs: &[TransferInput],
    ) -> BankResult<Option<Vec<TransferOutcome>>> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cached = Vec::with_capacity(inputs.len());
        for leg in inputs {
            if let Some(loc) = st.local_records.get(&leg.id)
                && loc.state == LocalTxState::Committed
            {
                if loc.fingerprint != leg.canonical_fingerprint() {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!(
                            "transfer {} already exists locally with different parameters",
                            leg.id
                        ),
                    ));
                }
                cached.push(TransferOutcome::IdempotentExists {
                    id: loc.tx_id,
                    lsn: loc.lsn,
                    amount: loc.amount,
                    status: loc.status,
                });
            } else {
                return Ok(None);
            }
        }
        Ok(Some(cached))
    }

    /// Snapshot `(2pc_record, local_record)` for a batch of transfer IDs under ONE lock.
    pub fn get_both_batch(
        &self,
        ids: &[TransferId],
    ) -> Vec<(Option<CoordTxRecord>, Option<LocalRoutedRecord>)> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            out.push((
                st.records.get(&id).cloned(),
                st.local_records.get(&id).copied(),
            ));
        }
        out
    }

    /// Snapshot `local_records` for a batch of transfer IDs under ONE lock.
    pub fn get_locals_batch(&self, ids: &[TransferId]) -> Vec<Option<LocalRoutedRecord>> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            out.push(st.local_records.get(&id).copied());
        }
        out
    }

    fn encode_frame(magic: [u8; 4], payload: &[u8], out: &mut Vec<u8>) {
        let frame_start = out.len();
        out.extend_from_slice(&magic);
        out.push(COORD_VERSION);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let crc = crc32c_update(crc32c(&out[frame_start..frame_start + 9]), payload);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(payload);
    }

    fn run_leader_flush<'a>(
        &'a self,
        st: std::sync::MutexGuard<'a, CoordLogState>,
    ) -> std::sync::MutexGuard<'a, CoordLogState> {
        let mut guard = CoordLeaderGuard {
            log: self,
            finished: false,
            in_flight_range: None,
        };
        // Re-bind `st` AFTER `guard` so LIFO drop order guarantees `st` releases
        // `self.state` BEFORE `CoordLeaderGuard::drop` runs on any panic unwind.
        let mut st = st;
        while !st.pending.is_empty() {
            let batch = std::mem::take(&mut st.pending);
            let batch_min_seq = batch[0].seq;
            let batch_max_seq = batch.last().unwrap().seq;
            guard.in_flight_range = Some((batch_min_seq, batch_max_seq));
            let any_sync = batch.iter().any(|w| w.force_sync);
            let already_poisoned = st.poisoned;
            drop(st);

            let io_res: Result<(), (ErrorCode, String, bool)> = if already_poisoned {
                Err((
                    ErrorCode::StorageIo,
                    "CoordinatorLog is poisoned after prior durability failure".to_string(),
                    true,
                ))
            } else {
                let mut file_guard = self.io_file.lock().unwrap();
                if let Some(cf) = file_guard.as_mut() {
                    let prev_len = cf.file_size;
                    let (write_res, written_len) = if batch.len() == 1 {
                        let b = &batch[0].bytes;
                        (cf.file.write_all(b), b.len())
                    } else {
                        let total_len: usize = batch.iter().map(|w| w.bytes.len()).sum();
                        let mut combined = Vec::with_capacity(total_len);
                        for w in &batch {
                            combined.extend_from_slice(&w.bytes);
                        }
                        (cf.file.write_all(&combined), combined.len())
                    };
                    if let Err(e) = write_res {
                        let poison_now = cf.file.set_len(prev_len).is_err()
                            || cf.file.seek(SeekFrom::Start(prev_len)).is_err()
                            || cf.file.sync_all().is_err();
                        Err((ErrorCode::StorageIo, format!("I/O error: {e}"), poison_now))
                    } else if any_sync && self.sync_on_write {
                        if let Err(e) = cf.file.sync_data() {
                            Err((ErrorCode::StorageIo, format!("I/O error: {e}"), true))
                        } else {
                            cf.file_size += written_len as u64;
                            cf.dirty_unsynced = false;
                            Ok(())
                        }
                    } else {
                        cf.file_size += written_len as u64;
                        if self.sync_on_write {
                            cf.dirty_unsynced = true;
                        }
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            };

            st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match io_res {
                Ok(()) => {
                    for w in batch {
                        if let Some(rec) = w.tx_update {
                            st.records.insert(rec.tx_id, rec);
                        }
                        for loc in w.local_updates {
                            if loc.state == LocalTxState::Rejected {
                                st.local_records.remove(&loc.tx_id);
                            } else {
                                st.local_records.insert(loc.tx_id, loc);
                            }
                        }
                    }
                }
                Err((code, msg, poison_now)) => {
                    if poison_now {
                        st.poisoned = true;
                    }
                    for w in batch {
                        st.failed_seqs.insert(w.seq, (code, msg.clone()));
                    }
                }
            }
            st.flushed_seq = batch_max_seq;
            guard.in_flight_range = None;
            self.cv.notify_all();
        }
        st.flushing = false;
        guard.finished = true;
        self.cv.notify_all();
        st
    }

    fn enqueue_and_commit(
        &self,
        bytes: Vec<u8>,
        force_sync: bool,
        tx_update: Option<CoordTxRecord>,
        local_updates: Vec<LocalRoutedRecord>,
    ) -> BankResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "CoordinatorLog is poisoned after prior durability failure",
            ));
        }
        let my_seq = st.next_seq;
        st.next_seq += 1;
        st.pending.push(PendingCoordWrite {
            seq: my_seq,
            bytes,
            force_sync,
            tx_update,
            local_updates,
        });

        loop {
            if st.flushed_seq >= my_seq {
                if let Some((code, msg)) = st.failed_seqs.remove(&my_seq) {
                    return Err(BankError::new(code, msg));
                }
                return Ok(());
            }
            if !st.flushing {
                st.flushing = true;
                st = self.run_leader_flush(st);
                continue;
            }
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn append(&self, rec: &CoordTxRecord) -> BankResult<()> {
        let mut payload = BinWriter::with_capacity(256);
        rec.encode(&mut payload);
        let mut frame = Vec::with_capacity(13 + payload.as_slice().len());
        Self::encode_frame(COORD_MAGIC, payload.as_slice(), &mut frame);
        let force_sync = matches!(
            rec.state,
            CoordTxState::Preparing | CoordTxState::Committing | CoordTxState::Aborting
        );
        self.enqueue_and_commit(frame, force_sync, Some(rec.clone()), Vec::new())
    }

    pub fn append_local(&self, rec: &LocalRoutedRecord) -> BankResult<()> {
        self.append_local_batch(std::slice::from_ref(rec))
    }

    /// Atomically append a batch of `ALOC` records using Leader-Follower Group-Commit:
    /// coalesces concurrent writers into a single contiguous `write_all` + single `fdatasync`
    /// while preserving per-frame CRC32C durability and crash-rollback guarantees!
    ///
    /// Only write-ahead `LocalTxState::Intent` forces immediate `fdatasync`; terminal markers
    /// (`Committed` / `Rejected`) are written to the OS page cache and become durable on the
    /// next `Intent`/`Preparing` `fdatasync`, explicit [`Self::sync`], or clean [`Drop`].
    pub fn append_local_batch(&self, records: &[LocalRoutedRecord]) -> BankResult<()> {
        if records.is_empty() {
            if self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .poisoned
            {
                return Err(BankError::new(
                    ErrorCode::StorageIo,
                    "CoordinatorLog is poisoned after prior durability failure",
                ));
            }
            return Ok(());
        }
        let force_sync = records.iter().any(|r| r.state == LocalTxState::Intent);
        let mut buf = Vec::with_capacity(records.len() * 80);
        let mut payload = BinWriter::with_capacity(64);
        for rec in records {
            payload.clear();
            rec.encode(&mut payload);
            Self::encode_frame(COORD_LOCAL_MAGIC, payload.as_slice(), &mut buf);
        }
        self.enqueue_and_commit(buf, force_sync, None, records.to_vec())
    }

    /// Durably flush any pending writes and `fdatasync` any lazily-written terminal
    /// records (`Committed` / `Aborted` / `ALOC(Committed)`) to stable storage.
    pub fn sync(&self) -> BankResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "CoordinatorLog is poisoned after prior durability failure",
            ));
        }
        while st.flushing {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if st.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "CoordinatorLog is poisoned after prior durability failure",
            ));
        }
        if !st.pending.is_empty() {
            st.flushing = true;
            st = self.run_leader_flush(st);
            if st.poisoned {
                return Err(BankError::new(
                    ErrorCode::StorageIo,
                    "CoordinatorLog is poisoned after prior durability failure",
                ));
            }
        }
        drop(st);

        if !self.sync_on_write {
            return Ok(());
        }
        let mut fg = self.io_file.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cf) = fg.as_mut()
            && cf.dirty_unsynced
        {
            if let Err(e) = cf.file.sync_data() {
                drop(fg);
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .poisoned = true;
                return Err(BankError::new(
                    ErrorCode::StorageIo,
                    format!("I/O error: {e}"),
                ));
            }
            cf.dirty_unsynced = false;
        }
        Ok(())
    }

    pub fn unresolved_records(&self) -> Vec<CoordTxRecord> {
        self.state
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r.state,
                    CoordTxState::Preparing | CoordTxState::Committing | CoordTxState::Aborting
                )
            })
            .map(|(_, r)| r.clone())
            .collect()
    }

    pub fn unresolved_local_intents(&self) -> Vec<LocalRoutedRecord> {
        self.state
            .lock()
            .unwrap()
            .local_records
            .iter()
            .filter(|(_, r)| r.state == LocalTxState::Intent)
            .map(|(_, r)| *r)
            .collect()
    }
}

impl Drop for CoordinatorLog {
    fn drop(&mut self) {
        if self.sync_on_write
            && let Ok(mut fg) = self.io_file.lock()
            && let Some(cf) = fg.as_mut()
            && cf.dirty_unsynced
        {
            let _ = cf.file.sync_data();
            cf.dirty_unsynced = false;
        }
    }
}

// ============================================================================
// Migration, Rebalance & Failover Result Reports
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketMigrationReport {
    pub bucket: u16,
    pub source_shard: usize,
    pub target_shard: usize,
    pub migrated_accounts: usize,
    pub total_balance_moved: Amount,
    pub new_topology_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebalanceReport {
    pub moved_buckets: usize,
    pub migrated_accounts: usize,
    pub total_balance_moved: Amount,
    pub new_topology_epoch: u64,
    pub per_shard_bucket_counts: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverEvent {
    pub shard_id: usize,
    pub old_primary_idx: usize,
    pub new_primary_idx: usize,
    pub new_term: u64,
    pub promoted_lsn: Lsn,
    pub topology_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardedTransferResult {
    Local(TransferOutcome),
    CrossShardCommitted {
        tx_id: TransferId,
        debit_shard: usize,
        credit_shard: usize,
        amount: Amount,
    },
    CrossShardAborted {
        tx_id: TransferId,
        debit_shard: usize,
        credit_shard: usize,
        reason: String,
    },
}

impl ShardedTransferResult {
    pub fn is_committed(&self) -> bool {
        match self {
            Self::Local(o) => o.is_ok(),
            Self::CrossShardCommitted { .. } => true,
            Self::CrossShardAborted { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidatedLedgerBalance {
    pub ledger_id: LedgerId,
    pub currency: Currency,
    pub total_accounts: u64,
    pub total_debits_posted: Amount,
    pub total_credits_posted: Amount,
    pub total_debits_pending: Amount,
    pub total_credits_pending: Amount,
    pub assets_net: SignedAmount,
    pub expenses_net: SignedAmount,
    pub liabilities_net: SignedAmount,
    pub equity_net: SignedAmount,
    pub revenue_net: SignedAmount,
    pub transit_gl_posted_net: SignedAmount,
    pub transit_gl_pending_net: SignedAmount,
}

impl ConsolidatedLedgerBalance {
    pub fn is_globally_balanced(&self) -> bool {
        let lhs = I256::from_i128(self.assets_net).checked_add_i128(self.expenses_net);
        let rhs = I256::from_i128(self.liabilities_net)
            .checked_add_i128(self.equity_net)
            .and_then(|v| v.checked_add_i128(self.revenue_net));
        self.total_debits_posted == self.total_credits_posted
            && self.total_debits_pending == self.total_credits_pending
            && self.transit_gl_posted_net == 0
            && self.transit_gl_pending_net == 0
            && matches!((lhs, rhs), (Ok(l), Ok(r)) if l == r)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidatedTrialBalance {
    pub shard_count: usize,
    pub all_shards_locally_balanced: bool,
    pub all_globally_balanced: bool,
    pub ledgers: Vec<ConsolidatedLedgerBalance>,
}

// ============================================================================
// Concurrency Guards: InFlightGuard (per-tx) & Durable-Fenced BucketGate
// ============================================================================

struct InFlightGuard<'a> {
    tx_id: TransferId,
    set: &'a Mutex<HashSet<TransferId>>,
    cv: &'a Condvar,
}

impl<'a> Drop for InFlightGuard<'a> {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.tx_id);
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct BucketGateState {
    active: HashMap<u16, usize>,
    migrating: HashSet<u16>,
    /// Buckets with an unresolved durable `active_migration`: rejected for client traffic
    /// across crashes/errors until `recover_in_flight_migration()` clears `active_migration` (R2-P0-06).
    fenced: HashSet<u16>,
}

#[derive(Default)]
struct BucketGate {
    state: Mutex<BucketGateState>,
    cv: Condvar,
}

struct BucketSharedGuard<'a> {
    gate: &'a BucketGate,
    buckets: Vec<u16>,
}

impl<'a> Drop for BucketSharedGuard<'a> {
    fn drop(&mut self) {
        if self.buckets.is_empty() {
            return;
        }
        let mut st = self.gate.state.lock().unwrap();
        let mut notify = false;
        for &b in &self.buckets {
            if let Some(c) = st.active.get_mut(&b) {
                *c -= 1;
                if *c == 0 {
                    st.active.remove(&b);
                    notify = true;
                }
            }
        }
        if notify {
            self.gate.cv.notify_all();
        }
    }
}

struct BucketExclusiveGuard<'a> {
    gate: &'a BucketGate,
    bucket: u16,
}

impl<'a> Drop for BucketExclusiveGuard<'a> {
    fn drop(&mut self) {
        let mut st = self.gate.state.lock().unwrap();
        st.migrating.remove(&self.bucket);
        self.gate.cv.notify_all();
    }
}

impl BucketGate {
    fn fence_bucket(&self, bucket: u16) {
        let mut st = self.state.lock().unwrap();
        st.fenced.insert(bucket);
    }

    fn unfence_bucket(&self, bucket: u16) {
        let mut st = self.state.lock().unwrap();
        st.fenced.remove(&bucket);
        self.cv.notify_all();
    }

    fn acquire_shared(&self, raw_buckets: &[u16]) -> BankResult<BucketSharedGuard<'_>> {
        let mut buckets: Vec<u16> = raw_buckets.to_vec();
        buckets.sort_unstable();
        buckets.dedup();
        if buckets.is_empty() {
            return Ok(BucketSharedGuard {
                gate: self,
                buckets,
            });
        }
        let mut st = self.state.lock().unwrap();
        loop {
            if let Some(&fenced_b) = buckets.iter().find(|b| st.fenced.contains(b)) {
                return Err(BankError::new(
                    ErrorCode::LockContention,
                    format!(
                        "virtual bucket {fenced_b} has an unresolved crash-recovery migration; retry after recovery"
                    ),
                ));
            }
            if !buckets.iter().any(|b| st.migrating.contains(b)) {
                break;
            }
            st = self.cv.wait(st).unwrap();
        }
        for &b in &buckets {
            *st.active.entry(b).or_insert(0) += 1;
        }
        Ok(BucketSharedGuard {
            gate: self,
            buckets,
        })
    }

    fn acquire_exclusive(&self, bucket: u16) -> BucketExclusiveGuard<'_> {
        let mut st = self.state.lock().unwrap();
        while st.migrating.contains(&bucket) {
            st = self.cv.wait(st).unwrap();
        }
        st.migrating.insert(bucket);
        while st.active.get(&bucket).copied().unwrap_or(0) > 0 {
            st = self.cv.wait(st).unwrap();
        }
        BucketExclusiveGuard { gate: self, bucket }
    }
}

// ============================================================================
// Elastic ShardedCluster Runtime & Coordinator
// ============================================================================

struct ClusterRuntime {
    shards: Vec<Arc<ShardEndpoint>>,
    shard_failover_locks: Vec<Arc<Mutex<()>>>,
    topology: ClusterTopology,
    coord_dir: Option<PathBuf>,
}

impl ClusterRuntime {
    /// Persist a candidate topology BEFORE mutating in-memory runtime state (R2-P1-08).
    fn persist_candidate(&self, candidate: &ClusterTopology) -> BankResult<()> {
        if let Some(dir) = &self.coord_dir {
            candidate.save(dir)?;
        }
        Ok(())
    }
}

pub struct ShardedCluster {
    runtime: RwLock<ClusterRuntime>,
    strategy: ShardStrategy,
    coord_log: CoordinatorLog,
    ledger_cache: RwLock<Vec<(LedgerId, Currency)>>,
    in_flight_txs: Mutex<HashSet<TransferId>>,
    in_flight_cv: Condvar,
    bucket_gate: BucketGate,
    schema_lock: Mutex<()>,
    migration_lock: Mutex<()>,
}

impl ShardedCluster {
    pub fn new(
        shards: Vec<ShardEndpoint>,
        strategy: ShardStrategy,
        coord_dir: Option<PathBuf>,
        sync_coord_log: bool,
    ) -> BankResult<Self> {
        Self::open_with_remote_template(shards, strategy, coord_dir, sync_coord_log, None)
    }

    /// Open a `ShardedCluster`, strictly validating any persisted `cluster-topo.bin`
    /// without EVER silently overwriting it on mismatch (R2-P0-09).
    ///
    /// When `remote_template` is supplied and `cluster-topo.bin` contains dynamically
    /// added shards beyond `shards.len()`, automatically reconstructs those remote shard
    /// endpoints from persisted replica addresses using the router's TLS/auth template!
    pub fn open_with_remote_template(
        shards: Vec<ShardEndpoint>,
        strategy: ShardStrategy,
        coord_dir: Option<PathBuf>,
        sync_coord_log: bool,
        remote_template: Option<RemoteShardTemplate>,
    ) -> BankResult<Self> {
        if shards.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "ShardedCluster requires at least 1 shard",
            ));
        }
        if let ShardStrategy::VirtualBuckets { num_buckets } = strategy
            && num_buckets == 0
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "VirtualBuckets requires num_buckets >= 1",
            ));
        }

        let log = CoordinatorLog::open(coord_dir.as_deref(), sync_coord_log)?;

        let mut shard_arcs: Vec<Arc<ShardEndpoint>> = shards.into_iter().map(Arc::new).collect();
        let initial_metas: Vec<ShardGroupMeta> = shard_arcs
            .iter()
            .enumerate()
            .map(|(idx, ep)| ShardGroupMeta {
                shard_id: idx as u32,
                term: 1,
                active_primary_idx: ep.active_primary_idx() as u32,
                replicas: ep.replica_addr_strings(),
            })
            .collect();

        let topology = if let Some(dir) = &coord_dir {
            if let Some(loaded) = ClusterTopology::load(dir)? {
                if loaded.strategy_kind != strategy.kind_code()
                    || loaded.num_buckets != strategy.num_buckets()
                {
                    return Err(BankError::new(
                        ErrorCode::IntegrityViolation,
                        format!(
                            "persisted cluster-topo.bin strategy/buckets mismatch (disk: kind={}, buckets={}; requested: kind={}, buckets={}); refusing to overwrite topology",
                            loaded.strategy_kind,
                            loaded.num_buckets,
                            strategy.kind_code(),
                            strategy.num_buckets()
                        ),
                    ));
                }
                if loaded.shards.len() < shard_arcs.len() {
                    return Err(BankError::new(
                        ErrorCode::IntegrityViolation,
                        format!(
                            "persisted cluster-topo.bin has {} shards, fewer than provided {}; refusing to overwrite topology",
                            loaded.shards.len(),
                            shard_arcs.len()
                        ),
                    ));
                }
                // Validate prefix replica addresses when remote
                for (idx, ep) in shard_arcs.iter().enumerate() {
                    let provided_addrs = ep.replica_addr_strings();
                    if !provided_addrs.is_empty()
                        && !loaded.shards[idx].replicas.is_empty()
                        && provided_addrs != loaded.shards[idx].replicas
                    {
                        return Err(BankError::new(
                            ErrorCode::IntegrityViolation,
                            format!(
                                "shard #{idx} replica addresses {:?} do not match persisted topology {:?}",
                                provided_addrs, loaded.shards[idx].replicas
                            ),
                        ));
                    }
                }
                // Reconstruct dynamically added remote shards if template was provided
                if loaded.shards.len() > shard_arcs.len() {
                    let Some(tmpl) = remote_template else {
                        return Err(BankError::new(
                            ErrorCode::IntegrityViolation,
                            format!(
                                "persisted cluster-topo.bin has {} shards (provided {}); refusing to overwrite topology",
                                loaded.shards.len(),
                                shard_arcs.len()
                            ),
                        ));
                    };
                    for meta in &loaded.shards[shard_arcs.len()..] {
                        if meta.replicas.is_empty() {
                            return Err(BankError::new(
                                ErrorCode::IntegrityViolation,
                                format!(
                                    "cannot reconstruct non-remote shard #{} from persisted topology",
                                    meta.shard_id
                                ),
                            ));
                        }
                        let mut eps = Vec::with_capacity(meta.replicas.len());
                        for s in &meta.replicas {
                            let ep = NetEndpoint::parse(s).map_err(|_| {
                                BankError::new(
                                    ErrorCode::CorruptRecord,
                                    format!("invalid persisted replica addr '{s}'"),
                                )
                            })?;
                            eps.push(ep);
                        }
                        let mut rcfg = RemoteShardConfig::ha_endpoints(eps)
                            .with_allowed_ips(tmpl.allowed_ips.clone());
                        if let Some(tls) = &tmpl.tls {
                            rcfg = rcfg.with_tls_opt_sni(Arc::clone(tls), tmpl.server_name.clone());
                        }
                        if let Some(tok) = &tmpl.auth_token {
                            rcfg = rcfg.with_auth_token(tok.clone());
                        }
                        shard_arcs.push(Arc::new(ShardEndpoint::remote_with_config(rcfg)?));
                    }
                }
                // Apply persisted active_primary_idx to every ShardEndpoint
                for (idx, meta) in loaded.shards.iter().enumerate() {
                    if (meta.active_primary_idx as usize) < shard_arcs[idx].replica_count() {
                        let _ = shard_arcs[idx].switch_primary(meta.active_primary_idx as usize);
                    }
                }
                loaded
            } else {
                let fresh = ClusterTopology::initial(
                    strategy.kind_code(),
                    strategy.num_buckets(),
                    initial_metas,
                );
                fresh.save(dir)?;
                fresh
            }
        } else {
            ClusterTopology::initial(strategy.kind_code(), strategy.num_buckets(), initial_metas)
        };

        let bucket_gate = BucketGate::default();
        // CRITICAL (R2-P0-06): Fence any bucket with an unresolved in-flight migration
        // immediately on startup BEFORE any client traffic is accepted!
        if let Some(mig) = &topology.active_migration {
            bucket_gate.fence_bucket(mig.bucket);
        }

        let shard_failover_locks = (0..shard_arcs.len())
            .map(|_| Arc::new(Mutex::new(())))
            .collect();

        Ok(Self {
            runtime: RwLock::new(ClusterRuntime {
                shards: shard_arcs,
                shard_failover_locks,
                topology,
                coord_dir,
            }),
            strategy,
            coord_log: log,
            ledger_cache: RwLock::new(Vec::new()),
            in_flight_txs: Mutex::new(HashSet::new()),
            in_flight_cv: Condvar::new(),
            bucket_gate,
            schema_lock: Mutex::new(()),
            migration_lock: Mutex::new(()),
        })
    }

    fn lock_tx(&self, tx_id: TransferId) -> InFlightGuard<'_> {
        let mut set = self.in_flight_txs.lock().unwrap();
        while !set.insert(tx_id) {
            set = self.in_flight_cv.wait(set).unwrap();
        }
        InFlightGuard {
            tx_id,
            set: &self.in_flight_txs,
            cv: &self.in_flight_cv,
        }
    }

    #[inline]
    pub fn strategy(&self) -> ShardStrategy {
        self.strategy
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.runtime.read().unwrap().shards.len()
    }

    pub fn topology_snapshot(&self) -> ClusterTopology {
        self.runtime.read().unwrap().topology.clone()
    }

    #[inline]
    pub fn bucket_of(&self, account_id: AccountId) -> Option<u16> {
        match self.strategy {
            ShardStrategy::VirtualBuckets { num_buckets } => {
                Some(bucket_of_account(account_id, num_buckets))
            }
            _ => None,
        }
    }

    #[inline]
    fn resolve_shard_with_rt(&self, rt: &ClusterRuntime, account_id: AccountId) -> usize {
        match self.strategy {
            ShardStrategy::VirtualBuckets { num_buckets } => {
                let b = bucket_of_account(account_id, num_buckets) as usize;
                rt.topology.bucket_owners.get(b).copied().unwrap_or(0) as usize
            }
            other => other.route(account_id, rt.shards.len()),
        }
    }

    pub fn shard_of(&self, account_id: AccountId) -> usize {
        let rt = self.runtime.read().unwrap();
        self.resolve_shard_with_rt(&rt, account_id)
    }

    pub fn try_shard(&self, idx: usize) -> BankResult<Arc<ShardEndpoint>> {
        let rt = self.runtime.read().unwrap();
        rt.shards.get(idx).cloned().ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("shard index {idx} out of range (count={})", rt.shards.len()),
            )
        })
    }

    pub fn shard(&self, idx: usize) -> Arc<ShardEndpoint> {
        Arc::clone(&self.runtime.read().unwrap().shards[idx])
    }

    fn all_shards(&self) -> Vec<Arc<ShardEndpoint>> {
        self.runtime.read().unwrap().shards.clone()
    }

    fn buckets_for_accounts(&self, account_ids: &[AccountId]) -> Vec<u16> {
        match self.strategy {
            ShardStrategy::VirtualBuckets { num_buckets } => account_ids
                .iter()
                .map(|&id| bucket_of_account(id, num_buckets))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Execute an idempotent shard operation with bounds check and automatic transparent
    /// Primary->Follower failover retry when the shard has standby replicas.
    fn with_shard_failover<T, F>(&self, shard_idx: usize, mut op: F) -> BankResult<T>
    where
        F: FnMut(&ShardEndpoint) -> BankResult<T>,
    {
        let (ep, old_idx, old_term) = {
            let rt = self.runtime.read().unwrap();
            let ep = rt.shards.get(shard_idx).cloned().ok_or_else(|| {
                BankError::new(
                    ErrorCode::ShardUnavailable,
                    format!("shard {shard_idx} out of range"),
                )
            })?;
            let term = rt
                .topology
                .shards
                .get(shard_idx)
                .map(|s| s.term)
                .unwrap_or(0);
            let idx = ep.active_primary_idx();
            (ep, idx, term)
        };
        match op(&ep) {
            Ok(v) => Ok(v),
            Err(e)
                if ep.replica_count() > 1
                    && matches!(
                        e.code,
                        ErrorCode::ShardUnavailable
                            | ErrorCode::StorageIo
                            | ErrorCode::NotLeader
                            | ErrorCode::FencedTerm
                            | ErrorCode::QuorumTimeout
                            | ErrorCode::EngineShuttingDown
                    ) =>
            {
                let failover_res = self.check_and_failover_shard(shard_idx);
                let (updated, cur_idx, cur_term) = {
                    let rt = self.runtime.read().unwrap();
                    let ep = rt.shards.get(shard_idx).cloned().ok_or_else(|| {
                        BankError::new(
                            ErrorCode::ShardUnavailable,
                            format!("shard {shard_idx} out of range"),
                        )
                    })?;
                    let term = rt
                        .topology
                        .shards
                        .get(shard_idx)
                        .map(|s| s.term)
                        .unwrap_or(0);
                    let idx = ep.active_primary_idx();
                    (ep, idx, term)
                };
                // Retry if THIS call drove failover OR if a concurrent caller / health monitor
                // promoted a new Primary while we waited (DS-P2-02)!
                if matches!(failover_res, Ok(Some(_))) || (cur_idx, cur_term) != (old_idx, old_term)
                {
                    op(&updated)
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }

    // ========================================================================
    // Dynamic Online Cluster Expansion (`add_shard`, R2-P1-04, R2-P1-08)
    // ========================================================================

    pub fn add_shard(&self, endpoint: ShardEndpoint) -> BankResult<usize> {
        if !matches!(self.strategy, ShardStrategy::VirtualBuckets { .. }) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "online add_shard requires ShardStrategy::VirtualBuckets",
            ));
        }

        // Serialize against concurrent `register_ledger` / `create_customer` / `create_product` (R2-P1-08)
        let _schema_guard = self.schema_lock.lock().unwrap();

        // Reject duplicate replica endpoints (both intra-shard resolved aliases AND cross-shard
        // canonical/resolved aliases, R2-P1-04). Perform ALL blocking DNS resolution OUTSIDE
        // `self.runtime.read()` so lagging DNS never stalls concurrent routing or failovers!
        let new_eps = endpoint.replica_endpoints();
        if !new_eps.is_empty() {
            let mut new_resolved: HashSet<SocketAddr> = HashSet::new();
            for ep in &new_eps {
                ep.validate()?;
                if let Ok(resolved) = ep.resolve() {
                    let mut ep_addrs: HashSet<SocketAddr> = HashSet::new();
                    for sa in resolved {
                        ep_addrs.insert(canonical_socket_addr(sa));
                    }
                    for canon in ep_addrs {
                        if !new_resolved.insert(canon) {
                            return Err(BankError::new(
                                ErrorCode::InvalidInput,
                                format!(
                                    "shard replica list contains distinct endpoints aliasing the same target {canon}"
                                ),
                            ));
                        }
                    }
                }
            }
            let existing_snapshot: Vec<(u32, Vec<String>, Vec<NetEndpoint>)> = {
                let rt = self.runtime.read().unwrap();
                rt.topology
                    .shards
                    .iter()
                    .enumerate()
                    .map(|(s_idx, existing)| {
                        let eps = rt
                            .shards
                            .get(s_idx)
                            .map(|sh| sh.replica_endpoints())
                            .unwrap_or_default();
                        (existing.shard_id, existing.replicas.clone(), eps)
                    })
                    .collect()
            };
            for (existing_shard_id, existing_replicas, existing_eps) in existing_snapshot {
                for ep in &new_eps {
                    if existing_replicas.iter().any(|r| r == ep.as_str()) {
                        return Err(BankError::new(
                            ErrorCode::AlreadyExists,
                            format!(
                                "replica address '{}' is already registered in shard #{existing_shard_id}",
                                ep.as_str()
                            ),
                        ));
                    }
                }
                if !new_resolved.is_empty() {
                    for existing_ep in existing_eps {
                        if let Ok(resolved) = existing_ep.resolve() {
                            for sa in resolved {
                                let canon = canonical_socket_addr(sa);
                                if new_resolved.contains(&canon) {
                                    return Err(BankError::new(
                                        ErrorCode::AlreadyExists,
                                        format!(
                                            "replica endpoint resolves to {canon}, which is already registered in shard #{existing_shard_id}"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        // Probe new shard health
        let new_metrics = endpoint.metrics()?;
        if !new_metrics.role_is_primary || new_metrics.wal_poisoned {
            return Err(BankError::new(
                ErrorCode::NotLeader,
                "newly added shard endpoint is not a healthy Primary",
            ));
        }

        // Read schema & paginated metadata from Shard 0 via failover-safe path (R2-P1-02, R2-P1-08)
        let ledgers = self.with_shard_failover(0, |ep| ep.list_ledgers())?;
        let customers = self.with_shard_failover(0, |ep| ep.list_all_customers())?;
        let products = self.with_shard_failover(0, |ep| ep.list_products())?;
        let gl_accounts = self.with_shard_failover(0, |ep| {
            ep.list_all_accounts_filtered(None, AccountFlags::IS_SYSTEM_GL)
        })?;

        // 1. Register all ledgers + protected Inter-Shard TRANSIT_GL
        for (lid, cur) in &ledgers {
            endpoint.register_ledger(*lid, *cur)?;
            let transit_input = CreateAccountInput {
                id: transit_gl_account_id(*lid),
                customer_id: 0,
                ledger_id: *lid,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL.union(AccountFlags::SYSTEM_TRANSIT),
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 1999,
                name: FixedStr::from_str_trunc(&format!("INTERSHARD_TRANSIT_{cur}")),
            };
            let _ = endpoint.create_account(&transit_input)?;
        }

        // 2. Replicate CIF customers BEFORE System GLs & preserve non-Active AML status (R2-P1-08)!
        for c in &customers {
            let _ = endpoint.create_customer(&CreateCustomerInput {
                id: c.id,
                customer_type: c.customer_type,
                kyc_tier: c.kyc_tier,
                name: c.name,
                external_ref: c.external_ref,
                daily_debit_limit: c.daily_debit_limit,
            })?;
            if c.status != CustomerStatus::Active {
                let _ = endpoint.update_customer(
                    c.id,
                    Some(c.status),
                    Some(c.kyc_tier),
                    Some(c.daily_debit_limit),
                )?;
            }
        }

        // 3. Replicate non-transit, non-CLOSED System GL accounts (plus any product-referenced GLs)
        for acct in &gl_accounts {
            if acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || acct.flags.contains(AccountFlags::CLOSED)
            {
                continue;
            }
            let gl_in = CreateAccountInput {
                id: acct.id,
                customer_id: acct.customer_id,
                ledger_id: acct.ledger_id,
                product_id: 0,
                account_type: acct.account_type,
                flags: acct.flags.difference(AccountFlags::MIGRATED),
                overdraft_limit: Some(acct.overdraft_limit),
                min_balance: Some(acct.min_balance),
                max_single_debit: Some(acct.max_single_debit),
                code: acct.code,
                name: acct.name,
            };
            let _ = endpoint.create_account(&gl_in)?;
        }

        // 4. Replicate retail Product Catalog
        for p in &products {
            let _ = endpoint.create_product(&CreateProductInput {
                id: p.id,
                code: p.code,
                name: p.name,
                category: p.category,
                ledger_id: p.ledger_id,
                annual_interest_rate_ppm: p.annual_interest_rate_ppm,
                day_count: p.day_count,
                min_balance_for_interest: p.min_balance_for_interest,
                monthly_maintenance_fee: p.monthly_maintenance_fee,
                transfer_fee_flat: p.transfer_fee_flat,
                transfer_fee_bps: p.transfer_fee_bps,
                transfer_fee_min: p.transfer_fee_min,
                transfer_fee_max: p.transfer_fee_max,
                default_overdraft_limit: p.default_overdraft_limit,
                min_balance: p.min_balance,
                max_single_debit: p.max_single_debit,
                interest_gl_account_id: p.interest_gl_account_id,
                fee_income_gl_account_id: p.fee_income_gl_account_id,
            })?;
        }

        // 5. Clone-persist-swap: persist `next_topo` BEFORE mutating in-memory `rt` (R2-P1-08)!
        let mut rt = self.runtime.write().unwrap();
        let new_idx = rt.shards.len();
        let mut next_topo = rt.topology.clone();
        next_topo.shards.push(ShardGroupMeta {
            shard_id: new_idx as u32,
            term: new_metrics.term.max(1),
            active_primary_idx: endpoint.active_primary_idx() as u32,
            replicas: endpoint.replica_addr_strings(),
        });
        next_topo.epoch += 1;
        rt.persist_candidate(&next_topo)?;
        rt.shards.push(Arc::new(endpoint));
        rt.shard_failover_locks.push(Arc::new(Mutex::new(())));
        rt.topology = next_topo;
        Ok(new_idx)
    }

    // ========================================================================
    // Atomic 2PC Online Virtual-Bucket Migration & Auto-Rebalancing
    // ========================================================================

    pub fn migrate_bucket(
        &self,
        bucket: u16,
        target_shard: usize,
    ) -> BankResult<BucketMigrationReport> {
        let ShardStrategy::VirtualBuckets { num_buckets } = self.strategy else {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "migrate_bucket requires ShardStrategy::VirtualBuckets",
            ));
        };
        if bucket >= num_buckets {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("bucket {bucket} out of range (num_buckets={num_buckets})"),
            ));
        }

        let _mig_serial = self.migration_lock.lock().unwrap();
        let _bucket_guard = self.bucket_gate.acquire_exclusive(bucket);
        // Ensure every lazily-synced `ALOC(Committed)` record is durably `fdatasync`'d
        // to `coord-2pc.log` BEFORE migrating accounts off `source_shard`.
        self.coord_log.sync()?;

        let (source_shard, migration_epoch) = {
            let rt = self.runtime.read().unwrap();
            if target_shard >= rt.shards.len() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "target_shard {target_shard} out of range (count={})",
                        rt.shards.len()
                    ),
                ));
            }
            if rt.topology.active_migration.is_some() {
                return Err(BankError::new(
                    ErrorCode::LockContention,
                    "another bucket migration is unresolved; run recover_all() first",
                ));
            }
            let src = rt.topology.bucket_owners[bucket as usize] as usize;
            if src == target_shard {
                return Ok(BucketMigrationReport {
                    bucket,
                    source_shard: src,
                    target_shard,
                    migrated_accounts: 0,
                    total_balance_moved: 0,
                    new_topology_epoch: rt.topology.epoch,
                });
            }
            (src, rt.topology.epoch + 1)
        };

        // Paginated bucket-filtered enumeration (avoids 16 MiB cap, R2-P1-02)
        let bucket_accounts = self.with_shard_failover(source_shard, |ep| {
            ep.list_all_accounts_filtered(Some((bucket, num_buckets)), AccountFlags::NONE)
        })?;

        let mut candidates: Vec<Account> = Vec::new();
        for acct in bucket_accounts {
            if acct.flags.contains(AccountFlags::IS_SYSTEM_GL)
                || acct.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                || acct.flags.contains(AccountFlags::MIGRATED)
            {
                continue;
            }
            candidates.push(acct);
        }

        // Pre-flight invariant check: reject any account with open pending holds
        // (note: `accrued_interest_nano` & `CLOSED` tombstones are migrated losslessly!).
        let mut plans: Vec<MigratingAccountPlan> = Vec::with_capacity(candidates.len());
        for acct in &candidates {
            if acct.balances.debits_pending != 0 || acct.balances.credits_pending != 0 {
                return Err(BankError::new(
                    ErrorCode::AccountHasPendingTransfers,
                    format!(
                        "cannot migrate bucket {bucket}: account {} has open pending holds (D={}, C={})",
                        acct.id, acct.balances.debits_pending, acct.balances.credits_pending
                    ),
                ));
            }
            plans.push(MigratingAccountPlan {
                account_id: acct.id,
                ledger_id: acct.ledger_id,
                posted_balance: acct.posted_balance()?,
                orig_flags: acct.flags.bits(),
                accrued_interest_nano: acct.accrued_interest_nano,
                last_accrual_day: acct.last_accrual_day,
                last_fee_day: acct.last_fee_day,
                daily_debit_day: acct.daily_debit_day,
                daily_debit_used: acct.daily_debit_used,
            });
        }

        // Fence bucket & clone-persist-swap `active_migration` BEFORE moving ANY cent (R2-P0-06, R2-P1-08)!
        let mig_record = InFlightBucketMigration {
            migration_epoch,
            bucket,
            source_shard: source_shard as u32,
            target_shard: target_shard as u32,
            started_at_ns: now_ns(),
            plans: plans.clone(),
        };
        {
            let mut rt = self.runtime.write().unwrap();
            let mut next = rt.topology.clone();
            next.active_migration = Some(mig_record.clone());
            rt.persist_candidate(&next)?;
            self.bucket_gate.fence_bucket(bucket);
            rt.topology = next;
        }

        // Execute crash-safe atomic 2PC migration legs across `source_shard` & `target_shard`
        let total_moved = self.execute_migration_plans(&mig_record, &candidates)?;

        // Clone-persist-swap final bucket ownership cutover, THEN clear fence!
        let new_epoch = {
            let mut rt = self.runtime.write().unwrap();
            let mut next = rt.topology.clone();
            next.bucket_owners[bucket as usize] = target_shard as u32;
            next.active_migration = None;
            next.epoch = (rt.topology.epoch + 1).max(migration_epoch);
            rt.persist_candidate(&next)?;
            rt.topology = next;
            self.bucket_gate.unfence_bucket(bucket);
            rt.topology.epoch
        };

        Ok(BucketMigrationReport {
            bucket,
            source_shard,
            target_shard,
            migrated_accounts: candidates.len(),
            total_balance_moved: total_moved,
            new_topology_epoch: new_epoch,
        })
    }

    /// Execute lossless, crash-safe **2PC (`PENDING` -> `POST_PENDING`/`VOID_PENDING`)**
    /// account balance teleport + EOD/nano/KYC metadata migration (R2-P0-07, R2-P1-07).
    fn execute_migration_plans(
        &self,
        mig: &InFlightBucketMigration,
        known_accounts: &[Account],
    ) -> BankResult<Amount> {
        let src_idx = mig.source_shard as usize;
        let dst_idx = mig.target_shard as usize;
        let freeze_mask = AccountFlags::FROZEN
            .union(AccountFlags::DEBIT_FROZEN)
            .union(AccountFlags::CREDIT_FROZEN);
        let mut total_moved: Amount = 0;

        for plan in &mig.plans {
            let mut acct = match known_accounts.iter().find(|a| a.id == plan.account_id) {
                Some(a) => a.clone(),
                None => self.with_shard_failover(src_idx, |ep| ep.get_account(plan.account_id))?,
            };
            let orig_flags = AccountFlags::from_bits(plan.orig_flags);
            let is_closed = orig_flags.contains(AccountFlags::CLOSED);

            // Preserve exact EOD/nano/KYC metadata from durable `plan`
            acct.accrued_interest_nano = plan.accrued_interest_nano;
            acct.last_accrual_day = plan.last_accrual_day;
            acct.last_fee_day = plan.last_fee_day;
            acct.daily_debit_day = plan.daily_debit_day;
            acct.daily_debit_used = plan.daily_debit_used;

            // Closed tombstone accounts have 0 balance; migrate tombstone directly to destination
            // so a closed account can never be re-created on the new shard (R2-P0-07)!
            if is_closed {
                acct.flags = orig_flags;
                self.with_shard_failover(dst_idx, |ep| ep.upsert_migrated_account(&acct))?;
                continue;
            }

            let unlocked_flags = orig_flags
                .difference(freeze_mask)
                .difference(AccountFlags::MIGRATED);
            let had_freeze = (orig_flags.bits() & freeze_mask.bits()) != 0;

            // Step 1: Upsert destination account with exact EOD/nano/KYC metadata & unlocked flags
            // (temporarily relaxing balance constraint flags if moving negative overdraft balance
            // whose overdraft_limit was previously lowered, restoring exact flags after commit!).
            let mut dst_seed = acct.clone();
            dst_seed.flags = unlocked_flags
                .difference(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
                .difference(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS);
            self.with_shard_failover(dst_idx, |ep| ep.upsert_migrated_account(&dst_seed))?;

            // Step 2: Atomic 2PC balance teleport via `TRANSIT_GL` + `transfer_code::SHARD_MIGRATION`!
            if plan.posted_balance != 0 {
                let amt = plan.posted_balance.unsigned_abs();
                let transit_id = transit_gl_account_id(plan.ledger_id);
                let src_prep_id =
                    derive_migration_leg_id(mig.migration_epoch, plan.account_id, b"MPREP_S");
                let dst_prep_id =
                    derive_migration_leg_id(mig.migration_epoch, plan.account_id, b"MPREP_D");
                let src_post_id =
                    derive_migration_leg_id(mig.migration_epoch, plan.account_id, b"MPOST_S");
                let dst_post_id =
                    derive_migration_leg_id(mig.migration_epoch, plan.account_id, b"MPOST_D");
                let memo = FixedStr::from_str_trunc(&format!(
                    "BUCKET {} MIG S{}->S{}",
                    mig.bucket, mig.source_shard, mig.target_shard
                ));

                if had_freeze {
                    let src_now =
                        self.with_shard_failover(src_idx, |ep| ep.get_account(acct.id))?;
                    if !src_now.flags.contains(AccountFlags::MIGRATED) {
                        self.with_shard_failover(src_idx, |ep| {
                            ep.update_account(acct.id, Some(unlocked_flags), None, None, None)
                        })?;
                    }
                }

                let drain_via_debit = (acct.account_type.is_debit_normal()
                    && plan.posted_balance < 0)
                    || (!acct.account_type.is_debit_normal() && plan.posted_balance > 0);
                let (src_debit, src_credit, dst_debit, dst_credit) = if drain_via_debit {
                    (acct.id, transit_id, transit_id, acct.id)
                } else {
                    (transit_id, acct.id, acct.id, transit_id)
                };

                let src_prep = TransferInput {
                    id: src_prep_id,
                    debit_account_id: src_debit,
                    credit_account_id: src_credit,
                    ledger_id: plan.ledger_id,
                    amount: amt,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::SHARD_MIGRATION,
                    flags: TransferFlags::PENDING.union(TransferFlags::BYPASS_MIN_BALANCE),
                    memo,
                };
                let dst_prep = TransferInput {
                    id: dst_prep_id,
                    debit_account_id: dst_debit,
                    credit_account_id: dst_credit,
                    ledger_id: plan.ledger_id,
                    amount: amt,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::SHARD_MIGRATION,
                    flags: TransferFlags::PENDING.union(TransferFlags::BYPASS_MIN_BALANCE),
                    memo,
                };

                // Phase 1: Parallel PREPARE on both shards (idempotent on crash retry!)
                let (p_src, p_dst) = std::thread::scope(|s| {
                    let h1 = s.spawn(|| {
                        self.with_shard_failover(src_idx, |ep| {
                            ep.submit_system_transfers(std::slice::from_ref(&src_prep))
                        })
                    });
                    let h2 = s.spawn(|| {
                        self.with_shard_failover(dst_idx, |ep| {
                            ep.submit_system_transfers(std::slice::from_ref(&dst_prep))
                        })
                    });
                    (
                        h1.join().unwrap_or_else(|_| {
                            Err(BankError::new(
                                ErrorCode::ProtocolError,
                                "migration prepare thread panicked",
                            ))
                        }),
                        h2.join().unwrap_or_else(|_| {
                            Err(BankError::new(
                                ErrorCode::ProtocolError,
                                "migration prepare thread panicked",
                            ))
                        }),
                    )
                });

                let prep_ok = |r: &BankResult<Vec<TransferOutcome>>| {
                    matches!(
                        r,
                        Ok(v) if matches!(
                            v.first(),
                            Some(TransferOutcome::Committed { .. })
                                | Some(TransferOutcome::IdempotentExists {
                                    status: TransferStatus::Pending | TransferStatus::PendingPosted,
                                    ..
                                })
                        )
                    )
                };

                if !(prep_ok(&p_src) && prep_ok(&p_dst)) {
                    // CRITICAL (D-P0-01): Because `active_migration` is a fenced forward-only
                    // journal with deterministic leg IDs from `migration_epoch`, NEVER void
                    // prepared legs on transient Phase-1 error (voiding permanently turns the
                    // deterministic ID into `PendingVoided`, bricking recovery forever!).
                    // Keep the bucket fenced so `recover_in_flight_migration()` idempotently
                    // completes Phase 1 (`IdempotentExists(Pending)`) and rolls forward to Phase 2!
                    return Err(BankError::new(
                        ErrorCode::ShardUnavailable,
                        format!(
                            "migration prepare incomplete for account {} (bucket remains fenced for forward recovery): src={p_src:?}, dst={p_dst:?}",
                            plan.account_id
                        ),
                    ));
                }

                // Phase 2: Parallel POST_PENDING on both shards (guaranteed settleable!)
                let src_post = TransferInput {
                    id: src_post_id,
                    debit_account_id: 0,
                    credit_account_id: 0,
                    ledger_id: 0,
                    amount: 0,
                    pending_id: src_prep_id,
                    timeout_secs: 0,
                    code: transfer_code::SHARD_MIGRATION,
                    flags: TransferFlags::POST_PENDING,
                    memo,
                };
                let dst_post = TransferInput {
                    id: dst_post_id,
                    debit_account_id: 0,
                    credit_account_id: 0,
                    ledger_id: 0,
                    amount: 0,
                    pending_id: dst_prep_id,
                    timeout_secs: 0,
                    code: transfer_code::SHARD_MIGRATION,
                    flags: TransferFlags::POST_PENDING,
                    memo,
                };

                let (c_src, c_dst) = std::thread::scope(|s| {
                    let h1 = s.spawn(|| {
                        self.with_shard_failover(src_idx, |ep| {
                            ep.submit_system_transfers(std::slice::from_ref(&src_post))
                        })
                    });
                    let h2 = s.spawn(|| {
                        self.with_shard_failover(dst_idx, |ep| {
                            ep.submit_system_transfers(std::slice::from_ref(&dst_post))
                        })
                    });
                    (
                        h1.join().unwrap_or_else(|_| {
                            Err(BankError::new(
                                ErrorCode::ProtocolError,
                                "migration post thread panicked",
                            ))
                        }),
                        h2.join().unwrap_or_else(|_| {
                            Err(BankError::new(
                                ErrorCode::ProtocolError,
                                "migration post thread panicked",
                            ))
                        }),
                    )
                });

                for (label, res) in [("source_shard", c_src), ("target_shard", c_dst)] {
                    let outs = res?;
                    match outs.first() {
                        Some(TransferOutcome::Committed { .. })
                        | Some(TransferOutcome::IdempotentExists { .. }) => {}
                        Some(TransferOutcome::Rejected { code, message, .. }) => {
                            return Err(BankError::new(
                                *code,
                                format!(
                                    "migration POST_PENDING rejected on {label} for account {}: {message}",
                                    plan.account_id
                                ),
                            ));
                        }
                        None => {
                            return Err(BankError::new(
                                ErrorCode::ProtocolError,
                                format!("empty migration outcome on {label}"),
                            ));
                        }
                    }
                }
                total_moved = checked_add_u128(total_moved, amt)?;
            }

            // Step 3: Restore exact original flags & limits on destination, and mark source stub MIGRATED!
            acct.flags = orig_flags.difference(AccountFlags::MIGRATED);
            self.with_shard_failover(dst_idx, |ep| ep.upsert_migrated_account(&acct))?;

            let src_now = self.with_shard_failover(src_idx, |ep| ep.get_account(acct.id))?;
            if !src_now.flags.contains(AccountFlags::MIGRATED) {
                self.with_shard_failover(src_idx, |ep| {
                    ep.update_account(
                        acct.id,
                        Some(orig_flags.union(AccountFlags::MIGRATED)),
                        None,
                        None,
                        None,
                    )
                })?;
            }
        }

        Ok(total_moved)
    }

    pub fn recover_in_flight_migration(&self) -> BankResult<Option<BucketMigrationReport>> {
        let _mig_serial = self.migration_lock.lock().unwrap();
        let active = self
            .runtime
            .read()
            .unwrap()
            .topology
            .active_migration
            .clone();
        let Some(mig) = active else {
            return Ok(None);
        };
        let _bucket_guard = self.bucket_gate.acquire_exclusive(mig.bucket);
        let total_moved = self.execute_migration_plans(&mig, &[])?;

        let new_epoch = {
            let mut rt = self.runtime.write().unwrap();
            let mut next = rt.topology.clone();
            next.bucket_owners[mig.bucket as usize] = mig.target_shard;
            next.active_migration = None;
            next.epoch = (rt.topology.epoch + 1).max(mig.migration_epoch);
            rt.persist_candidate(&next)?;
            rt.topology = next;
            self.bucket_gate.unfence_bucket(mig.bucket);
            rt.topology.epoch
        };

        Ok(Some(BucketMigrationReport {
            bucket: mig.bucket,
            source_shard: mig.source_shard as usize,
            target_shard: mig.target_shard as usize,
            migrated_accounts: mig.plans.len(),
            total_balance_moved: total_moved,
            new_topology_epoch: new_epoch,
        }))
    }

    /// Rebalance virtual buckets evenly across all shards, recomputing the next move
    /// from live topology each step so concurrent `add_shard()`/`rebalance()` calls never race (R2-P2-09).
    pub fn rebalance(&self) -> BankResult<RebalanceReport> {
        if !matches!(self.strategy, ShardStrategy::VirtualBuckets { .. }) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "rebalance requires ShardStrategy::VirtualBuckets",
            ));
        }

        let mut moved_buckets = 0usize;
        let mut migrated_accounts = 0usize;
        let mut total_balance_moved: Amount = 0;

        loop {
            let next_move = {
                let rt = self.runtime.read().unwrap();
                rt.topology.plan_rebalance_moves().into_iter().next()
            };
            let Some((bucket, _src, dst)) = next_move else {
                break;
            };
            let rep = self.migrate_bucket(bucket, dst as usize)?;
            moved_buckets += 1;
            migrated_accounts += rep.migrated_accounts;
            total_balance_moved = checked_add_u128(total_balance_moved, rep.total_balance_moved)?;
        }

        let (new_epoch, counts) = {
            let rt = self.runtime.read().unwrap();
            (rt.topology.epoch, rt.topology.bucket_counts())
        };

        Ok(RebalanceReport {
            moved_buckets,
            migrated_accounts,
            total_balance_moved,
            new_topology_epoch: new_epoch,
            per_shard_bucket_counts: counts,
        })
    }

    // ========================================================================
    // Hardened Fenced Auto-Failover & Per-Shard Health Monitoring (R2-P0-10)
    // ========================================================================

    pub fn check_and_failover_shard(&self, shard_idx: usize) -> BankResult<Option<FailoverEvent>> {
        self.failover_shard_internal(shard_idx, false)
    }

    pub fn force_failover_shard(&self, shard_idx: usize) -> BankResult<FailoverEvent> {
        self.failover_shard_internal(shard_idx, true)?
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::ShardUnavailable,
                    format!("shard {shard_idx} has no reachable standby follower to promote"),
                )
            })
    }

    fn failover_shard_internal(
        &self,
        shard_idx: usize,
        force: bool,
    ) -> BankResult<Option<FailoverEvent>> {
        let (ep, per_shard_lock) = {
            let rt = self.runtime.read().unwrap();
            if shard_idx >= rt.shards.len() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("shard {shard_idx} out of range"),
                ));
            }
            (
                Arc::clone(&rt.shards[shard_idx]),
                Arc::clone(&rt.shard_failover_locks[shard_idx]),
            )
        };

        // Per-shard lock: Shard 0 probing never freezes failover on Shards 1..N (R2-P1-12)!
        // CRITICAL (D-P0-03): Read `current_topo_term` STRICTLY INSIDE `per_shard_lock`
        // so concurrent failover threads can NEVER compute duplicate terms or regress term!
        let _guard = per_shard_lock.lock().unwrap();
        let current_topo_term = self.runtime.read().unwrap().topology.shards[shard_idx].term;

        let old_idx = ep.active_primary_idx();
        let rep_count = ep.replica_count();
        if rep_count <= 1 {
            return if force {
                Err(BankError::new(
                    ErrorCode::ShardUnavailable,
                    format!("shard {shard_idx} has only 1 replica (no standby follower)"),
                ))
            } else {
                Ok(None)
            };
        }

        let mut max_seen_term = current_topo_term;
        let old_probe = ep.probe_replica_metrics(old_idx);
        let (old_healthy, old_term) = match &old_probe {
            Ok(m) => {
                max_seen_term = max_seen_term.max(m.term);
                // Active primary is healthy ONLY if still Primary, NOT WAL-poisoned, and term >= topo term!
                let healthy =
                    !force && m.role_is_primary && !m.wal_poisoned && m.term >= current_topo_term;
                (healthy, m.term)
            }
            Err(_) => (false, 0),
        };
        let effective_active_term = if old_healthy {
            current_topo_term.max(old_term)
        } else {
            current_topo_term
        };

        let mut best_newer_primary: Option<(usize, u64, Lsn)> = None;
        let mut best_follower: Option<(usize, Lsn, u64)> = None;
        let mut stale_primaries: Vec<usize> = Vec::new();

        for idx in 0..rep_count {
            if idx == old_idx {
                continue;
            }
            let Ok(m) = ep.probe_replica_metrics(idx) else {
                continue;
            };
            max_seen_term = max_seen_term.max(m.term);
            if m.wal_poisoned {
                continue;
            }
            if m.role_is_primary {
                // CRITICAL (R2-P0-10, DS-P1-04): ONLY consider an external Primary with strictly
                // HIGHER term, and push ALL superseded Primaries onto `stale_primaries` so none survive!
                if !force && m.term > effective_active_term {
                    let better = best_newer_primary
                        .map(|(_, t, l)| (m.term, m.last_lsn) > (t, l))
                        .unwrap_or(true);
                    if better {
                        if let Some((prev_idx, _, _)) = best_newer_primary {
                            stale_primaries.push(prev_idx);
                        }
                        best_newer_primary = Some((idx, m.term, m.last_lsn));
                    } else {
                        stale_primaries.push(idx);
                    }
                } else {
                    stale_primaries.push(idx);
                }
            } else {
                // Only genuine Followers are eligible for promotion!
                let better = best_follower
                    .map(|(_, l, t)| (m.last_lsn, m.term) > (l, t))
                    .unwrap_or(true);
                if better {
                    best_follower = Some((idx, m.last_lsn, m.term));
                }
            }
        }

        // If the current active primary is healthy AND no standby observed a strictly higher term,
        // no failover or higher-term adoption is needed. Otherwise (split-brain where an external
        // higher-term Primary or higher-term Follower exists), fall through to adopt/fence!
        if old_healthy && max_seen_term <= old_term {
            return Ok(None);
        }

        // Case A: An external operator/orchestrator already promoted a strictly newer Primary.
        // CRITICAL (DS-P1-04): Adopt ONLY if `term >= max_seen_term` across ALL probed replicas;
        // otherwise fence it as stale and fall through to Case B at `max_seen_term + 1`!
        if let Some((new_idx, term, lsn)) = best_newer_primary {
            if term >= max_seen_term {
                // Fence reachable stale/old primaries at `term` before routing traffic (D-P1-02)
                if matches!(old_probe, Ok(ref m) if m.role_is_primary) {
                    let _ = ep.demote_replica(old_idx, term);
                }
                for stale_idx in stale_primaries {
                    let _ = ep.demote_replica(stale_idx, term);
                }
                let topo_epoch = {
                    let mut rt = self.runtime.write().unwrap();
                    if term <= rt.topology.shards[shard_idx].term {
                        return Ok(None);
                    }
                    let mut next = rt.topology.clone();
                    next.shards[shard_idx].active_primary_idx = new_idx as u32;
                    next.shards[shard_idx].term = term;
                    next.epoch += 1;
                    rt.persist_candidate(&next)?;
                    ep.switch_primary(new_idx)?;
                    rt.topology = next;
                    rt.topology.epoch
                };
                // Retarget surviving followers & demoted primaries to stream from `new_idx` (D-P1-01)
                if let Some(new_primary_ep) = ep.replica_endpoint(new_idx) {
                    for idx in 0..rep_count {
                        if idx != new_idx {
                            let _ = ep.follow_leader_replica_endpoint(idx, term, &new_primary_ep);
                        }
                    }
                }
                return Ok(Some(FailoverEvent {
                    shard_id: shard_idx,
                    old_primary_idx: old_idx,
                    new_primary_idx: new_idx,
                    new_term: term,
                    promoted_lsn: lsn,
                    topology_epoch: topo_epoch,
                }));
            } else {
                stale_primaries.push(new_idx);
            }
        }

        // Case B: Promote the highest-LSN healthy Follower under a strictly higher fenced `new_term`
        let Some((new_idx, lsn, _)) = best_follower else {
            return Err(BankError::new(
                ErrorCode::ShardUnavailable,
                format!(
                    "shard {shard_idx} primary unavailable and no healthy standby follower found"
                ),
            ));
        };
        let new_term = max_seen_term.checked_add(1).ok_or_else(|| {
            BankError::new(ErrorCode::ArithmeticOverflow, "failover term overflow")
        })?;

        // Fence/demote the old primary BEFORE promoting (hard requirement on force,
        // best-effort on reachable stale/poisoned primary during auto-failover, D-P1-02!)
        if force && old_probe.is_ok() {
            ep.demote_replica(old_idx, new_term)?;
        } else if matches!(old_probe, Ok(ref m) if m.role_is_primary) {
            let _ = ep.demote_replica(old_idx, new_term);
        }
        // Best-effort fence any reachable stale zombie primaries at `new_term`
        for stale_idx in stale_primaries {
            let _ = ep.demote_replica(stale_idx, new_term);
        }

        ep.promote_replica(new_idx, new_term)?;

        let topo_epoch = {
            let mut rt = self.runtime.write().unwrap();
            if new_term <= rt.topology.shards[shard_idx].term {
                return Err(BankError::new(
                    ErrorCode::FencedTerm,
                    format!(
                        "failover term {new_term} is not strictly greater than topology term {}",
                        rt.topology.shards[shard_idx].term
                    ),
                ));
            }
            let mut next = rt.topology.clone();
            next.shards[shard_idx].active_primary_idx = new_idx as u32;
            next.shards[shard_idx].term = new_term;
            next.epoch += 1;
            rt.persist_candidate(&next)?;
            ep.switch_primary(new_idx)?;
            rt.topology = next;
            rt.topology.epoch
        };

        // Retarget surviving followers & demoted primaries to stream from `new_idx` (D-P1-01)
        if let Some(new_primary_ep) = ep.replica_endpoint(new_idx) {
            for idx in 0..rep_count {
                if idx != new_idx {
                    let _ = ep.follow_leader_replica_endpoint(idx, new_term, &new_primary_ep);
                }
            }
        }

        Ok(Some(FailoverEvent {
            shard_id: shard_idx,
            old_primary_idx: old_idx,
            new_primary_idx: new_idx,
            new_term,
            promoted_lsn: lsn,
            topology_epoch: topo_epoch,
        }))
    }

    /// Reconcile recovered standbys on a shard whose active Primary is currently healthy:
    /// - Fences any recovered crashed old Primary still claiming `Primary` with `term <= active_term`
    /// - Retargets any lagging/stale/dormant Follower (`term < active_term` or `last_lsn < active_lsn`)
    ///   to follow the active Primary via `WireOpcode::FollowLeader`.
    ///
    /// Never demotes a strictly higher-term externally promoted Primary.
    pub fn reconcile_shard_standbys(&self, shard_idx: usize) -> BankResult<usize> {
        let (ep, per_shard_lock) = {
            let rt = self.runtime.read().unwrap();
            if shard_idx >= rt.shards.len() {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("shard {shard_idx} out of range"),
                ));
            }
            (
                Arc::clone(&rt.shards[shard_idx]),
                Arc::clone(&rt.shard_failover_locks[shard_idx]),
            )
        };

        let _guard = per_shard_lock.lock().unwrap();
        let rep_count = ep.replica_count();
        if rep_count <= 1 {
            return Ok(0);
        }

        let active_idx = ep.active_primary_idx();
        let current_topo_term = self.runtime.read().unwrap().topology.shards[shard_idx].term;
        let Ok(active_m) = ep.probe_replica_metrics(active_idx) else {
            return Ok(0);
        };
        if !active_m.role_is_primary || active_m.wal_poisoned || active_m.term < current_topo_term {
            return Ok(0);
        }
        let active_term = active_m.term;
        let active_ep = ep.replica_endpoint(active_idx);
        let mut reconciled = 0usize;

        for idx in 0..rep_count {
            if idx == active_idx {
                continue;
            }
            let Ok(m) = ep.probe_replica_metrics(idx) else {
                continue;
            };
            // Never demote an externally promoted Primary with a strictly higher term.
            if m.role_is_primary && m.term > active_term {
                continue;
            }
            let is_zombie_primary = m.role_is_primary && m.term <= active_term;
            let is_stale_or_lagging_follower = !m.role_is_primary
                && !m.wal_poisoned
                && (m.term < active_term || m.last_lsn < active_m.last_lsn);
            if is_zombie_primary || is_stale_or_lagging_follower {
                // Defensive guard: even if `--shards` was misconfigured with two aliases
                // pointing to the same node, NEVER send FollowLeader to the active Primary itself.
                if is_zombie_primary
                    && let (Some(a_ep), Some(s_ep)) = (&active_ep, ep.replica_endpoint(idx))
                    && let (Ok(a_addrs), Ok(s_addrs)) = (a_ep.resolve(), s_ep.resolve())
                    && a_addrs.iter().any(|a| s_addrs.contains(a))
                {
                    continue;
                }
                let res = if let Some(ref target_ep) = active_ep {
                    ep.follow_leader_replica_endpoint(idx, active_term, target_ep)
                } else if is_zombie_primary || m.term < active_term {
                    ep.demote_replica(idx, active_term)
                } else {
                    continue;
                };
                if res.is_ok() {
                    reconciled += 1;
                }
            }
        }
        Ok(reconciled)
    }

    pub fn check_all_shards_health(&self) -> Vec<FailoverEvent> {
        let count = self.shard_count();
        let mut events = Vec::new();
        for s in 0..count {
            match self.check_and_failover_shard(s) {
                Ok(Some(ev)) => events.push(ev),
                Ok(None) => {
                    let _ = self.reconcile_shard_standbys(s);
                }
                Err(_) => {}
            }
        }
        events
    }

    // ========================================================================
    // Core Banking Cluster Operations
    // ========================================================================

    pub fn register_ledger(&self, ledger_id: LedgerId, currency: Currency) -> BankResult<()> {
        let _schema_guard = self.schema_lock.lock().unwrap();
        let transit_id = transit_gl_account_id(ledger_id);
        let transit_input = CreateAccountInput {
            id: transit_id,
            customer_id: 0,
            ledger_id,
            product_id: 0,
            account_type: AccountType::Asset,
            flags: AccountFlags::IS_SYSTEM_GL.union(AccountFlags::SYSTEM_TRANSIT),
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 1999,
            name: FixedStr::from_str_trunc(&format!("INTERSHARD_TRANSIT_{currency}")),
        };
        let count = self.shard_count();
        for s in 0..count {
            self.with_shard_failover(s, |ep| {
                ep.register_ledger(ledger_id, currency)?;
                let _ = ep.create_account(&transit_input)?;
                Ok(())
            })?;
        }
        let mut cache = self.ledger_cache.write().unwrap();
        if let Some((_, c)) = cache.iter_mut().find(|(lid, _)| *lid == ledger_id) {
            *c = currency;
        } else {
            cache.push((ledger_id, currency));
        }
        Ok(())
    }

    fn lookup_ledger_currency(&self, ledger_id: LedgerId) -> BankResult<Currency> {
        if let Some((_, c)) = self
            .ledger_cache
            .read()
            .unwrap()
            .iter()
            .find(|(lid, _)| *lid == ledger_id)
        {
            return Ok(*c);
        }
        let ledgers = self.list_ledgers()?;
        let found = ledgers
            .iter()
            .find(|(lid, _)| *lid == ledger_id)
            .map(|(_, c)| *c);
        *self.ledger_cache.write().unwrap() = ledgers;
        found.ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidCurrency,
                format!("ledger {ledger_id} not found"),
            )
        })
    }

    pub fn create_customer(&self, input: &CreateCustomerInput) -> BankResult<Customer> {
        let _schema_guard = self.schema_lock.lock().unwrap();
        let count = self.shard_count();
        let mut last = None;
        for s in 0..count {
            last = Some(self.with_shard_failover(s, |ep| ep.create_customer(input))?);
        }
        Ok(last.unwrap())
    }

    pub fn update_customer(
        &self,
        id: CustomerId,
        status: Option<CustomerStatus>,
        kyc_tier: Option<KycTier>,
        daily_debit_limit: Option<Amount>,
    ) -> BankResult<Customer> {
        let _schema_guard = self.schema_lock.lock().unwrap();
        let count = self.shard_count();
        let mut last = None;
        for s in 0..count {
            last = Some(self.with_shard_failover(s, |ep| {
                ep.update_customer(id, status, kyc_tier, daily_debit_limit)
            })?);
        }
        Ok(last.unwrap())
    }

    pub fn create_product(&self, input: &CreateProductInput) -> BankResult<Product> {
        let _schema_guard = self.schema_lock.lock().unwrap();
        let count = self.shard_count();
        let mut last = None;
        for s in 0..count {
            last = Some(self.with_shard_failover(s, |ep| ep.create_product(input))?);
        }
        Ok(last.unwrap())
    }

    pub fn create_account(&self, input: &CreateAccountInput) -> BankResult<Account> {
        self.create_account_with_origin(input, ExecutionOrigin::System)
    }

    pub fn create_account_with_origin(
        &self,
        input: &CreateAccountInput,
        origin: ExecutionOrigin,
    ) -> BankResult<Account> {
        if is_transit_gl_account(input.id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "account id lies in reserved Inter-Shard TRANSIT_GL range",
            ));
        }
        let buckets = self.buckets_for_accounts(&[input.id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s = self.shard_of(input.id);
        self.with_shard_failover(s, |ep| ep.create_account_with_origin(input, origin))
    }

    pub fn create_account_on_shard(
        &self,
        shard_idx: usize,
        input: &CreateAccountInput,
    ) -> BankResult<Account> {
        if is_transit_gl_account(input.id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "account id lies in reserved Inter-Shard TRANSIT_GL range",
            ));
        }
        let _ = self.try_shard(shard_idx)?;
        let buckets = self.buckets_for_accounts(&[input.id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        self.with_shard_failover(shard_idx, |ep| ep.create_account(input))
    }

    pub fn get_account(&self, id: AccountId) -> BankResult<Account> {
        Ok(self.get_account_with_shard(id)?.0)
    }

    /// Atomically returns `(Account, owning_shard_id)` under a single `BucketGate` guard.
    pub fn get_account_with_shard(&self, id: AccountId) -> BankResult<(Account, usize)> {
        let buckets = self.buckets_for_accounts(&[id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s = self.shard_of(id);
        let acct = self.with_shard_failover(s, |ep| ep.get_account(id))?;
        Ok((acct, s))
    }

    pub fn list_ledgers(&self) -> BankResult<Vec<(LedgerId, Currency)>> {
        self.with_shard_failover(0, |ep| ep.list_ledgers())
    }

    pub fn get_customer(&self, id: CustomerId) -> BankResult<Customer> {
        self.with_shard_failover(0, |ep| ep.get_customer(id))
    }

    pub fn list_products(&self) -> BankResult<Vec<Product>> {
        self.with_shard_failover(0, |ep| ep.list_products())
    }

    pub fn get_product(&self, id: ProductId) -> BankResult<Product> {
        self.with_shard_failover(0, |ep| ep.get_product(id))
    }

    pub fn cluster_metrics(&self) -> BankResult<Vec<(usize, EngineMetrics)>> {
        let n = self.shard_count();
        let mut out = Vec::with_capacity(n);
        for s in 0..n {
            let m = self.with_shard_failover(s, |ep| ep.metrics())?;
            out.push((s, m));
        }
        Ok(out)
    }

    /// Admin-plane update of account flags/limits routed to the owning shard under `BucketGate`.
    /// Forbids mutating internal `SYSTEM_TRANSIT` or `MIGRATED` coordinator bits.
    pub fn update_account(
        &self,
        id: AccountId,
        flags: Option<AccountFlags>,
        overdraft_limit: Option<Amount>,
        min_balance: Option<Amount>,
        max_single_debit: Option<Amount>,
    ) -> BankResult<(Account, usize)> {
        if is_transit_gl_account(id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "mutating Inter-Shard TRANSIT_GL accounts via API is forbidden",
            ));
        }
        if let Some(f) = flags
            && (f.contains(AccountFlags::SYSTEM_TRANSIT) || f.contains(AccountFlags::MIGRATED))
        {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "SYSTEM_TRANSIT and MIGRATED flags are managed exclusively by cluster coordinator",
            ));
        }
        let buckets = self.buckets_for_accounts(&[id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s = self.shard_of(id);
        let acct = self.with_shard_failover(s, |ep| {
            ep.update_account(id, flags, overdraft_limit, min_balance, max_single_debit)
        })?;
        Ok((acct, s))
    }

    /// Fetch tamper-evident `AccountStatement` directly from the owning shard (Hot RAM + Cold SSTables).
    /// Returns `410 EvictedDataUnavailable` if the shard evicted history in `hybrid-cdc` mode.
    pub fn get_account_statement(
        &self,
        id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        let buckets = self.buckets_for_accounts(&[id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s = self.shard_of(id);
        self.with_shard_failover(s, |ep| ep.get_account_statement(id, from_ts_ns, to_ts_ns))
    }

    /// Fetch a cluster-wide, cross-migration Read-Your-Own-Writes (RYOW) `AccountStatement`
    /// combining PostgreSQL `anvil_transfers` (`lsn <= checkpoint`) with Anvil Hot Core
    /// (`GetHotTransfersAfterLsn`) across all shards.
    ///
    /// Releases `BucketGate` before PostgreSQL network I/O so slow archive queries never block
    /// online bucket migrations, filters out internal `SHARD_MIGRATION` (`TRANSIT_GL`) sweep legs,
    /// and rejects shards with Cold SSTables unsynced to PostgreSQL rather than returning silent gaps.
    pub fn get_hybrid_ryow_statement(
        &self,
        pg_cfg: &PgConfig,
        id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        let pool = PgPool::new(pg_cfg.clone(), 1);
        self.get_hybrid_ryow_statement_pooled(&pool, id, from_ts_ns, to_ts_ns)
    }

    /// Pooled variant of [`Self::get_hybrid_ryow_statement`] reusing authenticated TLS/SCRAM
    /// PostgreSQL sessions from `pg_pool` and releasing the pooled connection BEFORE acquiring
    /// `BucketGate` so shard RPCs never pin PostgreSQL slots and slow PG I/O never stalls migrations.
    pub fn get_hybrid_ryow_statement_pooled(
        &self,
        pg_pool: &PgPool,
        id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<AccountStatement> {
        for attempt in 0..2 {
            // Query PostgreSQL BEFORE acquiring `BucketGate` and immediately return the PG
            // connection to `pg_pool` so slow PG I/O never stalls migrations and shard RPCs
            // never hold PG pool slots!
            let (ckpts, pg_transfers) = pg_pool.with_conn(|conn| {
                PostgresSink::query_cluster_account_transfers_snapshot_on(conn, id, to_ts_ns)
            })?;
            let ckpt_map: HashMap<u32, Lsn> = ckpts.into_iter().collect();

            let buckets = self.buckets_for_accounts(&[id]);
            let _bg = self.bucket_gate.acquire_shared(&buckets)?;
            // Capture `shard_count` AFTER acquiring `BucketGate` so an online `add_shard` +
            // bucket migration during PG I/O is never missed.
            let shard_count = self.shard_count();
            let owner_shard = self.shard_of(id);

            let account = self.with_shard_failover(owner_shard, |ep| ep.get_account(id))?;
            let currency = self.lookup_ledger_currency(account.ledger_id)?;

            // Check each shard's metrics & skip `GetHotTransfersAfterLsn` whenever the
            // PostgreSQL CDC checkpoint is already caught up (`ckpt >= metrics.last_lsn`)!
            let mut hot_transfers = Vec::new();
            let mut retry_pg = false;
            for s in 0..shard_count {
                let ckpt = ckpt_map.get(&(s as u32)).copied().unwrap_or(0);
                let metrics = self.with_shard_failover(s, |ep| ep.metrics())?;
                if metrics.cold_transfer_count > 0 && ckpt < metrics.last_lsn {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "shard {s} has {} Cold SSTable transfers not synced to PostgreSQL (pg_ckpt={ckpt} < last_lsn={}); disable --pg-dsn for cold-sstable clusters or run shards in hybrid-cdc mode",
                            metrics.cold_transfer_count, metrics.last_lsn
                        ),
                    ));
                }
                if ckpt >= metrics.last_lsn {
                    continue;
                }
                match self.with_shard_failover(s, |ep| ep.get_hot_transfers_after_lsn(id, ckpt)) {
                    Ok(txs) => {
                        for t in txs {
                            if t.code != transfer_code::SHARD_MIGRATION {
                                hot_transfers.push(t);
                            }
                        }
                    }
                    Err(e) if e.code == ErrorCode::AccountNotFound => {}
                    Err(e) if e.code == ErrorCode::EvictedDataUnavailable && attempt == 0 => {
                        retry_pg = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            drop(_bg);
            if retry_pg {
                continue;
            }
            return build_hybrid_ryow_statement(
                &account,
                currency,
                pg_transfers,
                hot_transfers,
                from_ts_ns,
                to_ts_ns,
            );
        }

        Err(BankError::new(
            ErrorCode::EvictedDataUnavailable,
            "PostgreSQL CDC checkpoint lags behind evicted shard transfers; retry shortly",
        ))
    }

    /// Look up a transfer by ID across CoordinatorLog (2PC + local routes), shards
    /// (Hot RAM + Cold SSTables), and optional PostgreSQL archive (`pg_cfg`).
    pub fn get_transfer_with_pg(
        &self,
        id: TransferId,
        pg_cfg: Option<&PgConfig>,
    ) -> BankResult<Transfer> {
        let pool = pg_cfg.map(|c| PgPool::new(c.clone(), 1));
        self.get_transfer_with_pg_pool(id, pool.as_ref())
    }

    /// Pooled variant of [`Self::get_transfer_with_pg`] reusing authenticated PG connections.
    pub fn get_transfer_with_pg_pool(
        &self,
        id: TransferId,
        pg_pool: Option<&PgPool>,
    ) -> BankResult<Transfer> {
        let (rec_2pc, rec_local) = self.coord_log.get_both(id);

        if let Some(rec) = rec_2pc {
            match rec.state {
                CoordTxState::Committed => {
                    let (lsn, ts) = match self.with_shard_failover(rec.debit_shard as usize, |ep| {
                        ep.get_transfer(rec.debit_post_id)
                    }) {
                        Ok(leg) => (leg.lsn, leg.timestamp_ns),
                        Err(_) => (0, 0),
                    };
                    return Ok(Transfer {
                        id: rec.tx_id,
                        debit_account_id: rec.debit_account_id,
                        credit_account_id: rec.credit_account_id,
                        ledger_id: rec.ledger_id,
                        requested_amount: rec.amount,
                        amount: rec.amount,
                        pending_id: 0,
                        timeout_secs: 0,
                        code: rec.code,
                        flags: TransferFlags::NONE,
                        status: TransferStatus::Posted,
                        lsn,
                        timestamp_ns: ts,
                        memo: rec.memo,
                    });
                }
                CoordTxState::Preparing | CoordTxState::Committing => {
                    return Ok(Transfer {
                        id: rec.tx_id,
                        debit_account_id: rec.debit_account_id,
                        credit_account_id: rec.credit_account_id,
                        ledger_id: rec.ledger_id,
                        requested_amount: rec.amount,
                        amount: rec.amount,
                        pending_id: 0,
                        timeout_secs: 0,
                        code: rec.code,
                        flags: TransferFlags::PENDING,
                        status: TransferStatus::Pending,
                        lsn: 0,
                        timestamp_ns: 0,
                        memo: rec.memo,
                    });
                }
                CoordTxState::Aborting | CoordTxState::Aborted => {
                    return Err(BankError::new(
                        ErrorCode::TransferNotFound,
                        format!("transfer {id} not found (cross-shard 2PC aborted)"),
                    ));
                }
            }
        }

        let mut tried_origin: Option<usize> = None;
        let mut saw_evicted = false;
        if let Some(loc) = rec_local
            && loc.state == LocalTxState::Committed
        {
            let s = loc.origin_shard as usize;
            if s < self.shard_count() {
                tried_origin = Some(s);
                match self.with_shard_failover(s, |ep| ep.get_transfer(id)) {
                    Ok(tx) => return Ok(tx),
                    Err(e) if e.code == ErrorCode::TransferNotFound => {
                        if let Ok(m) = self.with_shard_failover(s, |ep| ep.metrics())
                            && m.evicted_transfer_count > 0
                        {
                            saw_evicted = true;
                        }
                    }
                    Err(e) if e.code == ErrorCode::EvictedDataUnavailable => {
                        saw_evicted = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        for s in 0..self.shard_count() {
            if tried_origin == Some(s) {
                continue;
            }
            match self.with_shard_failover(s, |ep| ep.get_transfer(id)) {
                Ok(tx) => return Ok(tx),
                Err(e) if e.code == ErrorCode::TransferNotFound => {
                    if let Ok(m) = self.with_shard_failover(s, |ep| ep.metrics())
                        && m.evicted_transfer_count > 0
                    {
                        saw_evicted = true;
                    }
                }
                Err(e) if e.code == ErrorCode::EvictedDataUnavailable => {
                    saw_evicted = true;
                }
                Err(e) => return Err(e),
            }
        }

        if let Some(pool) = pg_pool {
            if let Some(tx) =
                pool.with_conn(|conn| PostgresSink::query_transfer_by_id_on(conn, id))?
            {
                return Ok(tx);
            }
            // PostgreSQL archive holds every evicted transfer (`evicted_through_lsn <= pg_checkpoint_lsn`),
            // so absence in both shards and PostgreSQL confirms `404 TransferNotFound`.
            return Err(BankError::new(
                ErrorCode::TransferNotFound,
                format!("transfer {id} not found"),
            ));
        }

        if saw_evicted {
            return Err(BankError::new(
                ErrorCode::EvictedDataUnavailable,
                format!(
                    "transfer {id} not found in hot/cold shards and historical transfers were evicted under Hybrid CDC"
                ),
            ));
        }

        Err(BankError::new(
            ErrorCode::TransferNotFound,
            format!("transfer {id} not found"),
        ))
    }

    pub fn get_transfer(&self, id: TransferId) -> BankResult<Transfer> {
        self.get_transfer_with_pg(id, None)
    }

    /// Returns `true` for deterministic pre-commit business/validation errors that guarantee
    /// the shard engine did NOT commit any WAL record (safe to clear newly written `Intent`s).
    fn is_deterministic_precommit_error(code: ErrorCode) -> bool {
        !matches!(
            code,
            ErrorCode::StorageIo
                | ErrorCode::ShardUnavailable
                | ErrorCode::QuorumTimeout
                | ErrorCode::NotLeader
                | ErrorCode::FencedTerm
                | ErrorCode::EngineShuttingDown
                | ErrorCode::ProtocolError
                | ErrorCode::LockContention
                | ErrorCode::ChecksumMismatch
                | ErrorCode::HashChainBroken
                | ErrorCode::CorruptRecord
                | ErrorCode::CorruptSnapshot
                | ErrorCode::IntegrityViolation
        )
    }

    /// Clear ONLY newly written `LocalTxState::Intent` records on deterministic pre-commit failure
    /// (never downgrading an already-`Committed` entry).
    fn clear_new_local_intents(&self, shard_id: usize, newly_written: &[(TransferId, [u8; 16])]) {
        if newly_written.is_empty() {
            return;
        }
        let ids: Vec<TransferId> = newly_written.iter().map(|&(tid, _)| tid).collect();
        let locals = self.coord_log.get_locals_batch(&ids);
        let mut to_clear = Vec::with_capacity(newly_written.len());
        for (&(tid, fp), cur_opt) in newly_written.iter().zip(locals) {
            if let Some(cur) = cur_opt
                && cur.state == LocalTxState::Intent
                && cur.origin_shard == shard_id as u32
                && cur.fingerprint == fp
            {
                to_clear.push(LocalRoutedRecord {
                    tx_id: tid,
                    state: LocalTxState::Rejected,
                    origin_shard: shard_id as u32,
                    fingerprint: fp,
                    lsn: 0,
                    amount: 0,
                    status: TransferStatus::VoidRecord,
                });
            }
        }
        let _ = self.coord_log.append_local_batch(&to_clear);
    }

    /// Probe an unresolved `LocalTxState::Intent` on `origin_shard` read-only after a bucket
    /// migrated away, updating `CoordinatorLog` to `Committed` or `Rejected` (never mutating `origin`).
    /// Always verifies `tx.canonical_fingerprint()` against `expected_fp` and never erases a real
    /// committed transfer on `origin_shard`.
    fn resolve_migrated_local_intent(
        &self,
        tx_id: TransferId,
        expected_fp: [u8; 16],
        origin_shard: usize,
    ) -> BankResult<Option<TransferOutcome>> {
        match self.with_shard_failover(origin_shard, |ep| ep.get_transfer(tx_id)) {
            Ok(tx) => {
                let actual_fp = tx.canonical_fingerprint();
                self.coord_log.append_local(&LocalRoutedRecord {
                    tx_id: tx.id,
                    state: LocalTxState::Committed,
                    origin_shard: origin_shard as u32,
                    fingerprint: actual_fp,
                    lsn: tx.lsn,
                    amount: tx.amount,
                    status: tx.status,
                })?;
                if actual_fp != expected_fp {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!(
                            "transfer {tx_id} already committed on origin shard {origin_shard} with different parameters"
                        ),
                    ));
                }
                Ok(Some(TransferOutcome::IdempotentExists {
                    id: tx.id,
                    lsn: tx.lsn,
                    amount: tx.amount,
                    status: tx.status,
                }))
            }
            Err(e) if e.code == ErrorCode::TransferNotFound => {
                let m = self.with_shard_failover(origin_shard, |ep| ep.metrics())?;
                if m.evicted_transfer_count > 0 {
                    return Err(BankError::new(
                        ErrorCode::ShardUnavailable,
                        format!(
                            "origin shard {origin_shard} evicted transfers under Hybrid CDC; cannot safely confirm prior local intent {tx_id} after bucket migration"
                        ),
                    ));
                }
                self.coord_log.append_local(&LocalRoutedRecord {
                    tx_id,
                    state: LocalTxState::Rejected,
                    origin_shard: origin_shard as u32,
                    fingerprint: expected_fp,
                    lsn: 0,
                    amount: 0,
                    status: TransferStatus::VoidRecord,
                })?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Safely reconcile a pre-existing (or `IdempotencyConflict`-rejected) `LocalTxState::Intent`
    /// on `origin_shard` after a `TransferOutcome::Rejected` response, WITHOUT ever erasing a real
    /// committed transfer:
    /// - Probes `origin_shard.get_transfer(tx_id)` read-only (outside `coord_log` lock).
    /// - If `Ok(tx)` -> promotes `ALOC(Committed)` with `tx.canonical_fingerprint()`.
    /// - If `Err(TransferNotFound)` and `metrics.evicted_transfer_count == 0` -> proves `tx_id`
    ///   was NEVER committed on `origin_shard`, safely clearing `ALOC(Intent)` -> `ALOC(Rejected)`.
    /// - Otherwise (evicted history or transient error) -> leaves `ALOC(Intent)` intact (fail-closed).
    fn reconcile_rejected_local_intent(
        &self,
        origin_shard: usize,
        tx_id: TransferId,
        expected_fp: [u8; 16],
    ) -> BankResult<()> {
        match self.with_shard_failover(origin_shard, |ep| ep.get_transfer(tx_id)) {
            Ok(tx) => {
                self.coord_log.append_local(&LocalRoutedRecord {
                    tx_id: tx.id,
                    state: LocalTxState::Committed,
                    origin_shard: origin_shard as u32,
                    fingerprint: tx.canonical_fingerprint(),
                    lsn: tx.lsn,
                    amount: tx.amount,
                    status: tx.status,
                })?;
            }
            Err(e) if e.code == ErrorCode::TransferNotFound => {
                if let Ok(m) = self.with_shard_failover(origin_shard, |ep| ep.metrics())
                    && m.evicted_transfer_count == 0
                    && let Some(cur) = self.coord_log.get_local(tx_id)
                    && cur.state == LocalTxState::Intent
                    && cur.origin_shard == origin_shard as u32
                {
                    self.coord_log.append_local(&LocalRoutedRecord {
                        tx_id,
                        state: LocalTxState::Rejected,
                        origin_shard: origin_shard as u32,
                        fingerprint: expected_fp,
                        lsn: 0,
                        amount: 0,
                        status: TransferStatus::VoidRecord,
                    })?;
                }
            }
            Err(_) => {
                // Fail closed: keep `ALOC(Intent)` intact for `recover_in_flight()`.
            }
        }
        Ok(())
    }

    fn record_local_outcomes(
        &self,
        shard_id: usize,
        tx_fps: &[(TransferId, [u8; 16])],
        newly_written: &[(TransferId, [u8; 16])],
        outcomes: &[TransferOutcome],
    ) -> BankResult<()> {
        let mut to_reconcile: Vec<(usize, TransferId, [u8; 16])> = Vec::new();
        {
            let mut to_append: Vec<LocalRoutedRecord> = Vec::with_capacity(outcomes.len());
            let mut staged_committed: HashSet<TransferId> = HashSet::with_capacity(outcomes.len());
            let mut staged_rejected: HashSet<TransferId> = HashSet::new();
            let has_rejected = outcomes
                .iter()
                .any(|o| matches!(o, TransferOutcome::Rejected { .. }));
            let existing_locals: Option<HashMap<TransferId, LocalRoutedRecord>> = if has_rejected {
                let ids: Vec<TransferId> = tx_fps.iter().map(|&(tid, _)| tid).collect();
                let batch = self.coord_log.get_locals_batch(&ids);
                let mut map = HashMap::with_capacity(ids.len());
                for (tid, rec_opt) in ids.into_iter().zip(batch) {
                    if let Some(rec) = rec_opt {
                        map.insert(tid, rec);
                    }
                }
                Some(map)
            } else {
                None
            };
            for (idx, outcome) in outcomes.iter().enumerate() {
                let matched = tx_fps
                    .get(idx)
                    .filter(|(tid, _)| match outcome {
                        TransferOutcome::Committed { id, .. }
                        | TransferOutcome::IdempotentExists { id, .. }
                        | TransferOutcome::Rejected { id, .. } => tid == id,
                    })
                    .or_else(|| {
                        let oid = match outcome {
                            TransferOutcome::Committed { id, .. }
                            | TransferOutcome::IdempotentExists { id, .. }
                            | TransferOutcome::Rejected { id, .. } => *id,
                        };
                        tx_fps.iter().find(|(tid, _)| *tid == oid)
                    });
                let Some(&(tid, fp)) = matched else {
                    continue;
                };
                match outcome {
                    TransferOutcome::Committed {
                        id,
                        lsn,
                        amount,
                        status,
                    }
                    | TransferOutcome::IdempotentExists {
                        id,
                        lsn,
                        amount,
                        status,
                    } => {
                        if staged_rejected.remove(&tid) {
                            to_append.retain(|r| r.tx_id != tid);
                        }
                        if staged_committed.insert(tid) {
                            to_append.push(LocalRoutedRecord {
                                tx_id: *id,
                                state: LocalTxState::Committed,
                                origin_shard: shard_id as u32,
                                fingerprint: fp,
                                lsn: *lsn,
                                amount: *amount,
                                status: *status,
                            });
                        }
                    }
                    TransferOutcome::Rejected { code, .. } => {
                        if staged_committed.contains(&tid) || staged_rejected.contains(&tid) {
                            continue;
                        }
                        let cur_opt = existing_locals.as_ref().and_then(|m| m.get(&tid).copied());
                        if cur_opt
                            .map(|cur| cur.state == LocalTxState::Committed)
                            .unwrap_or(false)
                        {
                            continue;
                        }
                        let is_newly_written = newly_written.iter().any(|(ntid, _)| *ntid == tid);
                        let safe_new_reject = is_newly_written
                            && !matches!(
                                code,
                                ErrorCode::IdempotencyConflict
                                    | ErrorCode::IdempotencyWindowExpired
                                    | ErrorCode::AccountMigrated
                                    | ErrorCode::InvalidTransferFlags
                            );
                        if safe_new_reject {
                            staged_rejected.insert(tid);
                            to_append.push(LocalRoutedRecord {
                                tx_id: tid,
                                state: LocalTxState::Rejected,
                                origin_shard: shard_id as u32,
                                fingerprint: fp,
                                lsn: 0,
                                amount: 0,
                                status: TransferStatus::VoidRecord,
                            });
                        } else if let Some(cur) = cur_opt
                            && cur.state == LocalTxState::Intent
                            && !to_reconcile.iter().any(|(_, rtid, _)| *rtid == tid)
                        {
                            // NEVER erase a pre-existing `ALOC(Intent)` (e.g., via LINKED short-circuit
                            // or `IdempotencyConflict`) without read-only shard reconciliation!
                            to_reconcile.push((cur.origin_shard as usize, tid, cur.fingerprint));
                        }
                    }
                }
            }
            to_reconcile.retain(|(_, rtid, _)| !staged_committed.contains(rtid));
            self.coord_log.append_local_batch(&to_append)?;
        }
        for (origin, tid, fp) in to_reconcile {
            self.reconcile_rejected_local_intent(origin, tid, fp)?;
        }
        Ok(())
    }

    /// Submit a single transfer with automatic product fee calculation on the owning shard.
    /// Uses exact `compose_linked_transfer_with_fee` leg fingerprints so `CoordinatorLog`
    /// `ALOC` records stay bit-for-bit identical with shard WAL transfers across crash recovery
    /// and online bucket migrations.
    pub fn submit_transfer_with_fee(
        &self,
        principal: TransferInput,
        fee_transfer_id: TransferId,
    ) -> BankResult<(Vec<TransferOutcome>, Amount)> {
        if is_transit_gl_account(principal.debit_account_id)
            || is_transit_gl_account(principal.credit_account_id)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "direct client transfers touching Inter-Shard TRANSIT_GL accounts are forbidden",
            ));
        }
        if (principal.flags.bits() & !TransferFlags::USER_MASK.bits()) != 0 {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                format!(
                    "transfer flags contain reserved or unknown bits: {:#x}",
                    principal.flags.bits()
                ),
            ));
        }
        if principal.id == 0
            || is_reserved_coord_leg_id(principal.id)
            || (fee_transfer_id != 0 && is_reserved_coord_leg_id(fee_transfer_id))
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer id must be non-zero and outside reserved 2PC/migration coordinator namespace",
            ));
        }
        if principal.debit_account_id == 0 || principal.credit_account_id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "submit_transfer_with_fee requires explicit non-zero debit_account_id and credit_account_id",
            ));
        }

        let buckets =
            self.buckets_for_accounts(&[principal.debit_account_id, principal.credit_account_id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let d_shard = self.shard_of(principal.debit_account_id);
        let c_shard = self.shard_of(principal.credit_account_id);

        // Compose exact engine legs upfront so `tx_fps` matches `Transfer::canonical_fingerprint()`
        // bit-for-bit (including `LINKED` on principal when `fee > 0`, and omitting `fee_transfer_id` when `fee == 0`).
        let debit_acct =
            self.with_shard_failover(d_shard, |ep| ep.get_account(principal.debit_account_id))?;
        let (composed_legs, expected_fee) = if debit_acct.product_id != 0 {
            let prod = self.get_product(debit_acct.product_id)?;
            compose_linked_transfer_with_fee(principal.clone(), fee_transfer_id, &prod)?
        } else {
            (vec![principal.clone()], 0)
        };

        let tx_fps: Vec<(TransferId, [u8; 16])> = composed_legs
            .iter()
            .map(|l| (l.id, l.canonical_fingerprint()))
            .collect();
        let mut lock_ids: Vec<TransferId> = tx_fps.iter().map(|(tid, _)| *tid).collect();
        lock_ids.sort_unstable();
        lock_ids.dedup();
        let _tx_guards: Vec<_> = lock_ids.iter().map(|&tid| self.lock_tx(tid)).collect();

        let is_elastic = matches!(self.strategy, ShardStrategy::VirtualBuckets { .. });
        let mut newly_written: Vec<(TransferId, [u8; 16])> = Vec::new();

        if is_elastic {
            let mut all_committed = true;
            let mut cached = Vec::with_capacity(tx_fps.len());
            let mut any_committed_elsewhere = false;

            for &(tid, fp) in &tx_fps {
                let (prev_2pc, prev_loc) = self.coord_log.get_both(tid);
                let has_2pc = prev_2pc.is_some();
                if has_2pc {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!("transfer {tid} already exists in cross-shard 2PC log"),
                    ));
                }
                if let Some(loc) = prev_loc {
                    if loc.fingerprint != fp {
                        return Err(BankError::new(
                            ErrorCode::IdempotencyConflict,
                            format!("transfer {tid} already exists with different parameters"),
                        ));
                    }
                    if loc.state == LocalTxState::Intent
                        && (loc.origin_shard as usize != d_shard || d_shard != c_shard)
                        && let Some(resolved) =
                            self.resolve_migrated_local_intent(tid, fp, loc.origin_shard as usize)?
                    {
                        cached.push(resolved);
                        any_committed_elsewhere = true;
                        continue;
                    }
                    if loc.state == LocalTxState::Committed {
                        if loc.origin_shard as usize != d_shard {
                            any_committed_elsewhere = true;
                        }
                        cached.push(TransferOutcome::IdempotentExists {
                            id: loc.tx_id,
                            lsn: loc.lsn,
                            amount: loc.amount,
                            status: loc.status,
                        });
                        continue;
                    }
                }
                all_committed = false;
            }
            if all_committed {
                return Ok((cached, expected_fee));
            }
            if any_committed_elsewhere {
                return Err(BankError::new(
                    ErrorCode::IdempotencyConflict,
                    "fee-assessed transfer contains leg(s) already committed on another shard before bucket migration",
                ));
            }
        }

        if d_shard != c_shard {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "apply_product_fee requires debit ({} on shard {d_shard}) and credit ({} on shard {c_shard}) to reside on the same shard",
                    principal.debit_account_id, principal.credit_account_id
                ),
            ));
        }

        if is_elastic {
            let mut new_intents = Vec::with_capacity(tx_fps.len());
            for &(tid, fp) in &tx_fps {
                // Only write & track genuinely NEW `Intent`s; NEVER mark a pre-existing `Intent`
                // from an earlier crashed attempt as newly written (prevents clearing committed tx!).
                if self.coord_log.get_local(tid).is_none() {
                    new_intents.push(LocalRoutedRecord {
                        tx_id: tid,
                        state: LocalTxState::Intent,
                        origin_shard: d_shard as u32,
                        fingerprint: fp,
                        lsn: 0,
                        amount: 0,
                        status: TransferStatus::Pending,
                    });
                }
            }
            self.coord_log.append_local_batch(&new_intents)?;
            for rec in &new_intents {
                newly_written.push((rec.tx_id, rec.fingerprint));
            }
        }

        let res = self.with_shard_failover(d_shard, |ep| {
            ep.submit_transfer_with_fee(&principal, fee_transfer_id)
        });
        match res {
            Ok((outcomes, fee)) => {
                if is_elastic {
                    self.record_local_outcomes(d_shard, &tx_fps, &newly_written, &outcomes)?;
                }
                Ok((outcomes, fee))
            }
            Err(e) => {
                if is_elastic && Self::is_deterministic_precommit_error(e.code) {
                    self.clear_new_local_intents(d_shard, &newly_written);
                }
                Err(e)
            }
        }
    }

    /// Submit a batch of transfers (up to `MAX_TRANSFER_BATCH_SIZE`).
    /// - Rejects duplicate `TransferId`s within the batch (`400 InvalidInput`).
    /// - If all legs target the same shard, dispatches as one atomic shard batch (supporting `LINKED` chains).
    /// - If legs span multiple shards, rejects any `LINKED` flag (`400 InvalidInput`) and routes each
    ///   independent leg via `submit_transfer` (intra-shard or cross-shard 2PC).
    pub fn submit_transfers_batch(
        &self,
        inputs: Vec<TransferInput>,
    ) -> BankResult<Vec<TransferOutcome>> {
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
        let mut seen_ids = HashSet::with_capacity(inputs.len());
        for leg in &inputs {
            if !seen_ids.insert(leg.id) {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("duplicate transfer id {} within batch", leg.id),
                ));
            }
            if is_transit_gl_account(leg.debit_account_id)
                || is_transit_gl_account(leg.credit_account_id)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "direct client transfers touching Inter-Shard TRANSIT_GL accounts are forbidden",
                ));
            }
            if (leg.flags.bits() & !TransferFlags::USER_MASK.bits()) != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidTransferFlags,
                    format!(
                        "transfer {} flags contain reserved or unknown bits: {:#x}",
                        leg.id,
                        leg.flags.bits()
                    ),
                ));
            }
            if leg.id == 0
                || is_reserved_coord_leg_id(leg.id)
                || (leg.pending_id != 0 && is_reserved_coord_leg_id(leg.pending_id))
            {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "transfer id must be non-zero and transfer/pending_id must be outside reserved 2PC/migration coordinator namespace",
                ));
            }
        }

        // Fast idempotency check for already-Committed batches under ONE `coord_log` lock
        // (survives Hybrid CDC eviction of `pending_id`!).
        if let Some(cached) = self.coord_log.check_all_committed_local(&inputs)? {
            return Ok(cached);
        }

        // Resolve any omitted account IDs ONLY for POST_PENDING / VOID_PENDING / REVERSAL with pending_id
        // (matching `submit_transfer` strictly; forbids single-sided zero accounts and TRANSIT_GL!).
        // Acquire `runtime.read()` ONCE for the common case (all legs have explicit account IDs),
        // dropping it before any network `get_transfer` RPC.
        let mut all_accounts: Vec<AccountId> = Vec::with_capacity(inputs.len() * 2);
        let mut resolved_shards: Vec<Option<usize>> = Vec::with_capacity(inputs.len());
        let has_omitted = inputs
            .iter()
            .any(|leg| leg.debit_account_id == 0 || leg.credit_account_id == 0);
        if !has_omitted {
            let rt = self.runtime.read().unwrap();
            for leg in &inputs {
                all_accounts.push(leg.debit_account_id);
                all_accounts.push(leg.credit_account_id);
                let ds = self.resolve_shard_with_rt(&rt, leg.debit_account_id);
                let cs = self.resolve_shard_with_rt(&rt, leg.credit_account_id);
                resolved_shards.push(if ds == cs { Some(ds) } else { None });
            }
        } else {
            for leg in &inputs {
                if leg.debit_account_id != 0 && leg.credit_account_id != 0 {
                    all_accounts.push(leg.debit_account_id);
                    all_accounts.push(leg.credit_account_id);
                    let ds = self.shard_of(leg.debit_account_id);
                    let cs = self.shard_of(leg.credit_account_id);
                    resolved_shards.push(if ds == cs { Some(ds) } else { None });
                } else if leg.debit_account_id == 0
                    && leg.credit_account_id == 0
                    && leg.pending_id != 0
                    && (leg.flags.contains(TransferFlags::POST_PENDING)
                        || leg.flags.contains(TransferFlags::VOID_PENDING)
                        || leg.flags.contains(TransferFlags::REVERSAL))
                {
                    let orig = self.get_transfer(leg.pending_id)?;
                    if is_transit_gl_account(orig.debit_account_id)
                        || is_transit_gl_account(orig.credit_account_id)
                    {
                        return Err(BankError::new(
                            ErrorCode::ReservedSystemAccount,
                            "direct client operations referencing Inter-Shard TRANSIT_GL transfers are forbidden",
                        ));
                    }
                    all_accounts.push(orig.debit_account_id);
                    all_accounts.push(orig.credit_account_id);
                    let ds = self.shard_of(orig.debit_account_id);
                    let cs = self.shard_of(orig.credit_account_id);
                    resolved_shards.push(if ds == cs { Some(ds) } else { None });
                } else {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "routed transfer requires non-zero debit_account_id and credit_account_id (or both 0 with pending_id for POST_PENDING/VOID_PENDING/REVERSAL)",
                    ));
                }
            }
        }

        let first_shard = resolved_shards[0];
        let all_same_shard =
            first_shard.is_some() && resolved_shards.iter().all(|&s| s == first_shard);

        if all_same_shard {
            let buckets = self.buckets_for_accounts(&all_accounts);
            let _bg = self.bucket_gate.acquire_shared(&buckets)?;
            // Re-verify all accounts still resolve to the same single shard under ONE `runtime.read()`!
            let verified_single_shard = {
                let rt = self.runtime.read().unwrap();
                let s = self.resolve_shard_with_rt(&rt, all_accounts[0]);
                if all_accounts
                    .iter()
                    .all(|&a| self.resolve_shard_with_rt(&rt, a) == s)
                {
                    Some(s)
                } else {
                    None
                }
            };
            if let Some(s) = verified_single_shard {
                let mut lock_ids: Vec<TransferId> = inputs.iter().map(|l| l.id).collect();
                lock_ids.sort_unstable();
                let _tx_guards: Vec<_> = lock_ids.iter().map(|&tid| self.lock_tx(tid)).collect();

                let is_elastic = matches!(self.strategy, ShardStrategy::VirtualBuckets { .. });
                let tx_fps: Vec<(TransferId, [u8; 16])> = inputs
                    .iter()
                    .map(|l| (l.id, l.canonical_fingerprint()))
                    .collect();
                let mut newly_written: Vec<(TransferId, [u8; 16])> = Vec::new();

                if is_elastic {
                    let mut all_committed = true;
                    let mut cached_outcomes = Vec::with_capacity(inputs.len());
                    let mut any_committed_elsewhere = false;

                    // Single batch snapshot of `coord_log` (1 lock instead of 2*N locks!).
                    let orig_ids: Vec<TransferId> = inputs.iter().map(|l| l.id).collect();
                    let snapshots = self.coord_log.get_both_batch(&orig_ids);
                    let mut needs_intent: Vec<bool> = Vec::with_capacity(inputs.len());

                    for ((leg, &(_, fp)), (prev_2pc, prev_loc)) in
                        inputs.iter().zip(tx_fps.iter()).zip(snapshots)
                    {
                        if let Some(prev) = prev_2pc {
                            return Err(BankError::new(
                                ErrorCode::IdempotencyConflict,
                                format!(
                                    "transfer {} already exists in cross-shard 2PC log (state={:?})",
                                    prev.tx_id, prev.state
                                ),
                            ));
                        }
                        if let Some(loc) = prev_loc {
                            if fp != loc.fingerprint {
                                return Err(BankError::new(
                                    ErrorCode::IdempotencyConflict,
                                    format!(
                                        "transfer {} already exists locally with different parameters",
                                        leg.id
                                    ),
                                ));
                            }
                            if loc.state == LocalTxState::Intent && loc.origin_shard as usize != s {
                                if let Some(resolved) = self.resolve_migrated_local_intent(
                                    leg.id,
                                    fp,
                                    loc.origin_shard as usize,
                                )? {
                                    cached_outcomes.push(resolved);
                                    any_committed_elsewhere = true;
                                    needs_intent.push(false);
                                    continue;
                                }
                                // Stale migrated intent confirmed not committed and cleared to Rejected.
                                all_committed = false;
                                needs_intent.push(true);
                                continue;
                            }
                            if loc.state == LocalTxState::Committed {
                                if loc.origin_shard as usize != s {
                                    any_committed_elsewhere = true;
                                }
                                cached_outcomes.push(TransferOutcome::IdempotentExists {
                                    id: loc.tx_id,
                                    lsn: loc.lsn,
                                    amount: loc.amount,
                                    status: loc.status,
                                });
                                needs_intent.push(false);
                                continue;
                            }
                            // Pre-existing same-shard `Intent`: preserve it (never mark newly written).
                            all_committed = false;
                            needs_intent.push(false);
                            continue;
                        }
                        all_committed = false;
                        needs_intent.push(true);
                    }
                    if all_committed {
                        return Ok(cached_outcomes);
                    }
                    if any_committed_elsewhere {
                        return Err(BankError::new(
                            ErrorCode::IdempotencyConflict,
                            "batch contains transfer id(s) already committed on another shard before bucket migration",
                        ));
                    }

                    let mut new_intents = Vec::with_capacity(tx_fps.len());
                    for (&(tid, fp), need) in tx_fps.iter().zip(needs_intent) {
                        // Only write & track genuinely NEW `Intent`s; never clear pre-existing `Intent`s.
                        if need {
                            new_intents.push(LocalRoutedRecord {
                                tx_id: tid,
                                state: LocalTxState::Intent,
                                origin_shard: s as u32,
                                fingerprint: fp,
                                lsn: 0,
                                amount: 0,
                                status: TransferStatus::Pending,
                            });
                        }
                    }
                    self.coord_log.append_local_batch(&new_intents)?;
                    for rec in &new_intents {
                        newly_written.push((rec.tx_id, rec.fingerprint));
                    }
                }
                let res = self.with_shard_failover(s, |ep| ep.submit_transfers(&inputs));
                return match res {
                    Ok(outcomes) => {
                        if is_elastic {
                            self.record_local_outcomes(s, &tx_fps, &newly_written, &outcomes)?;
                        }
                        Ok(outcomes)
                    }
                    Err(e) => {
                        if is_elastic && Self::is_deterministic_precommit_error(e.code) {
                            self.clear_new_local_intents(s, &newly_written);
                        }
                        Err(e)
                    }
                };
            }
        }

        // Multi-shard batch: before forbidding LINKED chains, check if this exact batch already
        // committed (or left unresolved ALOC(Intent)s) on a prior shard before bucket migration!
        if inputs
            .iter()
            .any(|l| l.flags.contains(TransferFlags::LINKED))
        {
            if matches!(self.strategy, ShardStrategy::VirtualBuckets { .. }) {
                let buckets = self.buckets_for_accounts(&all_accounts);
                let _bg = self.bucket_gate.acquire_shared(&buckets)?;
                let mut lock_ids: Vec<TransferId> = inputs.iter().map(|l| l.id).collect();
                lock_ids.sort_unstable();
                let _tx_guards: Vec<_> = lock_ids.iter().map(|&tid| self.lock_tx(tid)).collect();

                let mut all_committed = true;
                let mut any_committed = false;
                let mut cached = Vec::with_capacity(inputs.len());
                for leg in &inputs {
                    let fp = leg.canonical_fingerprint();
                    let (prev_2pc, prev_loc) = self.coord_log.get_both(leg.id);
                    let has_2pc = prev_2pc.is_some();
                    if has_2pc {
                        return Err(BankError::new(
                            ErrorCode::IdempotencyConflict,
                            format!("transfer {} already exists in cross-shard 2PC log", leg.id),
                        ));
                    }
                    if let Some(loc) = prev_loc {
                        if loc.fingerprint != fp {
                            return Err(BankError::new(
                                ErrorCode::IdempotencyConflict,
                                format!(
                                    "transfer {} already exists locally with different parameters",
                                    leg.id
                                ),
                            ));
                        }
                        if loc.state == LocalTxState::Committed {
                            cached.push(TransferOutcome::IdempotentExists {
                                id: loc.tx_id,
                                lsn: loc.lsn,
                                amount: loc.amount,
                                status: loc.status,
                            });
                            any_committed = true;
                            continue;
                        }
                        if loc.state == LocalTxState::Intent
                            && let Some(resolved) = self.resolve_migrated_local_intent(
                                leg.id,
                                fp,
                                loc.origin_shard as usize,
                            )?
                        {
                            cached.push(resolved);
                            any_committed = true;
                            continue;
                        }
                    }
                    all_committed = false;
                }
                if all_committed {
                    return Ok(cached);
                }
                if any_committed {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        "LINKED batch contains transfer id(s) already committed on another shard before bucket migration",
                    ));
                }
            }
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cross-shard LINKED transfer chains are not supported; colocate accounts on the same shard or submit non-linked legs",
            ));
        }

        let mut results = Vec::with_capacity(inputs.len());
        for leg in inputs {
            let leg_id = leg.id;
            match self.submit_transfer(leg) {
                Ok(ShardedTransferResult::Local(o)) => results.push(o),
                Ok(ShardedTransferResult::CrossShardCommitted { tx_id, amount, .. }) => {
                    results.push(TransferOutcome::Committed {
                        id: tx_id,
                        lsn: 0,
                        amount,
                        status: TransferStatus::Posted,
                    });
                }
                Ok(ShardedTransferResult::CrossShardAborted { tx_id, reason, .. }) => {
                    results.push(TransferOutcome::Rejected {
                        id: tx_id,
                        code: ErrorCode::CrossShardAborted,
                        message: reason,
                    });
                }
                Err(e) if Self::is_deterministic_precommit_error(e.code) => {
                    results.push(TransferOutcome::Rejected {
                        id: leg_id,
                        code: e.code,
                        message: e.message,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(results)
    }

    /// Admin-plane loan disbursement routed to the shard owning both `loan_account_id` and `target_account_id`.
    /// Uses exact `TransferInput::canonical_fingerprint()` matching `CoreBankEngine::disburse_loan`.
    pub fn disburse_loan(
        &self,
        transfer_id: TransferId,
        loan_account_id: AccountId,
        target_account_id: AccountId,
        amount: Amount,
        memo: FixedStr<64>,
    ) -> BankResult<TransferOutcome> {
        if is_transit_gl_account(loan_account_id) || is_transit_gl_account(target_account_id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "loan disbursement cannot touch Inter-Shard TRANSIT_GL accounts",
            ));
        }
        if transfer_id == 0 || is_reserved_coord_leg_id(transfer_id) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer_id must be non-zero and outside reserved 2PC/migration coordinator namespace",
            ));
        }
        let buckets = self.buckets_for_accounts(&[loan_account_id, target_account_id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s_loan = self.shard_of(loan_account_id);
        let s_target = self.shard_of(target_account_id);

        let loan_acct = self.with_shard_failover(s_loan, |ep| ep.get_account(loan_account_id))?;
        let canonical_input = TransferInput {
            id: transfer_id,
            debit_account_id: loan_account_id,
            credit_account_id: target_account_id,
            ledger_id: loan_acct.ledger_id,
            amount,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::LOAN_DISBURSEMENT,
            flags: TransferFlags::NONE,
            memo,
        };
        let fp = canonical_input.canonical_fingerprint();

        let _tx_guard = self.lock_tx(transfer_id);
        let is_elastic = matches!(self.strategy, ShardStrategy::VirtualBuckets { .. });
        let mut wrote_intent = false;
        if is_elastic {
            let (prev_2pc, prev_loc) = self.coord_log.get_both(transfer_id);
            let has_2pc = prev_2pc.is_some();
            if has_2pc {
                return Err(BankError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("transfer {transfer_id} already exists in cross-shard 2PC log"),
                ));
            }
            if let Some(loc) = prev_loc {
                if loc.fingerprint != fp {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!(
                            "loan disbursement {transfer_id} already exists with different parameters"
                        ),
                    ));
                }
                if loc.state == LocalTxState::Committed {
                    return Ok(TransferOutcome::IdempotentExists {
                        id: loc.tx_id,
                        lsn: loc.lsn,
                        amount: loc.amount,
                        status: loc.status,
                    });
                }
                if loc.state == LocalTxState::Intent
                    && (loc.origin_shard as usize != s_loan || s_loan != s_target)
                    && let Some(resolved) = self.resolve_migrated_local_intent(
                        transfer_id,
                        fp,
                        loc.origin_shard as usize,
                    )?
                {
                    return Ok(resolved);
                }
            }
        }
        if s_loan != s_target {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "loan_account_id ({loan_account_id} on shard {s_loan}) and target_account_id ({target_account_id} on shard {s_target}) must reside on the same shard for atomic disbursement"
                ),
            ));
        }
        if is_elastic {
            // Only write & track a genuinely NEW `Intent`; never mark a pre-existing `Intent`
            // from an earlier crashed attempt as newly written (prevents clearing committed tx!).
            if self.coord_log.get_local(transfer_id).is_none() {
                self.coord_log.append_local(&LocalRoutedRecord {
                    tx_id: transfer_id,
                    state: LocalTxState::Intent,
                    origin_shard: s_loan as u32,
                    fingerprint: fp,
                    lsn: 0,
                    amount: 0,
                    status: TransferStatus::Pending,
                })?;
                wrote_intent = true;
            }
        }

        let res = self.with_shard_failover(s_loan, |ep| {
            ep.disburse_loan(
                transfer_id,
                loan_account_id,
                target_account_id,
                amount,
                memo,
            )
        });
        match res {
            Ok(outcome) => {
                if is_elastic {
                    let newly: &[(TransferId, [u8; 16])] = if wrote_intent {
                        &[(transfer_id, fp)]
                    } else {
                        &[]
                    };
                    self.record_local_outcomes(
                        s_loan,
                        &[(transfer_id, fp)],
                        newly,
                        std::slice::from_ref(&outcome),
                    )?;
                }
                Ok(outcome)
            }
            Err(e) => {
                if wrote_intent && Self::is_deterministic_precommit_error(e.code) {
                    self.clear_new_local_intents(s_loan, &[(transfer_id, fp)]);
                }
                Err(e)
            }
        }
    }

    /// Client-plane loan principal & interest repayment routed to the shard owning `source_account_id`
    /// and `loan_account_id`. Uses exact `TransferInput::canonical_fingerprint()` matching
    /// `CoreBankEngine::repay_loan`.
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
        if is_transit_gl_account(source_account_id) || is_transit_gl_account(loan_account_id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "loan repayment cannot touch Inter-Shard TRANSIT_GL accounts",
            ));
        }
        if principal_amount == 0 && interest_amount == 0 {
            return Err(BankError::new(
                ErrorCode::ZeroAmountTransfer,
                "loan repayment requires non-zero principal_amount or interest_amount",
            ));
        }
        if (principal_amount > 0 && principal_tx_id == 0)
            || (interest_amount > 0 && interest_tx_id == 0)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "non-zero principal_amount/interest_amount requires a non-zero transfer id",
            ));
        }
        if principal_amount > 0 && interest_amount > 0 && principal_tx_id == interest_tx_id {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "principal_transfer_id and interest_transfer_id must be distinct",
            ));
        }
        if (principal_tx_id != 0 && is_reserved_coord_leg_id(principal_tx_id))
            || (interest_tx_id != 0 && is_reserved_coord_leg_id(interest_tx_id))
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer id uses reserved 2PC/migration coordinator namespace",
            ));
        }

        let buckets = self.buckets_for_accounts(&[source_account_id, loan_account_id]);
        let _bg = self.bucket_gate.acquire_shared(&buckets)?;
        let s_src = self.shard_of(source_account_id);
        let s_loan = self.shard_of(loan_account_id);

        let loan_acct = self.with_shard_failover(s_loan, |ep| ep.get_account(loan_account_id))?;
        let interest_gl = if interest_amount > 0 {
            if loan_acct.product_id == 0 {
                return Err(BankError::new(
                    ErrorCode::AccountNotFound,
                    format!(
                        "loan account {loan_account_id} has no bound loan product for interest repayment"
                    ),
                ));
            }
            let prod = self.get_product(loan_acct.product_id)?;
            if !prod.category.is_loan_product() {
                return Err(BankError::new(
                    ErrorCode::ProductMismatch,
                    format!("account {loan_account_id} product is not a LOAN product"),
                ));
            }
            if prod.interest_gl_account_id == 0 {
                return Err(BankError::new(
                    ErrorCode::AccountNotFound,
                    format!(
                        "loan product {} has no interest_gl_account_id configured",
                        prod.id
                    ),
                ));
            }
            prod.interest_gl_account_id
        } else {
            0
        };

        let mut tx_fps: Vec<(TransferId, [u8; 16])> = Vec::with_capacity(2);
        if principal_amount > 0 {
            let p_input = TransferInput {
                id: principal_tx_id,
                debit_account_id: source_account_id,
                credit_account_id: loan_account_id,
                ledger_id: loan_acct.ledger_id,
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
            };
            tx_fps.push((principal_tx_id, p_input.canonical_fingerprint()));
        }
        if interest_amount > 0 {
            let i_input = TransferInput {
                id: interest_tx_id,
                debit_account_id: source_account_id,
                credit_account_id: interest_gl,
                ledger_id: loan_acct.ledger_id,
                amount: interest_amount,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::LOAN_REPAYMENT_INTEREST,
                flags: TransferFlags::NONE,
                memo,
            };
            tx_fps.push((interest_tx_id, i_input.canonical_fingerprint()));
        }

        let mut lock_ids: Vec<TransferId> = tx_fps.iter().map(|(tid, _)| *tid).collect();
        lock_ids.sort_unstable();
        let _tx_guards: Vec<_> = lock_ids.iter().map(|&tid| self.lock_tx(tid)).collect();

        let is_elastic = matches!(self.strategy, ShardStrategy::VirtualBuckets { .. });
        let mut newly_written: Vec<(TransferId, [u8; 16])> = Vec::new();
        if is_elastic {
            let mut all_committed = true;
            let mut cached = Vec::with_capacity(tx_fps.len());
            let mut any_committed_elsewhere = false;
            for &(tid, fp) in &tx_fps {
                let (prev_2pc, prev_loc) = self.coord_log.get_both(tid);
                let has_2pc = prev_2pc.is_some();
                if has_2pc {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!("transfer {tid} already exists in cross-shard 2PC log"),
                    ));
                }
                if let Some(loc) = prev_loc {
                    if loc.fingerprint != fp {
                        return Err(BankError::new(
                            ErrorCode::IdempotencyConflict,
                            format!(
                                "loan repayment {tid} already exists with different parameters"
                            ),
                        ));
                    }
                    if loc.state == LocalTxState::Intent
                        && (loc.origin_shard as usize != s_src || s_src != s_loan)
                        && let Some(resolved) =
                            self.resolve_migrated_local_intent(tid, fp, loc.origin_shard as usize)?
                    {
                        cached.push(resolved);
                        any_committed_elsewhere = true;
                        continue;
                    }
                    if loc.state == LocalTxState::Committed {
                        if loc.origin_shard as usize != s_src {
                            any_committed_elsewhere = true;
                        }
                        cached.push(TransferOutcome::IdempotentExists {
                            id: loc.tx_id,
                            lsn: loc.lsn,
                            amount: loc.amount,
                            status: loc.status,
                        });
                        continue;
                    }
                }
                all_committed = false;
            }
            if all_committed {
                return Ok(cached);
            }
            if any_committed_elsewhere {
                return Err(BankError::new(
                    ErrorCode::IdempotencyConflict,
                    "loan repayment contains transfer id(s) already committed on another shard before bucket migration",
                ));
            }
        }
        if s_src != s_loan {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "loan repayment requires source ({source_account_id} on shard {s_src}) and loan ({loan_account_id} on shard {s_loan}) on the same shard"
                ),
            ));
        }
        if is_elastic {
            let mut new_intents = Vec::with_capacity(tx_fps.len());
            for &(tid, fp) in &tx_fps {
                // Only write & track genuinely NEW `Intent`s; never clear pre-existing `Intent`s.
                if self.coord_log.get_local(tid).is_none() {
                    new_intents.push(LocalRoutedRecord {
                        tx_id: tid,
                        state: LocalTxState::Intent,
                        origin_shard: s_src as u32,
                        fingerprint: fp,
                        lsn: 0,
                        amount: 0,
                        status: TransferStatus::Pending,
                    });
                }
            }
            self.coord_log.append_local_batch(&new_intents)?;
            for rec in &new_intents {
                newly_written.push((rec.tx_id, rec.fingerprint));
            }
        }

        let res = self.with_shard_failover(s_src, |ep| {
            ep.repay_loan(
                principal_tx_id,
                interest_tx_id,
                source_account_id,
                loan_account_id,
                principal_amount,
                interest_amount,
                memo,
            )
        });
        match res {
            Ok(outcomes) => {
                if is_elastic {
                    self.record_local_outcomes(s_src, &tx_fps, &newly_written, &outcomes)?;
                }
                Ok(outcomes)
            }
            Err(e) => {
                if is_elastic && Self::is_deterministic_precommit_error(e.code) {
                    self.clear_new_local_intents(s_src, &newly_written);
                }
                Err(e)
            }
        }
    }

    /// Execute a transfer across the sharded cluster:
    /// - Blocks `TRANSIT_GL`, `0xFD..`/`0xFC..` IDs, and omitted `0` account IDs
    /// - Acquires shared `BucketGate` (respecting durable migration fences, R2-P0-06)
    /// - Checks `CoordinatorLog` (both 2PC AND prior routed local transfers) BEFORE
    ///   routing to local vs 2PC, eliminating double-spends across bucket migrations (R2-P0-08)
    /// - Executes 2PC Phase 1 via `submit_cross_shard_transfers` (`ClientCrossShard`, R2-P0-13).
    pub fn submit_transfer(&self, input: TransferInput) -> BankResult<ShardedTransferResult> {
        if is_transit_gl_account(input.debit_account_id)
            || is_transit_gl_account(input.credit_account_id)
        {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "direct client transfers touching Inter-Shard TRANSIT_GL accounts are forbidden",
            ));
        }
        if (input.flags.bits() & !TransferFlags::USER_MASK.bits()) != 0 {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                format!(
                    "transfer flags contain reserved or unknown bits: {:#x}",
                    input.flags.bits()
                ),
            ));
        }
        if input.id == 0
            || is_reserved_coord_leg_id(input.id)
            || (input.pending_id != 0 && is_reserved_coord_leg_id(input.pending_id))
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer id must be non-zero and transfer/pending_id must be outside reserved 2PC/migration coordinator namespace",
            ));
        }

        // Fast idempotency check BEFORE resolving `pending_id` so retries of already-committed
        // POST_PENDING / VOID_PENDING / REVERSAL survive Hybrid CDC eviction of `pending_id`.
        if input.debit_account_id == 0 && input.credit_account_id == 0 && input.pending_id != 0 {
            let prev_loc = self.coord_log.get_local(input.id);
            if let Some(loc) = prev_loc
                && loc.state == LocalTxState::Committed
            {
                if loc.fingerprint != input.canonical_fingerprint() {
                    return Err(BankError::new(
                        ErrorCode::IdempotencyConflict,
                        format!(
                            "transfer {} already exists locally with different parameters",
                            input.id
                        ),
                    ));
                }
                return Ok(ShardedTransferResult::Local(
                    TransferOutcome::IdempotentExists {
                        id: loc.tx_id,
                        lsn: loc.lsn,
                        amount: loc.amount,
                        status: loc.status,
                    },
                ));
            }
        }

        // Support single-shard POST_PENDING / VOID_PENDING / REVERSAL where the caller
        // omits debit_account_id & credit_account_id and identifies the target via pending_id.
        let (route_debit_acct, route_credit_acct) = if input.debit_account_id == 0
            && input.credit_account_id == 0
            && input.pending_id != 0
            && (input.flags.contains(TransferFlags::POST_PENDING)
                || input.flags.contains(TransferFlags::VOID_PENDING)
                || input.flags.contains(TransferFlags::REVERSAL))
        {
            let orig = self.get_transfer(input.pending_id)?;
            if is_transit_gl_account(orig.debit_account_id)
                || is_transit_gl_account(orig.credit_account_id)
            {
                return Err(BankError::new(
                    ErrorCode::ReservedSystemAccount,
                    "direct client operations referencing Inter-Shard TRANSIT_GL transfers are forbidden",
                ));
            }
            (orig.debit_account_id, orig.credit_account_id)
        } else if input.debit_account_id == 0 || input.credit_account_id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "routed sharded transfers require explicit non-zero debit_account_id and credit_account_id",
            ));
        } else {
            (input.debit_account_id, input.credit_account_id)
        };

        let buckets = self.buckets_for_accounts(&[route_debit_acct, route_credit_acct]);
        let _bucket_guard = self.bucket_gate.acquire_shared(&buckets)?;

        // Serialize concurrent retries of the same `tx_id` AND check `CoordinatorLog` BEFORE
        // branching `d_shard == c_shard` (closes 2PC->Local, Local->2PC, Local->Local double-spend, R2-P0-08)!
        let _guard = self.lock_tx(input.id);

        let prev_2pc = self.coord_log.get(input.id);
        if let Some(mut prev) = prev_2pc {
            if !prev.matches_input(&input) {
                return Err(BankError::new(
                    ErrorCode::IdempotencyConflict,
                    format!(
                        "cross-shard transfer {} already exists with different parameters",
                        input.id
                    ),
                ));
            }
            return match prev.state {
                CoordTxState::Committed => Ok(ShardedTransferResult::CrossShardCommitted {
                    tx_id: prev.tx_id,
                    debit_shard: prev.debit_shard as usize,
                    credit_shard: prev.credit_shard as usize,
                    amount: prev.amount,
                }),
                CoordTxState::Aborted => Ok(ShardedTransferResult::CrossShardAborted {
                    tx_id: prev.tx_id,
                    debit_shard: prev.debit_shard as usize,
                    credit_shard: prev.credit_shard as usize,
                    reason: "cross-shard transfer previously aborted (idempotent replay)"
                        .to_string(),
                }),
                CoordTxState::Committing => {
                    self.execute_commit_legs(&prev)?;
                    prev.state = CoordTxState::Committed;
                    self.coord_log.append(&prev)?;
                    Ok(ShardedTransferResult::CrossShardCommitted {
                        tx_id: prev.tx_id,
                        debit_shard: prev.debit_shard as usize,
                        credit_shard: prev.credit_shard as usize,
                        amount: prev.amount,
                    })
                }
                CoordTxState::Preparing | CoordTxState::Aborting => {
                    prev.state = CoordTxState::Aborting;
                    self.coord_log.append(&prev)?;
                    self.execute_abort_legs(&prev)?;
                    prev.state = CoordTxState::Aborted;
                    self.coord_log.append(&prev)?;
                    Ok(ShardedTransferResult::CrossShardAborted {
                        tx_id: prev.tx_id,
                        debit_shard: prev.debit_shard as usize,
                        credit_shard: prev.credit_shard as usize,
                        reason: "in-flight cross-shard transfer aborted on retry".to_string(),
                    })
                }
            };
        }

        let d_shard = self.shard_of(route_debit_acct);
        let c_shard = self.shard_of(route_credit_acct);

        let fp = input.canonical_fingerprint();
        let prev_loc_opt = self.coord_log.get_local(input.id);
        if let Some(prev_loc) = prev_loc_opt {
            if fp != prev_loc.fingerprint {
                return Err(BankError::new(
                    ErrorCode::IdempotencyConflict,
                    format!(
                        "transfer {} already exists locally with different parameters",
                        input.id
                    ),
                ));
            }
            match prev_loc.state {
                LocalTxState::Committed => {
                    return Ok(ShardedTransferResult::Local(
                        TransferOutcome::IdempotentExists {
                            id: prev_loc.tx_id,
                            lsn: prev_loc.lsn,
                            amount: prev_loc.amount,
                            status: prev_loc.status,
                        },
                    ));
                }
                LocalTxState::Intent => {
                    // CRITICAL (D-P0-02, DS-P1-03): Unresolved write-ahead Intent from prior crash!
                    // Only call mutating `origin.submit_transfers` if `origin` still owns BOTH
                    // accounts; if a bucket migrated away, probe read-only `get_transfer` first so
                    // we NEVER mutate the old shard (e.g. IS_SYSTEM_GL) or get false rejections!
                    let origin = prev_loc.origin_shard as usize;
                    if origin == d_shard && origin == c_shard {
                        let out = self.with_shard_failover(origin, |ep| {
                            ep.submit_transfers(std::slice::from_ref(&input))
                        })?;
                        let outcome = out.into_iter().next().unwrap();
                        match &outcome {
                            TransferOutcome::Committed {
                                id,
                                lsn,
                                amount,
                                status,
                            }
                            | TransferOutcome::IdempotentExists {
                                id,
                                lsn,
                                amount,
                                status,
                            } => {
                                self.coord_log.append_local(&LocalRoutedRecord {
                                    tx_id: *id,
                                    state: LocalTxState::Committed,
                                    origin_shard: prev_loc.origin_shard,
                                    fingerprint: fp,
                                    lsn: *lsn,
                                    amount: *amount,
                                    status: *status,
                                })?;
                                return Ok(ShardedTransferResult::Local(outcome));
                            }
                            TransferOutcome::Rejected { code, .. } => {
                                // NEVER blindly erase a pre-existing `ALOC(Intent)` on rejection!
                                // Probe `origin` read-only so real committed transfers (e.g.
                                // `IdempotencyConflict` / `AccountMigrated`) are promoted to
                                // `Committed` rather than deleted.
                                self.reconcile_rejected_local_intent(origin, input.id, fp)?;
                                if *code != ErrorCode::AccountMigrated {
                                    return Ok(ShardedTransferResult::Local(outcome));
                                }
                                let after_opt = self.coord_log.get_local(input.id);
                                if let Some(after) = after_opt {
                                    if after.state == LocalTxState::Committed {
                                        if after.fingerprint != fp {
                                            return Err(BankError::new(
                                                ErrorCode::IdempotencyConflict,
                                                format!(
                                                    "transfer {} already committed on origin shard {origin} with different parameters",
                                                    input.id
                                                ),
                                            ));
                                        }
                                        return Ok(ShardedTransferResult::Local(
                                            TransferOutcome::IdempotentExists {
                                                id: after.tx_id,
                                                lsn: after.lsn,
                                                amount: after.amount,
                                                status: after.status,
                                            },
                                        ));
                                    }
                                    return Err(BankError::new(
                                        ErrorCode::ShardUnavailable,
                                        format!(
                                            "cannot safely confirm prior local intent {} on origin shard {origin} after AccountMigrated",
                                            input.id
                                        ),
                                    ));
                                }
                            }
                        }
                    } else {
                        match self.with_shard_failover(origin, |ep| ep.get_transfer(input.id)) {
                            Ok(tx) => {
                                self.coord_log.append_local(&LocalRoutedRecord {
                                    tx_id: tx.id,
                                    state: LocalTxState::Committed,
                                    origin_shard: prev_loc.origin_shard,
                                    fingerprint: tx.canonical_fingerprint(),
                                    lsn: tx.lsn,
                                    amount: tx.amount,
                                    status: tx.status,
                                })?;
                                if !tx.matches_input(&input) {
                                    return Err(BankError::new(
                                        ErrorCode::IdempotencyConflict,
                                        format!(
                                            "transfer {} already committed on origin shard {origin} with different parameters",
                                            input.id
                                        ),
                                    ));
                                }
                                return Ok(ShardedTransferResult::Local(
                                    TransferOutcome::IdempotentExists {
                                        id: tx.id,
                                        lsn: tx.lsn,
                                        amount: tx.amount,
                                        status: tx.status,
                                    },
                                ));
                            }
                            Err(e) if e.code == ErrorCode::TransferNotFound => {
                                let m = self.with_shard_failover(origin, |ep| ep.metrics())?;
                                if m.evicted_transfer_count > 0 {
                                    return Err(BankError::new(
                                        ErrorCode::ShardUnavailable,
                                        format!(
                                            "origin shard {origin} evicted transfers under Hybrid CDC; cannot safely confirm prior local intent {} after bucket migration",
                                            input.id
                                        ),
                                    ));
                                }
                                // Confirmed NEVER committed on `origin` (hot+cold searched, 0 evicted):
                                // clear stale Intent and fall through to route freshly to `(d_shard, c_shard)`.
                                self.coord_log.append_local(&LocalRoutedRecord {
                                    tx_id: input.id,
                                    state: LocalTxState::Rejected,
                                    origin_shard: prev_loc.origin_shard,
                                    fingerprint: fp,
                                    lsn: 0,
                                    amount: 0,
                                    status: TransferStatus::VoidRecord,
                                })?;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                LocalTxState::Rejected => {}
            }
        }

        if d_shard == c_shard {
            let is_elastic = matches!(self.strategy, ShardStrategy::VirtualBuckets { .. });
            // CRITICAL (D-P0-02): In VirtualBuckets clusters, persist write-ahead `ALOC(Intent)`
            // durably (`force_sync = true`, propagating `?`) BEFORE dispatching to `d_shard`!
            if is_elastic {
                self.coord_log.append_local(&LocalRoutedRecord {
                    tx_id: input.id,
                    state: LocalTxState::Intent,
                    origin_shard: d_shard as u32,
                    fingerprint: fp,
                    lsn: 0,
                    amount: 0,
                    status: TransferStatus::Pending,
                })?;
            }
            let out = self.with_shard_failover(d_shard, |ep| {
                ep.submit_transfers(std::slice::from_ref(&input))
            })?;
            let outcome = out.into_iter().next().unwrap();
            if is_elastic {
                match &outcome {
                    TransferOutcome::Committed {
                        id,
                        lsn,
                        amount,
                        status,
                    }
                    | TransferOutcome::IdempotentExists {
                        id,
                        lsn,
                        amount,
                        status,
                    } => {
                        self.coord_log.append_local(&LocalRoutedRecord {
                            tx_id: *id,
                            state: LocalTxState::Committed,
                            origin_shard: d_shard as u32,
                            fingerprint: fp,
                            lsn: *lsn,
                            amount: *amount,
                            status: *status,
                        })?;
                    }
                    TransferOutcome::Rejected { code, .. } => {
                        if matches!(
                            code,
                            ErrorCode::IdempotencyConflict
                                | ErrorCode::IdempotencyWindowExpired
                                | ErrorCode::AccountMigrated
                        ) {
                            self.reconcile_rejected_local_intent(d_shard, input.id, fp)?;
                        } else {
                            self.coord_log.append_local(&LocalRoutedRecord {
                                tx_id: input.id,
                                state: LocalTxState::Rejected,
                                origin_shard: d_shard as u32,
                                fingerprint: fp,
                                lsn: 0,
                                amount: 0,
                                status: TransferStatus::VoidRecord,
                            })?;
                        }
                    }
                }
            }
            return Ok(ShardedTransferResult::Local(outcome));
        }

        // Cross-shard transfers must be immediate single-phase client transfers (D-07)
        input.validate_shape()?;
        if input.flags != TransferFlags::NONE {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                format!(
                    "cross-shard 2PC only supports standard immediate transfers (got flags={:?})",
                    input.flags
                ),
            ));
        }
        if transfer_code::is_system_reserved(input.code) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemCode,
                format!(
                    "reserved system transfer code {} forbidden on client cross-shard transfer",
                    input.code
                ),
            ));
        }

        // Fresh cross-shard ACID 2PC protocol
        let mut rec = CoordTxRecord::from_input(&input, d_shard, c_shard);
        self.coord_log.append(&rec)?;

        let transit_id = transit_gl_account_id(input.ledger_id);
        let debit_prepare = TransferInput {
            id: rec.debit_prepare_id,
            debit_account_id: input.debit_account_id,
            credit_account_id: transit_id,
            ledger_id: input.ledger_id,
            amount: input.amount,
            pending_id: 0,
            timeout_secs: 0,
            code: input.code,
            flags: TransferFlags::PENDING,
            memo: input.memo,
        };
        let credit_prepare = TransferInput {
            id: rec.credit_prepare_id,
            debit_account_id: transit_id,
            credit_account_id: input.credit_account_id,
            ledger_id: input.ledger_id,
            amount: input.amount,
            pending_id: 0,
            timeout_secs: 0,
            code: input.code,
            flags: TransferFlags::PENDING,
            memo: input.memo,
        };

        // Phase 1: Parallel PREPARE via `submit_cross_shard_transfers` (`ClientCrossShard`)
        // so customer active status, KYC daily debit limits & max_single_debit ARE enforced (R2-P0-13)!
        // Run `debit_shard` directly on the calling thread and spawn only 1 thread for `credit_shard`
        // (halves per-2PC OS thread spawn/join overhead while keeping full shard parallelism).
        let (debit_res, credit_res) = std::thread::scope(|s| {
            let h2 = s.spawn(|| {
                self.with_shard_failover(c_shard, |ep| {
                    ep.submit_cross_shard_transfers(std::slice::from_ref(&credit_prepare))
                })
            });
            let d_res = self.with_shard_failover(d_shard, |ep| {
                ep.submit_cross_shard_transfers(std::slice::from_ref(&debit_prepare))
            });
            let c_res = h2.join().unwrap_or_else(|_| {
                Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "2PC prepare thread panicked",
                ))
            });
            (d_res, c_res)
        });

        let debit_ok = matches!(&debit_res, Ok(v) if matches!(
            v.first(),
            Some(TransferOutcome::Committed { .. })
                | Some(TransferOutcome::IdempotentExists { status: TransferStatus::Pending, .. })
        ));
        let credit_ok = matches!(&credit_res, Ok(v) if matches!(
            v.first(),
            Some(TransferOutcome::Committed { .. })
                | Some(TransferOutcome::IdempotentExists { status: TransferStatus::Pending, .. })
        ));

        if debit_ok && credit_ok {
            rec.state = CoordTxState::Committing;
            self.coord_log.append(&rec)?;

            self.execute_commit_legs(&rec)?;

            rec.state = CoordTxState::Committed;
            self.coord_log.append(&rec)?;

            Ok(ShardedTransferResult::CrossShardCommitted {
                tx_id: input.id,
                debit_shard: d_shard,
                credit_shard: c_shard,
                amount: input.amount,
            })
        } else {
            let reason = format!(
                "phase-1 prepare failed (debit_ok={debit_ok}, credit_ok={credit_ok}): debit={debit_res:?}, credit={credit_res:?}"
            );
            rec.state = CoordTxState::Aborting;
            self.coord_log.append(&rec)?;

            self.execute_abort_legs(&rec)?;

            rec.state = CoordTxState::Aborted;
            self.coord_log.append(&rec)?;

            Ok(ShardedTransferResult::CrossShardAborted {
                tx_id: input.id,
                debit_shard: d_shard,
                credit_shard: c_shard,
                reason,
            })
        }
    }

    pub fn recover_in_flight(&self) -> BankResult<(usize, usize)> {
        let unresolved = self.coord_log.unresolved_records();
        let mut committed = 0usize;
        let mut aborted = 0usize;

        for mut rec in unresolved {
            let buckets = self.buckets_for_accounts(&[rec.debit_account_id, rec.credit_account_id]);
            // Acquire BucketGate when unfenced so 2PC recovery never races live migration (R2-P1-09)
            let Ok(_bg) = self.bucket_gate.acquire_shared(&buckets) else {
                continue;
            };
            let _guard = self.lock_tx(rec.tx_id);
            let latest_opt = self.coord_log.get(rec.tx_id);
            if let Some(latest) = latest_opt {
                rec = latest;
            }
            match rec.state {
                CoordTxState::Committing => {
                    if self.execute_commit_legs(&rec).is_ok() {
                        rec.state = CoordTxState::Committed;
                        self.coord_log.append(&rec)?;
                        committed += 1;
                    }
                }
                CoordTxState::Preparing | CoordTxState::Aborting => {
                    if self.execute_abort_legs(&rec).is_ok() {
                        rec.state = CoordTxState::Aborted;
                        self.coord_log.append(&rec)?;
                        aborted += 1;
                    }
                }
                CoordTxState::Committed | CoordTxState::Aborted => {}
            }
        }

        // CRITICAL (DS-P1-03): Also resolve any pending local `ALOC(Intent)` entries
        // whose transaction already committed on `origin_shard` before coordinator crash,
        // promoting them to `ALOC(Committed)` before any Hybrid CDC eviction or migration!
        let unresolved_locals = self.coord_log.unresolved_local_intents();
        for loc in unresolved_locals {
            let _guard = self.lock_tx(loc.tx_id);
            let latest_opt = self.coord_log.get_local(loc.tx_id);
            let Some(latest) = latest_opt else {
                continue;
            };
            if latest.state != LocalTxState::Intent {
                continue;
            }
            let origin = latest.origin_shard as usize;
            if let Ok(tx) = self.with_shard_failover(origin, |ep| ep.get_transfer(latest.tx_id)) {
                let actual_fp = tx.canonical_fingerprint();
                if actual_fp == latest.fingerprint {
                    self.coord_log.append_local(&LocalRoutedRecord {
                        tx_id: tx.id,
                        state: LocalTxState::Committed,
                        origin_shard: latest.origin_shard,
                        fingerprint: actual_fp,
                        lsn: tx.lsn,
                        amount: tx.amount,
                        status: tx.status,
                    })?;
                    committed += 1;
                } else {
                    // Existing transfer on origin shard has a DIFFERENT fingerprint than this
                    // stale/conflicting Intent: do NOT count the conflicting Intent as committed
                    // (`aborted += 1`, keeping `committed` unchanged), AND preserve the shard's
                    // REAL committed transfer fingerprint in `CoordinatorLog` so subsequent bucket
                    // migrations NEVER lose idempotency/conflict enforcement for `tx.id`!
                    self.coord_log.append_local(&LocalRoutedRecord {
                        tx_id: tx.id,
                        state: LocalTxState::Committed,
                        origin_shard: latest.origin_shard,
                        fingerprint: actual_fp,
                        lsn: tx.lsn,
                        amount: tx.amount,
                        status: tx.status,
                    })?;
                    aborted += 1;
                }
            }
        }

        // Flush any trailing lazily-synced `ALOC(Committed)` / 2PC terminal markers
        // (zero-I/O no-op when already clean, bounds page-cache exposure to <= recovery_interval).
        self.coord_log.sync()?;

        Ok((committed, aborted))
    }

    /// Run BOTH interrupted migration recovery AND 2PC recovery independently so a failure
    /// on one shard never starves 2PC recovery across healthy shards (R2-P1-09).
    pub fn recover_all(&self) -> BankResult<(usize, usize, Option<BucketMigrationReport>)> {
        let mig_res = self.recover_in_flight_migration();
        let tpc_res = self.recover_in_flight();
        let mig = mig_res?;
        let (c, a) = tpc_res?;
        Ok((c, a, mig))
    }

    fn execute_commit_legs(&self, rec: &CoordTxRecord) -> BankResult<()> {
        let debit_post = TransferInput {
            id: rec.debit_post_id,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: rec.debit_prepare_id,
            timeout_secs: 0,
            code: rec.code,
            flags: TransferFlags::POST_PENDING,
            memo: rec.memo,
        };
        let credit_post = TransferInput {
            id: rec.credit_post_id,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: rec.credit_prepare_id,
            timeout_secs: 0,
            code: rec.code,
            flags: TransferFlags::POST_PENDING,
            memo: rec.memo,
        };

        let d_idx = rec.debit_shard as usize;
        let c_idx = rec.credit_shard as usize;
        let (r1, r2) = std::thread::scope(|s| {
            let h2 = s.spawn(|| {
                self.with_shard_failover(c_idx, |ep| {
                    ep.submit_system_transfers(std::slice::from_ref(&credit_post))
                })
            });
            let d_res = self.with_shard_failover(d_idx, |ep| {
                ep.submit_system_transfers(std::slice::from_ref(&debit_post))
            });
            let c_res = h2.join().unwrap_or_else(|_| {
                Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "2PC commit thread panicked",
                ))
            });
            (d_res, c_res)
        });

        for (label, res) in [("debit_shard", r1), ("credit_shard", r2)] {
            let outcomes = res?;
            match outcomes.first() {
                Some(TransferOutcome::Committed { .. })
                | Some(TransferOutcome::IdempotentExists { .. }) => {}
                Some(TransferOutcome::Rejected { code, message, .. }) => {
                    return Err(BankError::new(
                        *code,
                        format!("2PC POST_PENDING rejected on {label}: {message}"),
                    ));
                }
                None => {
                    return Err(BankError::new(
                        ErrorCode::ProtocolError,
                        format!("empty outcome from {label} during 2PC commit"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn execute_abort_legs(&self, rec: &CoordTxRecord) -> BankResult<()> {
        let d_idx = rec.debit_shard as usize;
        let c_idx = rec.credit_shard as usize;
        let debit_void = TransferInput {
            id: rec.debit_void_id,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: rec.debit_prepare_id,
            timeout_secs: 0,
            code: transfer_code::REVERSAL,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::from_str_trunc("2PC ABORT"),
        };
        let credit_void = TransferInput {
            id: rec.credit_void_id,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: rec.credit_prepare_id,
            timeout_secs: 0,
            code: transfer_code::REVERSAL,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::from_str_trunc("2PC ABORT"),
        };
        let (r1, r2) = std::thread::scope(|s| {
            let h2 = s.spawn(|| {
                self.with_shard_failover(c_idx, |ep| {
                    ep.submit_system_transfers(std::slice::from_ref(&credit_void))
                })
            });
            let d_res = self.with_shard_failover(d_idx, |ep| {
                ep.submit_system_transfers(std::slice::from_ref(&debit_void))
            });
            let c_res = h2.join().unwrap_or_else(|_| {
                Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "2PC abort thread panicked",
                ))
            });
            (d_res, c_res)
        });

        for (label, shard_idx, prep_id, res) in [
            ("debit_shard", d_idx, rec.debit_prepare_id, r1),
            ("credit_shard", c_idx, rec.credit_prepare_id, r2),
        ] {
            let outcomes = res?;
            match outcomes.first() {
                Some(TransferOutcome::Committed { .. })
                | Some(TransferOutcome::IdempotentExists { .. }) => {}
                Some(TransferOutcome::Rejected {
                    code: ErrorCode::TransferNotFound,
                    ..
                }) => {
                    // Prepare never arrived on this shard; `apply_void_pending` already
                    // recorded an abort tombstone preventing any delayed zombie prepare (R2-P1-09).
                }
                Some(TransferOutcome::Rejected {
                    code: ErrorCode::TransferAlreadySettled,
                    ..
                }) => {
                    // CRITICAL (R2-P1-09): Verify it was `PendingVoided`, NEVER swallow `PendingPosted`!
                    let orig =
                        self.with_shard_failover(shard_idx, |ep| ep.get_transfer(prep_id))?;
                    if orig.status != TransferStatus::PendingVoided {
                        return Err(BankError::new(
                            ErrorCode::IntegrityViolation,
                            format!(
                                "2PC abort on {label} saw prepare {prep_id} in unexpected status {:?}",
                                orig.status
                            ),
                        ));
                    }
                }
                Some(TransferOutcome::Rejected { code, message, .. }) => {
                    return Err(BankError::new(
                        *code,
                        format!("2PC VOID_PENDING failed on {label}: {message}"),
                    ));
                }
                None => {
                    return Err(BankError::new(
                        ErrorCode::ProtocolError,
                        format!("empty outcome from {label} during 2PC abort"),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn consolidated_trial_balance(&self) -> BankResult<ConsolidatedTrialBalance> {
        struct AccRow {
            ledger_id: LedgerId,
            currency: Currency,
            total_accounts: u64,
            total_debits_posted: Amount,
            total_credits_posted: Amount,
            total_debits_pending: Amount,
            total_credits_pending: Amount,
            assets_net: I256,
            expenses_net: I256,
            liabilities_net: I256,
            equity_net: I256,
            revenue_net: I256,
            transit_gl_posted_net: I256,
            transit_gl_pending_net: I256,
        }

        let shards = self.all_shards();
        let mut all_shards_locally_balanced = true;
        let mut per_ledger: FastMap<LedgerId, usize> = FastMap::with_capacity(16);
        let mut acc_rows: Vec<AccRow> = Vec::new();

        for s in 0..shards.len() {
            let tb = self.with_shard_failover(s, |ep| ep.trial_balance())?;
            if !tb.all_balanced {
                all_shards_locally_balanced = false;
            }
            for l in tb.ledgers {
                let idx = if let Some(&i) = per_ledger.get(&l.ledger_id) {
                    i
                } else {
                    let i = acc_rows.len();
                    per_ledger.insert(l.ledger_id, i);
                    acc_rows.push(AccRow {
                        ledger_id: l.ledger_id,
                        currency: l.currency,
                        total_accounts: 0,
                        total_debits_posted: 0,
                        total_credits_posted: 0,
                        total_debits_pending: 0,
                        total_credits_pending: 0,
                        assets_net: I256::ZERO,
                        expenses_net: I256::ZERO,
                        liabilities_net: I256::ZERO,
                        equity_net: I256::ZERO,
                        revenue_net: I256::ZERO,
                        transit_gl_posted_net: I256::ZERO,
                        transit_gl_pending_net: I256::ZERO,
                    });
                    i
                };
                let row = &mut acc_rows[idx];
                row.total_accounts += l.account_count;
                row.total_debits_posted =
                    checked_add_u128(row.total_debits_posted, l.total_debits_posted)?;
                row.total_credits_posted =
                    checked_add_u128(row.total_credits_posted, l.total_credits_posted)?;
                row.total_debits_pending =
                    checked_add_u128(row.total_debits_pending, l.total_debits_pending)?;
                row.total_credits_pending =
                    checked_add_u128(row.total_credits_pending, l.total_credits_pending)?;
                row.assets_net = row.assets_net.checked_add_i128(l.assets_net)?;
                row.expenses_net = row.expenses_net.checked_add_i128(l.expenses_net)?;
                row.liabilities_net = row.liabilities_net.checked_add_i128(l.liabilities_net)?;
                row.equity_net = row.equity_net.checked_add_i128(l.equity_net)?;
                row.revenue_net = row.revenue_net.checked_add_i128(l.revenue_net)?;

                let transit_id = transit_gl_account_id(l.ledger_id);
                let transit_acct = self.with_shard_failover(s, |ep| ep.get_account(transit_id))?;
                row.transit_gl_posted_net = row
                    .transit_gl_posted_net
                    .checked_add_i128(transit_acct.posted_balance()?)?;
                let pending_net = signed_diff_u128(
                    transit_acct.balances.debits_pending,
                    transit_acct.balances.credits_pending,
                )?;
                row.transit_gl_pending_net =
                    row.transit_gl_pending_net.checked_add_i128(pending_net)?;
            }
        }

        let mut all_globally_balanced = all_shards_locally_balanced;
        let mut rows = Vec::with_capacity(acc_rows.len());
        for a in acc_rows {
            let lhs = a.assets_net.checked_add(a.expenses_net)?;
            let rhs = a
                .liabilities_net
                .checked_add(a.equity_net)?
                .checked_add(a.revenue_net)?;
            let balanced = a.total_debits_posted == a.total_credits_posted
                && a.total_debits_pending == a.total_credits_pending
                && a.transit_gl_posted_net.is_zero()
                && a.transit_gl_pending_net.is_zero()
                && lhs == rhs;
            if !balanced {
                all_globally_balanced = false;
            }
            rows.push(ConsolidatedLedgerBalance {
                ledger_id: a.ledger_id,
                currency: a.currency,
                total_accounts: a.total_accounts,
                total_debits_posted: a.total_debits_posted,
                total_credits_posted: a.total_credits_posted,
                total_debits_pending: a.total_debits_pending,
                total_credits_pending: a.total_credits_pending,
                assets_net: a.assets_net.to_i128_checked()?,
                expenses_net: a.expenses_net.to_i128_checked()?,
                liabilities_net: a.liabilities_net.to_i128_checked()?,
                equity_net: a.equity_net.to_i128_checked()?,
                revenue_net: a.revenue_net.to_i128_checked()?,
                transit_gl_posted_net: a.transit_gl_posted_net.to_i128_checked()?,
                transit_gl_pending_net: a.transit_gl_pending_net.to_i128_checked()?,
            });
        }

        Ok(ConsolidatedTrialBalance {
            shard_count: shards.len(),
            all_shards_locally_balanced,
            all_globally_balanced,
            ledgers: rows,
        })
    }
}
