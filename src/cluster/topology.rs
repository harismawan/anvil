//! Crash-safe durable cluster topology & virtual-bucket metadata store (`cluster-topo.bin`).
//!
//! Persists:
//! - Monotonic cluster `epoch`
//! - Virtual bucket ownership table (`bucket -> shard_idx`) enabling online elastic resharding
//! - Per-shard HA replica group metadata (`term`, `active_primary_idx`, replica addresses)
//! - In-flight bucket migration journal (including full EOD/nano/KYC metadata) so router restarts
//!   automatically fence and finish interrupted moves without data loss or double-charging.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{crc32c, crc32c_update};
use crate::storage::codec::{BinReader, BinWriter};
use crate::storage::wal::fsync_dir;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

const TOPO_MAGIC: [u8; 4] = *b"ATOP";
const TOPO_VERSION: u8 = 2;
const TOPO_FILENAME: &str = "cluster-topo.bin";

/// Default number of virtual buckets when using `ShardStrategy::VirtualBuckets`.
pub const DEFAULT_VIRTUAL_BUCKETS: u16 = 1024;

/// Durable HA replica group metadata for one logical shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardGroupMeta {
    pub shard_id: u32,
    /// Current consensus fencing term for this shard's Primary.
    pub term: u64,
    /// Index into `replicas` currently serving as Primary.
    pub active_primary_idx: u32,
    /// Ordered replica TCP addresses (`host:port`); empty for in-process `Local` endpoints.
    pub replicas: Vec<String>,
}

/// Exact snapshot of one account planned for migration before any leg executes,
/// guaranteeing crash-safe idempotent replay AND lossless EOD/nano/KYC state transfer
/// if the router crashes mid-migration (R2-P0-07, R2-P1-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratingAccountPlan {
    pub account_id: u128,
    pub ledger_id: u32,
    pub posted_balance: i128,
    pub orig_flags: u32,
    pub accrued_interest_nano: u128,
    pub last_accrual_day: u32,
    pub last_fee_day: u32,
    pub daily_debit_day: u32,
    pub daily_debit_used: u128,
}

/// Durable record of an in-flight virtual-bucket migration so a router crash mid-move
/// cleanly fences the bucket and completes the double-entry transfer & cutover on restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightBucketMigration {
    pub migration_epoch: u64,
    pub bucket: u16,
    pub source_shard: u32,
    pub target_shard: u32,
    pub started_at_ns: u64,
    pub plans: Vec<MigratingAccountPlan>,
}

/// Persisted cluster routing & failover topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterTopology {
    /// Monotonically incremented on every shard addition, failover, or bucket cutover.
    pub epoch: u64,
    /// `0 = Modulo`, `1 = Hash`, `2 = VirtualBuckets`.
    pub strategy_kind: u8,
    pub num_buckets: u16,
    /// Maps virtual bucket `0..num_buckets` -> `shard_id` (populated when `strategy_kind == 2`).
    pub bucket_owners: Vec<u32>,
    pub shards: Vec<ShardGroupMeta>,
    pub active_migration: Option<InFlightBucketMigration>,
}

impl ClusterTopology {
    pub fn initial(strategy_kind: u8, num_buckets: u16, shards: Vec<ShardGroupMeta>) -> Self {
        let n = shards.len().max(1) as u32;
        let bucket_owners = if strategy_kind == 2 {
            (0..num_buckets as u32).map(|b| b % n).collect()
        } else {
            Vec::new()
        };
        Self {
            epoch: 1,
            strategy_kind,
            num_buckets: if strategy_kind == 2 { num_buckets } else { 0 },
            bucket_owners,
            shards,
            active_migration: None,
        }
    }

    /// Count how many virtual buckets each shard currently owns.
    pub fn bucket_counts(&self) -> Vec<usize> {
        let mut counts = vec![0usize; self.shards.len()];
        for &owner in &self.bucket_owners {
            if let Some(c) = counts.get_mut(owner as usize) {
                *c += 1;
            }
        }
        counts
    }

    /// Compute the minimal set of `(bucket, from_shard, to_shard)` migrations needed
    /// to evenly balance all virtual buckets across all current shards.
    pub fn plan_rebalance_moves(&self) -> Vec<(u16, u32, u32)> {
        let n = self.shards.len();
        let b = self.bucket_owners.len();
        if n <= 1 || b == 0 {
            return Vec::new();
        }
        let base = b / n;
        let rem = b % n;
        let targets: Vec<usize> = (0..n).map(|s| base + usize::from(s < rem)).collect();

        let mut owned: Vec<Vec<u16>> = vec![Vec::new(); n];
        for (bucket_idx, &owner) in self.bucket_owners.iter().enumerate() {
            if let Some(v) = owned.get_mut(owner as usize) {
                v.push(bucket_idx as u16);
            }
        }

        let mut excess: Vec<(u16, u32)> = Vec::new();
        for (s, list) in owned.iter_mut().enumerate() {
            while list.len() > targets[s] {
                if let Some(bucket) = list.pop() {
                    excess.push((bucket, s as u32));
                }
            }
        }

        let mut moves = Vec::with_capacity(excess.len());
        let mut excess_iter = excess.into_iter();
        for (dst, list) in owned.iter().enumerate() {
            let need = targets[dst].saturating_sub(list.len());
            for _ in 0..need {
                if let Some((bucket, src)) = excess_iter.next()
                    && src != dst as u32
                {
                    moves.push((bucket, src, dst as u32));
                }
            }
        }
        moves
    }

    /// Strictly validate all decoded topology invariants to prevent OOB panics on
    /// corrupted or crafted `cluster-topo.bin` files (R2-P1-08).
    pub fn validate(&self) -> BankResult<()> {
        if self.strategy_kind > 2 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("invalid topology strategy_kind {}", self.strategy_kind),
            ));
        }
        if self.shards.is_empty() {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "topology must contain at least 1 shard",
            ));
        }
        let n = self.shards.len();
        for (idx, s) in self.shards.iter().enumerate() {
            if s.shard_id as usize != idx {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!("topology shard_id {} mismatch at index {idx}", s.shard_id),
                ));
            }
            if !s.replicas.is_empty() && (s.active_primary_idx as usize) >= s.replicas.len() {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!(
                        "topology shard {idx} active_primary_idx {} out of bounds (replicas={})",
                        s.active_primary_idx,
                        s.replicas.len()
                    ),
                ));
            }
        }
        if self.strategy_kind == 2 {
            if self.num_buckets == 0 || self.bucket_owners.len() != self.num_buckets as usize {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!(
                        "topology bucket_owners len {} != num_buckets {}",
                        self.bucket_owners.len(),
                        self.num_buckets
                    ),
                ));
            }
            for (b, &owner) in self.bucket_owners.iter().enumerate() {
                if (owner as usize) >= n {
                    return Err(BankError::new(
                        ErrorCode::CorruptRecord,
                        format!("topology bucket {b} owner {owner} out of bounds (shards={n})"),
                    ));
                }
            }
        } else if !self.bucket_owners.is_empty() {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "non-virtual-bucket topology must not contain bucket_owners",
            ));
        }
        if let Some(m) = &self.active_migration
            && (self.strategy_kind != 2
                || (m.bucket as usize) >= self.bucket_owners.len()
                || (m.source_shard as usize) >= n
                || (m.target_shard as usize) >= n
                || m.source_shard == m.target_shard)
        {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "topology active_migration contains out-of-bounds bucket or shard index",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(4096);
        w.write_u64(self.epoch);
        w.write_u8(self.strategy_kind);
        w.write_u16(self.num_buckets);
        w.write_u32(self.bucket_owners.len() as u32);
        for &o in &self.bucket_owners {
            w.write_u32(o);
        }
        w.write_u32(self.shards.len() as u32);
        for s in &self.shards {
            w.write_u32(s.shard_id);
            w.write_u64(s.term);
            w.write_u32(s.active_primary_idx);
            w.write_u32(s.replicas.len() as u32);
            for addr in &s.replicas {
                w.write_len_bytes(addr.as_bytes());
            }
        }
        match &self.active_migration {
            Some(m) => {
                w.write_bool(true);
                w.write_u64(m.migration_epoch);
                w.write_u16(m.bucket);
                w.write_u32(m.source_shard);
                w.write_u32(m.target_shard);
                w.write_u64(m.started_at_ns);
                w.write_u32(m.plans.len() as u32);
                for p in &m.plans {
                    w.write_u128(p.account_id);
                    w.write_u32(p.ledger_id);
                    w.write_i128(p.posted_balance);
                    w.write_u32(p.orig_flags);
                    w.write_u128(p.accrued_interest_nano);
                    w.write_u32(p.last_accrual_day);
                    w.write_u32(p.last_fee_day);
                    w.write_u32(p.daily_debit_day);
                    w.write_u128(p.daily_debit_used);
                }
            }
            None => w.write_bool(false),
        }
        w.into_vec()
    }

    pub fn decode(raw: &[u8], version: u8) -> BankResult<Self> {
        let mut r = BinReader::new(raw);
        let epoch = r.read_u64()?;
        let strategy_kind = r.read_u8()?;
        let num_buckets = r.read_u16()?;
        let owner_cnt = r.read_u32_count(4)?;
        let mut bucket_owners = Vec::with_capacity(owner_cnt);
        for _ in 0..owner_cnt {
            bucket_owners.push(r.read_u32()?);
        }
        let shard_cnt = r.read_u32_count(20)?;
        let mut shards = Vec::with_capacity(shard_cnt);
        for _ in 0..shard_cnt {
            let shard_id = r.read_u32()?;
            let term = r.read_u64()?;
            let active_primary_idx = r.read_u32()?;
            let rep_cnt = r.read_u32_count(4)?;
            let mut replicas = Vec::with_capacity(rep_cnt);
            for _ in 0..rep_cnt {
                let bytes = r.read_len_bytes()?;
                let s = std::str::from_utf8(bytes).map_err(|_| {
                    BankError::new(
                        ErrorCode::CorruptRecord,
                        "non-UTF8 replica address in topology",
                    )
                })?;
                replicas.push(s.to_string());
            }
            shards.push(ShardGroupMeta {
                shard_id,
                term,
                active_primary_idx,
                replicas,
            });
        }
        let active_migration = if r.read_bool()? {
            let migration_epoch = r.read_u64()?;
            let bucket = r.read_u16()?;
            let source_shard = r.read_u32()?;
            let target_shard = r.read_u32()?;
            let started_at_ns = r.read_u64()?;
            let min_plan_bytes = if version >= 2 { 84 } else { 40 };
            let plan_cnt = r.read_u32_count(min_plan_bytes)?;
            let mut plans = Vec::with_capacity(plan_cnt);
            for _ in 0..plan_cnt {
                let account_id = r.read_u128()?;
                let ledger_id = r.read_u32()?;
                let posted_balance = r.read_i128()?;
                let orig_flags = r.read_u32()?;
                let (
                    accrued_interest_nano,
                    last_accrual_day,
                    last_fee_day,
                    daily_debit_day,
                    daily_debit_used,
                ) = if version >= 2 {
                    (
                        r.read_u128()?,
                        r.read_u32()?,
                        r.read_u32()?,
                        r.read_u32()?,
                        r.read_u128()?,
                    )
                } else {
                    (0, 0, 0, 0, 0)
                };
                plans.push(MigratingAccountPlan {
                    account_id,
                    ledger_id,
                    posted_balance,
                    orig_flags,
                    accrued_interest_nano,
                    last_accrual_day,
                    last_fee_day,
                    daily_debit_day,
                    daily_debit_used,
                });
            }
            Some(InFlightBucketMigration {
                migration_epoch,
                bucket,
                source_shard,
                target_shard,
                started_at_ns,
                plans,
            })
        } else {
            None
        };
        if r.remaining() != 0 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "trailing garbage bytes in cluster-topo.bin",
            ));
        }
        let topo = Self {
            epoch,
            strategy_kind,
            num_buckets,
            bucket_owners,
            shards,
            active_migration,
        };
        topo.validate()?;
        Ok(topo)
    }

    /// Atomically persist `cluster-topo.bin` using temp-write + `sync_all` + rename + `fsync_dir`.
    pub fn save(&self, dir: &Path) -> BankResult<()> {
        self.validate()?;
        fs::create_dir_all(dir)?;
        let payload = self.encode();
        let mut hdr = [0u8; 13];
        hdr[0..4].copy_from_slice(&TOPO_MAGIC);
        hdr[4] = TOPO_VERSION;
        hdr[5..9].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let crc = crc32c_update(crc32c(&hdr[0..9]), &payload);
        hdr[9..13].copy_from_slice(&crc.to_le_bytes());

        let tmp_path = dir.join("cluster-topo.bin.tmp");
        let final_path = dir.join(TOPO_FILENAME);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(&hdr)?;
            f.write_all(&payload)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &final_path)?;
        fsync_dir(dir)?;
        Ok(())
    }

    /// Load & CRC32C-verify `cluster-topo.bin` if present (supports v1 & v2).
    pub fn load(dir: &Path) -> BankResult<Option<Self>> {
        let path = dir.join(TOPO_FILENAME);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        if raw.len() < 13 || raw[0..4] != TOPO_MAGIC || raw[4] == 0 || raw[4] > TOPO_VERSION {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "invalid cluster-topo.bin magic or version",
            ));
        }
        let version = raw[4];
        let len = u32::from_le_bytes(raw[5..9].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[9..13].try_into().unwrap());
        if raw.len() - 13 != len {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "truncated cluster-topo.bin payload",
            ));
        }
        let payload = &raw[13..];
        let actual_crc = crc32c_update(crc32c(&raw[0..9]), payload);
        if actual_crc != expected_crc {
            return Err(BankError::new(
                ErrorCode::ChecksumMismatch,
                "cluster-topo.bin CRC32C checksum mismatch",
            ));
        }
        Ok(Some(Self::decode(payload, version)?))
    }
}
