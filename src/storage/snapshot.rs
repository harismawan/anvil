//! Atomic, CRC32C + SHA-256 verified binary Snapshots for fast startup recovery.
//!
//! Snapshots are written to a temporary file, fsynced, atomically renamed into
//! place, and directory-fsynced so a crash mid-checkpoint never corrupts prior
//! snapshots. Version 4 covers BOTH the 64-byte metadata header AND payload in
//! CRC32C and SHA-256, verifies filename LSN == header LSN, bounds every decoded
//! collection against remaining bytes, persists the Hybrid CDC rolling
//! idempotency index, and supports safe old-snapshot pruning.

use crate::domain::account::Account;
use crate::domain::customer::Customer;
use crate::domain::product::Product;
use crate::domain::transfer::{Transfer, TransferStatus};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{Sha256, crc32c, crc32c_update};
use crate::storage::codec::{BinReader, BinWriter};
use crate::storage::wal::fsync_dir;
use crate::types::{Amount, Currency, LedgerId, Lsn, TimestampNs, TransferId};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SNAPSHOT_MAGIC: [u8; 4] = *b"ASNP";
pub const SNAPSHOT_VERSION: u32 = 6;
pub const SNAPSHOT_HEADER_SIZE: usize = 100;

/// Compact rolling idempotency record retained in RAM & Snapshot when a settled
/// transfer is evicted in `HybridExternalCdc` mode (prevents retry double-spends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictedTransferEntry {
    pub id: TransferId,
    /// Truncated 128-bit SHA-256 fingerprint of the canonical transfer parameters.
    pub input_fingerprint: [u8; 16],
    /// Actual settled amount (returned accurately on idempotent retries, R2-P1-10).
    pub settled_amount: Amount,
    pub status: TransferStatus,
    pub lsn: Lsn,
    pub timestamp_ns: TimestampNs,
}

/// Complete serializable snapshot of the core banking state machine at `lsn`.
///
/// Supports both Beyond-RAM Cold SSTables (`cold_table_ids`) and Hybrid External
/// CDC eviction (`evicted_through_lsn`, `evicted_transfer_count`, `cdc_acked_lsn`,
/// `evicted_idempotency`), keeping snapshot size & time O(hot working set).
#[derive(Debug, Clone)]
pub struct StateSnapshot {
    pub lsn: Lsn,
    pub chain_hash: [u8; 32],
    pub timestamp_ns: TimestampNs,
    pub ledgers: Vec<(LedgerId, Currency)>,
    pub customers: Vec<Customer>,
    pub products: Vec<Product>,
    pub accounts: Vec<Account>,
    pub transfers: Vec<Transfer>,
    pub reversals: Vec<(TransferId, TransferId)>,
    pub cold_table_ids: Vec<u64>,
    pub evicted_through_lsn: Lsn,
    pub evicted_transfer_count: u64,
    pub cdc_acked_lsn: Lsn,
    pub evicted_idempotency: Vec<EvictedTransferEntry>,
    /// Version 6: bounded FIFO set of aborted 2PC pending prepare IDs that arrived
    /// late after a System `VOID_PENDING` (persisted so restarts/failovers never
    /// allow delayed prepares to resurrect permanent zombie holds, R3-P1-01).
    pub aborted_pending_tombstones: Vec<TransferId>,
}

/// Atomically persist `snapshot` into `dir/snap-{lsn:020}.bin`.
pub fn write_snapshot(dir: &Path, snapshot: &StateSnapshot) -> BankResult<PathBuf> {
    fs::create_dir_all(dir)?;

    let mut w = BinWriter::with_capacity(64 * 1024);
    w.write_u32(snapshot.ledgers.len() as u32);
    for (id, cur) in &snapshot.ledgers {
        w.write_u32(*id);
        w.write_currency(cur);
    }
    w.write_u32(snapshot.customers.len() as u32);
    for c in &snapshot.customers {
        w.write_customer(c);
    }
    w.write_u32(snapshot.products.len() as u32);
    for p in &snapshot.products {
        w.write_product(p);
    }
    w.write_u32(snapshot.accounts.len() as u32);
    for a in &snapshot.accounts {
        w.write_account(a);
    }
    w.write_u64(snapshot.transfers.len() as u64);
    for t in &snapshot.transfers {
        w.write_transfer(t);
    }
    w.write_u64(snapshot.reversals.len() as u64);
    for (orig_id, rev_id) in &snapshot.reversals {
        w.write_u128(*orig_id);
        w.write_u128(*rev_id);
    }
    w.write_u32(snapshot.cold_table_ids.len() as u32);
    for &tid in &snapshot.cold_table_ids {
        w.write_u64(tid);
    }
    w.write_u64(snapshot.evicted_through_lsn);
    w.write_u64(snapshot.evicted_transfer_count);
    w.write_u64(snapshot.cdc_acked_lsn);

    // Version 4/5: compact evicted transfer idempotency window (v5 adds settled_amount)
    w.write_u64(snapshot.evicted_idempotency.len() as u64);
    for e in &snapshot.evicted_idempotency {
        w.write_u128(e.id);
        w.write_bytes(&e.input_fingerprint);
        w.write_u128(e.settled_amount);
        w.write_u8(e.status as u8);
        w.write_u64(e.lsn);
        w.write_u64(e.timestamp_ns);
    }

    // Version 6: durable 2PC aborted pending tombstones (R3-P1-01)
    w.write_u64(snapshot.aborted_pending_tombstones.len() as u64);
    for &tid in &snapshot.aborted_pending_tombstones {
        w.write_u128(tid);
    }

    let payload = w.as_slice();

    let mut full_hdr = [0u8; SNAPSHOT_HEADER_SIZE];
    full_hdr[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
    full_hdr[4..8].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    full_hdr[8..16].copy_from_slice(&snapshot.lsn.to_le_bytes());
    full_hdr[16..48].copy_from_slice(&snapshot.chain_hash);
    full_hdr[48..56].copy_from_slice(&snapshot.timestamp_ns.to_le_bytes());
    full_hdr[56..64].copy_from_slice(&(payload.len() as u64).to_le_bytes());

    // Version 4+ cryptographically covers BOTH header metadata [0..64] AND payload.
    let crc = crc32c_update(crc32c(&full_hdr[0..64]), payload);
    let mut hasher = Sha256::new();
    hasher.update(&full_hdr[0..64]);
    hasher.update(payload);
    let sha256 = hasher.finalize();

    full_hdr[64..68].copy_from_slice(&crc.to_le_bytes());
    full_hdr[68..100].copy_from_slice(&sha256);

    let final_path = dir.join(format!("snap-{:020}.bin", snapshot.lsn));
    let tmp_path = dir.join(format!("snap-{:020}.bin.tmp", snapshot.lsn));

    // Clean up `.tmp` on any write/sync/rename I/O error so ENOSPC never leaks space (S-P2-01).
    let write_res = (|| -> BankResult<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&full_hdr)?;
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    fsync_dir(dir)?;
    Ok(final_path)
}

/// Remove superseded `snap-*.bin` files (and any stale `snap-*.bin.tmp`),
/// keeping the `keep_last.max(1)` newest snapshots. Returns the number deleted.
pub fn prune_old_snapshots(dir: &Path, keep_last: usize) -> BankResult<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let keep = keep_last.max(1);
    let mut snaps: Vec<(Lsn, PathBuf)> = Vec::new();
    let mut deleted = 0usize;

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s.starts_with("snap-") && s.ends_with(".bin.tmp") {
            let _ = fs::remove_file(entry.path());
            deleted += 1;
        } else if let Some(rest) = s.strip_prefix("snap-").and_then(|r| r.strip_suffix(".bin"))
            && let Ok(lsn) = rest.parse::<u64>()
        {
            snaps.push((lsn, entry.path()));
        }
    }

    snaps.sort_by_key(|(lsn, _)| *lsn);
    if snaps.len() > keep {
        let to_remove = snaps.len() - keep;
        for (_, path) in snaps.into_iter().take(to_remove) {
            if fs::remove_file(&path).is_ok() {
                deleted += 1;
            }
        }
    }
    if deleted > 0 {
        fsync_dir(dir)?;
    }
    Ok(deleted)
}

/// Find and load the latest verified snapshot in `dir`, if any exists.
pub fn load_latest_snapshot(dir: &Path) -> BankResult<Option<StateSnapshot>> {
    if !dir.exists() {
        return Ok(None);
    }
    let mut candidates: Vec<(Lsn, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("snap-").and_then(|r| r.strip_suffix(".bin"))
            && let Ok(lsn) = rest.parse::<u64>()
        {
            candidates.push((lsn, entry.path()));
        }
    }
    candidates.sort_by_key(|(lsn, _)| *lsn);

    let Some((file_lsn, path)) = candidates.last() else {
        return Ok(None);
    };
    let snap = read_snapshot_file(path)?;
    if snap.lsn != *file_lsn {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!(
                "snapshot '{}' filename LSN ({file_lsn}) does not match header LSN ({})",
                path.display(),
                snap.lsn
            ),
        ));
    }
    Ok(Some(snap))
}

/// Read and cryptographically verify a specific snapshot file.
pub fn read_snapshot_file(path: &Path) -> BankResult<StateSnapshot> {
    let raw = fs::read(path)?;
    if raw.len() < SNAPSHOT_HEADER_SIZE {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!(
                "snapshot '{}' is smaller than {SNAPSHOT_HEADER_SIZE}-byte header",
                path.display()
            ),
        ));
    }
    if raw[0..4] != SNAPSHOT_MAGIC {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!("invalid snapshot magic in '{}'", path.display()),
        ));
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if !(1..=SNAPSHOT_VERSION).contains(&version) {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!("unsupported snapshot version {version}"),
        ));
    }
    let lsn = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let mut chain_hash = [0u8; 32];
    chain_hash.copy_from_slice(&raw[16..48]);
    let timestamp_ns = u64::from_le_bytes(raw[48..56].try_into().unwrap());
    let raw_payload_len = u64::from_le_bytes(raw[56..64].try_into().unwrap());
    let payload_len = usize::try_from(raw_payload_len).map_err(|_| {
        BankError::new(
            ErrorCode::CorruptSnapshot,
            format!(
                "snapshot '{}' payload_len {raw_payload_len} overflows usize",
                path.display()
            ),
        )
    })?;
    let stored_crc = u32::from_le_bytes(raw[64..68].try_into().unwrap());
    let mut stored_sha256 = [0u8; 32];
    stored_sha256.copy_from_slice(&raw[68..100]);

    if raw.len() - SNAPSHOT_HEADER_SIZE != payload_len {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!(
                "snapshot '{}' payload length mismatch: expected {}, got {}",
                path.display(),
                payload_len,
                raw.len() - SNAPSHOT_HEADER_SIZE
            ),
        ));
    }

    let payload = &raw[SNAPSHOT_HEADER_SIZE..];
    if version >= 4 {
        let computed_crc = crc32c_update(crc32c(&raw[0..64]), payload);
        if computed_crc != stored_crc {
            return Err(BankError::new(
                ErrorCode::ChecksumMismatch,
                format!(
                    "snapshot '{}' header+payload CRC32C mismatch",
                    path.display()
                ),
            ));
        }
        let mut h = Sha256::new();
        h.update(&raw[0..64]);
        h.update(payload);
        if h.finalize() != stored_sha256 {
            return Err(BankError::new(
                ErrorCode::CorruptSnapshot,
                format!(
                    "snapshot '{}' header+payload SHA-256 mismatch",
                    path.display()
                ),
            ));
        }
    } else {
        if crc32c(payload) != stored_crc {
            return Err(BankError::new(
                ErrorCode::ChecksumMismatch,
                format!("snapshot '{}' CRC32C mismatch", path.display()),
            ));
        }
        if Sha256::digest(payload) != stored_sha256 {
            return Err(BankError::new(
                ErrorCode::CorruptSnapshot,
                format!("snapshot '{}' SHA-256 digest mismatch", path.display()),
            ));
        }
    }

    let mut r = BinReader::new(payload);
    let ledger_count = r.read_u32_count(10)?;
    let mut ledgers = Vec::with_capacity(ledger_count);
    for _ in 0..ledger_count {
        ledgers.push((r.read_u32()?, r.read_currency()?));
    }

    let customer_count = r.read_u32_count(50)?;
    let mut customers = Vec::with_capacity(customer_count);
    for _ in 0..customer_count {
        customers.push(r.read_customer()?);
    }

    let product_count = r.read_u32_count(100)?;
    let mut products = Vec::with_capacity(product_count);
    for _ in 0..product_count {
        products.push(r.read_product()?);
    }

    let account_count = r.read_u32_count(160)?;
    let mut accounts = Vec::with_capacity(account_count);
    for _ in 0..account_count {
        accounts.push(r.read_account()?);
    }

    let raw_tx_count = r.read_u64()?;
    let tx_count_usize = usize::try_from(raw_tx_count)
        .map_err(|_| BankError::new(ErrorCode::CorruptSnapshot, "transfer count exceeds usize"))?;
    let transfer_count = r.checked_count(tx_count_usize, 100)?;
    let mut transfers = Vec::with_capacity(transfer_count);
    for _ in 0..transfer_count {
        transfers.push(r.read_transfer()?);
    }

    let raw_rev_count = r.read_u64()?;
    let rev_count_usize = usize::try_from(raw_rev_count)
        .map_err(|_| BankError::new(ErrorCode::CorruptSnapshot, "reversal count exceeds usize"))?;
    let rev_count = r.checked_count(rev_count_usize, 32)?;
    let mut reversals = Vec::with_capacity(rev_count);
    for _ in 0..rev_count {
        reversals.push((r.read_u128()?, r.read_u128()?));
    }

    let cold_table_ids = if version >= 2 {
        let count = r.read_u32_count(8)?;
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(r.read_u64()?);
        }
        ids
    } else {
        Vec::new()
    };

    let (evicted_through_lsn, evicted_transfer_count, cdc_acked_lsn) = if version >= 3 {
        (r.read_u64()?, r.read_u64()?, r.read_u64()?)
    } else {
        (0, 0, 0)
    };

    let evicted_idempotency = if version >= 4 {
        let raw_ev_count = r.read_u64()?;
        let ev_count_usize = usize::try_from(raw_ev_count).map_err(|_| {
            BankError::new(
                ErrorCode::CorruptSnapshot,
                "evicted_idempotency count exceeds usize",
            )
        })?;
        let min_entry = if version >= 5 { 65 } else { 49 };
        let ev_count = r.checked_count(ev_count_usize, min_entry)?;
        let mut out = Vec::with_capacity(ev_count);
        for _ in 0..ev_count {
            let id = r.read_u128()?;
            let fp_bytes = r.read_exact(16)?;
            let mut input_fingerprint = [0u8; 16];
            input_fingerprint.copy_from_slice(fp_bytes);
            let settled_amount = if version >= 5 { r.read_u128()? } else { 0 };
            let status = TransferStatus::from_u8(r.read_u8()?)?;
            let entry_lsn = r.read_u64()?;
            let entry_ts = r.read_u64()?;
            out.push(EvictedTransferEntry {
                id,
                input_fingerprint,
                settled_amount,
                status,
                lsn: entry_lsn,
                timestamp_ns: entry_ts,
            });
        }
        out
    } else {
        Vec::new()
    };

    let aborted_pending_tombstones = if version >= 6 {
        let raw_tomb_count = r.read_u64()?;
        let tomb_count_usize = usize::try_from(raw_tomb_count).map_err(|_| {
            BankError::new(
                ErrorCode::CorruptSnapshot,
                "aborted_pending_tombstones count exceeds usize",
            )
        })?;
        let tomb_count = r.checked_count(tomb_count_usize, 16)?;
        let mut out = Vec::with_capacity(tomb_count);
        for _ in 0..tomb_count {
            out.push(r.read_u128()?);
        }
        out
    } else {
        Vec::new()
    };

    if r.remaining() != 0 {
        return Err(BankError::new(
            ErrorCode::CorruptSnapshot,
            format!(
                "snapshot '{}' has {} trailing unread bytes",
                path.display(),
                r.remaining()
            ),
        ));
    }

    Ok(StateSnapshot {
        lsn,
        chain_hash,
        timestamp_ns,
        ledgers,
        customers,
        products,
        accounts,
        transfers,
        reversals,
        cold_table_ids,
        evicted_through_lsn,
        evicted_transfer_count,
        cdc_acked_lsn,
        evicted_idempotency,
        aborted_pending_tombstones,
    })
}
