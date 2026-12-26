//! Beyond-RAM Tiered Cold Storage: Immutable CRC32C + SHA-256 verified SSTables
//! with OS-seeded Bloom Filters, sparse fence indices, single-`pread` point lookups,
//! Account-Time secondary indices for zero-RAM historical statements, streaming
//! verification, and crash-safe two-phase streaming k-way merge compaction.
//!
//! # Security & Crash-Safety Hardening
//! - Streaming CRC32C + SHA-256 verification (64 KiB buffer; never loads whole `.sst` into RAM)
//! - Strict monotonicity & bounds validation on footer offsets and `pread` lengths
//! - OS-seeded Bloom filters (`libc::getrandom`) with overflow-free `u64` sizing
//! - Two-phase crash-safe compaction (`begin_compact_all` -> snapshot -> `commit_compact_all`)
//!   using a bounded-memory streaming k-way merge so old `.sst` files are NEVER unlinked
//!   before the new snapshot is durably committed.

use crate::domain::transfer::Transfer;
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{Sha256, crc32c_update};
use crate::storage::codec::{BinReader, BinWriter};
use crate::storage::wal::fsync_dir;
use crate::types::{AccountId, Lsn, TimestampNs, TransferId};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub const SST_MAGIC: [u8; 4] = *b"ASST";
pub const SST_VERSION_V1: u32 = 1;
pub const SST_VERSION: u32 = 2;
pub const SST_FOOTER_SIZE: usize = 124;
const FENCE_STRIDE: usize = 64;
const ACCT_INDEX_ENTRY_SIZE: usize = 40; // u128(16) + u64(8) + u64(8) + u64(8)
const MAX_SST_RECORD_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per record safety bound
const MAX_SST_BLOCK_BYTES: usize = 32 * 1024 * 1024; // 32 MiB per fence block safety bound
const STREAM_BUF_BYTES: usize = 64 * 1024;

// ============================================================================
// Compact Seeded Bloom Filter (Kirsch-Mitzenmacher Double Hashing, ~0.8% FP)
// ============================================================================

#[derive(Debug, Clone)]
pub struct BloomFilter {
    num_bits: u32,
    num_hashes: u8,
    seed0: u64,
    seed1: u64,
    bits: Vec<u8>,
}

impl BloomFilter {
    /// Allocate a Bloom filter sized for `expected_keys` at ~10 bits/key (~0.8% FP),
    /// using overflow-safe `u64` math and OS-seeded cryptographic hash keys.
    pub fn with_capacity(expected_keys: usize) -> Self {
        let keys = (expected_keys as u64).max(16);
        // Cap each Bloom filter at 2^29 bits (64 MiB) so tx_bloom + acct_bloom + fences
        // stay safely within the 256 MiB SSTable metadata cap (R2-P2-03).
        let raw_bits = keys.saturating_mul(10).clamp(256, 1u64 << 29);
        let num_bits = raw_bits.next_power_of_two().min(1u64 << 29) as u32;
        let num_bytes = (num_bits as usize).div_ceil(8);
        // Draw independent OS entropy directly so on-disk SSTable Bloom seeds share zero
        // cryptographic state with live `FastMap` secret keys (R2-P1-06).
        let mut raw_seeds = [0u8; 16];
        crate::hash::fill_os_random(&mut raw_seeds)
            .expect("OS CSPRNG unavailable for BloomFilter seeding");
        let seed0 = u64::from_le_bytes(raw_seeds[0..8].try_into().unwrap());
        let seed1 = u64::from_le_bytes(raw_seeds[8..16].try_into().unwrap());
        Self {
            num_bits,
            num_hashes: 7,
            seed0,
            seed1,
            bits: vec![0u8; num_bytes],
        }
    }

    #[inline]
    pub fn insert_u128(&mut self, key: u128) {
        let (h1, h2) = bloom_hashes(key, self.seed0, self.seed1);
        let mask = (self.num_bits - 1) as u64;
        for i in 0..self.num_hashes as u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) & mask) as usize;
            self.bits[bit >> 3] |= 1u8 << (bit & 7);
        }
    }

    #[inline]
    pub fn may_contain_u128(&self, key: u128) -> bool {
        let (h1, h2) = bloom_hashes(key, self.seed0, self.seed1);
        let mask = (self.num_bits - 1) as u64;
        for i in 0..self.num_hashes as u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) & mask) as usize;
            if (self.bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    fn encode(&self, w: &mut BinWriter) {
        w.write_u32(self.num_bits);
        w.write_u8(self.num_hashes);
        w.write_u64(self.seed0);
        w.write_u64(self.seed1);
        w.write_len_bytes(&self.bits);
    }

    fn decode(r: &mut BinReader<'_>, version: u32) -> BankResult<Self> {
        let num_bits = r.read_u32()?;
        let num_hashes = r.read_u8()?;
        let (seed0, seed1) = if version >= SST_VERSION {
            (r.read_u64()?, r.read_u64()?)
        } else {
            (0, 0)
        };
        let bytes = r.read_len_bytes()?;
        if num_bits == 0
            || !num_bits.is_power_of_two()
            || num_hashes == 0
            || num_hashes > 32
            || bytes.len() != (num_bits as usize).div_ceil(8)
        {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "corrupt Bloom filter metadata in SSTable",
            ));
        }
        Ok(Self {
            num_bits,
            num_hashes,
            seed0,
            seed1,
            bits: bytes.to_vec(),
        })
    }

    pub fn memory_bytes(&self) -> usize {
        self.bits.len()
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn bloom_hashes(key: u128, seed0: u64, seed1: u64) -> (u64, u64) {
    let lo = key as u64;
    let hi = (key >> 64) as u64;
    if seed0 == 0 && seed1 == 0 {
        // Legacy SST_VERSION_V1 compatibility
        let h1 = splitmix64(lo ^ hi.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let h2 = splitmix64(hi ^ lo.wrapping_mul(0xbf58_476d_1ce4_e5b9)) | 1;
        return (h1, h2);
    }
    let a = splitmix64(lo ^ seed0);
    let b = splitmix64(hi.wrapping_add(seed1) ^ a.rotate_left(31));
    let h1 = splitmix64(a.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ b);
    let h2 = splitmix64(b.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ a.rotate_right(17)) | 1;
    (h1, h2)
}

/// Streaming writer that computes CRC32C + SHA-256 on the fly while writing to disk
/// using a fixed 64 KiB buffer (never materializes multi-GB SSTables in RAM).
struct HashingFileWriter {
    writer: BufWriter<File>,
    crc: u32,
    sha: Sha256,
    written: u64,
}

impl HashingFileWriter {
    fn new(file: File) -> Self {
        Self {
            writer: BufWriter::with_capacity(STREAM_BUF_BYTES, file),
            crc: 0,
            sha: Sha256::new(),
            written: 0,
        }
    }

    fn write_hashed(&mut self, data: &[u8]) -> BankResult<()> {
        self.crc = crc32c_update(self.crc, data);
        self.sha.update(data);
        self.writer.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    fn finish_and_sync(mut self) -> BankResult<()> {
        let crc = self.crc;
        let sha = self.sha.finalize();
        self.writer.write_all(&crc.to_le_bytes())?;
        self.writer.write_all(&sha)?;
        self.writer.flush()?;
        let file = self
            .writer
            .into_inner()
            .map_err(|e| BankError::io(e.into_error()))?;
        file.sync_all()?;
        Ok(())
    }
}

/// Bounded-memory sequential streaming iterator over records in a `ColdTable`.
struct ColdTableIter {
    reader: BufReader<File>,
    remaining_bytes: u64,
    rec_buf: Vec<u8>,
}

impl ColdTableIter {
    fn new(table: &ColdTable) -> BankResult<Self> {
        let f = File::open(&table.path)?;
        Ok(Self {
            reader: BufReader::with_capacity(STREAM_BUF_BYTES, f),
            remaining_bytes: table.acct_index_offset,
            rec_buf: Vec::with_capacity(512),
        })
    }

    fn next_transfer(&mut self) -> BankResult<Option<Transfer>> {
        if self.remaining_bytes == 0 {
            return Ok(None);
        }
        if self.remaining_bytes < 4 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "truncated SSTable record length during stream",
            ));
        }
        let mut len_bytes = [0u8; 4];
        self.reader.read_exact(&mut len_bytes)?;
        let rec_len = u32::from_le_bytes(len_bytes) as usize;
        if rec_len > MAX_SST_RECORD_BYTES || (rec_len as u64) + 4 > self.remaining_bytes {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("corrupt SSTable record length {rec_len}"),
            ));
        }
        self.rec_buf.resize(rec_len, 0);
        self.reader.read_exact(&mut self.rec_buf)?;
        self.remaining_bytes -= (rec_len as u64) + 4;
        let tx = BinReader::new(&self.rec_buf).read_transfer()?;
        Ok(Some(tx))
    }
}

/// Min-heap item for streaming k-way merge sorted by `(TransferId ASC, Lsn DESC)`.
struct MergeHeapItem {
    tx: Transfer,
    source_idx: usize,
}

impl PartialEq for MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.tx.id == other.tx.id && self.tx.lsn == other.tx.lsn
    }
}
impl Eq for MergeHeapItem {}

impl PartialOrd for MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering so BinaryHeap yields smallest TransferId first,
        // and highest LSN first among duplicate TransferIds.
        other
            .tx
            .id
            .cmp(&self.tx.id)
            .then_with(|| self.tx.lsn.cmp(&other.tx.lsn))
    }
}

// ============================================================================
// Single Immutable Cold SSTable Reader
// ============================================================================

/// Read-only handle to one verified on-disk immutable Cold SSTable (`cold-XXXXXXXX.sst`).
/// Keeps ONLY Bloom filters + sparse fence indices in RAM.
pub struct ColdTable {
    pub table_id: u64,
    pub path: PathBuf,
    pub record_count: u64,
    pub acct_index_count: u64,
    pub min_lsn: Lsn,
    pub max_lsn: Lsn,
    acct_index_offset: u64,
    file: File,
    /// Sparse fence pointers into the sorted TransferId data section (1 per 64 records).
    tx_fences: Vec<(TransferId, u64)>,
    /// Sparse fence pointers into the sorted Account-Time index section (1 per 64 entries).
    acct_fences: Vec<(AccountId, u32)>,
    tx_bloom: BloomFilter,
    acct_bloom: BloomFilter,
}

impl ColdTable {
    /// Atomically build and seal a new sorted Cold SSTable from an in-memory batch.
    pub fn build(dir: &Path, table_id: u64, mut transfers: Vec<Transfer>) -> BankResult<Self> {
        transfers.sort_unstable_by_key(|t| (t.id, std::cmp::Reverse(t.lsn)));
        transfers.dedup_by(|b, a| a.id == b.id);
        let expected_records = transfers.len();
        Self::build_from_sorted_stream(
            dir,
            table_id,
            expected_records,
            transfers.into_iter().map(Ok),
        )
    }

    /// Streaming SSTable builder: consumes already-sorted, deduplicated `Transfer`
    /// records one at a time, streaming record payloads straight to disk through
    /// a 64 KiB hashing writer so large compactions stay bounded in RAM.
    fn build_from_sorted_stream<I>(
        dir: &Path,
        table_id: u64,
        expected_records: usize,
        iter: I,
    ) -> BankResult<Self>
    where
        I: Iterator<Item = BankResult<Transfer>>,
    {
        fs::create_dir_all(dir)?;
        let final_path = sst_path(dir, table_id);
        let tmp_path = dir.join(format!("cold-{table_id:08}.sst.tmp"));

        // RAII cleanup guarantees partial `.sst.tmp` files are always unlinked on I/O or ENOSPC error (S-P2-01).
        struct TmpCleanup<'a> {
            path: &'a Path,
            armed: bool,
        }
        impl Drop for TmpCleanup<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = fs::remove_file(self.path);
                }
            }
        }
        let mut tmp_guard = TmpCleanup {
            path: &tmp_path,
            armed: true,
        };

        let tmp_file = File::create(&tmp_path)?;
        let mut out = HashingFileWriter::new(tmp_file);

        let mut min_lsn = u64::MAX;
        let mut max_lsn = 0u64;
        let mut record_count = 0u64;
        let mut tx_fences: Vec<(TransferId, u64)> =
            Vec::with_capacity(expected_records.div_ceil(FENCE_STRIDE).min(1_048_576));
        let mut tx_bloom = BloomFilter::with_capacity(expected_records);
        let mut unique_accts: HashSet<AccountId> = HashSet::new();

        let mut acct_rows: Vec<(AccountId, TimestampNs, Lsn, TransferId, u64)> =
            Vec::with_capacity(expected_records.saturating_mul(2).min(1_048_576));

        let mut rec_scratch = BinWriter::with_capacity(256);
        let mut frame_scratch = Vec::with_capacity(260);
        let mut prev_id: Option<TransferId> = None;

        for res in iter {
            let tx = res?;
            if let Some(pid) = prev_id
                && tx.id <= pid
            {
                return Err(BankError::new(
                    ErrorCode::IntegrityViolation,
                    "SSTable stream input not strictly sorted by TransferId",
                ));
            }
            prev_id = Some(tx.id);

            min_lsn = min_lsn.min(tx.lsn);
            max_lsn = max_lsn.max(tx.lsn);
            let offset = out.written;
            if (record_count as usize).is_multiple_of(FENCE_STRIDE) {
                tx_fences.push((tx.id, offset));
            }
            tx_bloom.insert_u128(tx.id);
            unique_accts.insert(tx.debit_account_id);
            unique_accts.insert(tx.credit_account_id);

            acct_rows.push((tx.debit_account_id, tx.timestamp_ns, tx.lsn, tx.id, offset));
            if tx.credit_account_id != tx.debit_account_id {
                acct_rows.push((tx.credit_account_id, tx.timestamp_ns, tx.lsn, tx.id, offset));
            }

            rec_scratch.clear();
            rec_scratch.write_transfer(&tx);
            frame_scratch.clear();
            frame_scratch.extend_from_slice(&(rec_scratch.len() as u32).to_le_bytes());
            frame_scratch.extend_from_slice(rec_scratch.as_slice());
            out.write_hashed(&frame_scratch)?;
            record_count += 1;
        }
        if record_count == 0 {
            min_lsn = 0;
        }

        // Size `acct_bloom` accurately from actual distinct account count (no 131k cap!).
        let mut acct_bloom = BloomFilter::with_capacity(unique_accts.len());
        for aid in unique_accts {
            acct_bloom.insert_u128(aid);
        }

        // Sort secondary index by (AccountId, TimestampNs, Lsn, TransferId)
        acct_rows.sort_unstable_by_key(|&(aid, ts, lsn, tid, _)| (aid, ts, lsn, tid));

        let acct_index_offset = out.written;
        let acct_index_count = acct_rows.len() as u64;
        let mut acct_fences: Vec<(AccountId, u32)> =
            Vec::with_capacity(acct_rows.len().div_ceil(FENCE_STRIDE));
        let mut row_buf = [0u8; ACCT_INDEX_ENTRY_SIZE];
        for (i, &(aid, ts, lsn, _tid, data_off)) in acct_rows.iter().enumerate() {
            if i % FENCE_STRIDE == 0 {
                acct_fences.push((aid, i as u32));
            }
            row_buf[0..16].copy_from_slice(&aid.to_le_bytes());
            row_buf[16..24].copy_from_slice(&ts.to_le_bytes());
            row_buf[24..32].copy_from_slice(&lsn.to_le_bytes());
            row_buf[32..40].copy_from_slice(&data_off.to_le_bytes());
            out.write_hashed(&row_buf)?;
        }
        drop(acct_rows);

        let tx_fence_offset = out.written;
        let mut meta_w = BinWriter::with_capacity(64 * 1024);
        meta_w.write_u32(tx_fences.len() as u32);
        for &(tid, off) in &tx_fences {
            meta_w.write_u128(tid);
            meta_w.write_u64(off);
        }
        out.write_hashed(meta_w.as_slice())?;

        let acct_fence_offset = out.written;
        meta_w.clear();
        meta_w.write_u32(acct_fences.len() as u32);
        for &(aid, idx) in &acct_fences {
            meta_w.write_u128(aid);
            meta_w.write_u32(idx);
        }
        out.write_hashed(meta_w.as_slice())?;

        let tx_bloom_offset = out.written;
        meta_w.clear();
        tx_bloom.encode(&mut meta_w);
        out.write_hashed(meta_w.as_slice())?;

        let acct_bloom_offset = out.written;
        meta_w.clear();
        acct_bloom.encode(&mut meta_w);
        out.write_hashed(meta_w.as_slice())?;

        // Footer prefix (88 bytes) + CRC32C (4 bytes) + SHA-256 (32 bytes) = 124 bytes
        meta_w.clear();
        meta_w.write_bytes(&SST_MAGIC);
        meta_w.write_u32(SST_VERSION);
        meta_w.write_u64(table_id);
        meta_w.write_u64(record_count);
        meta_w.write_u64(acct_index_count);
        meta_w.write_u64(min_lsn);
        meta_w.write_u64(max_lsn);
        meta_w.write_u64(acct_index_offset);
        meta_w.write_u64(tx_fence_offset);
        meta_w.write_u64(acct_fence_offset);
        meta_w.write_u64(tx_bloom_offset);
        meta_w.write_u64(acct_bloom_offset);
        out.write_hashed(meta_w.as_slice())?;

        out.finish_and_sync()?;
        fs::rename(&tmp_path, &final_path)?;
        tmp_guard.armed = false;
        fsync_dir(dir)?;

        let file = File::open(&final_path)?;
        Ok(Self {
            table_id,
            path: final_path,
            record_count,
            acct_index_count,
            min_lsn,
            max_lsn,
            acct_index_offset,
            file,
            tx_fences,
            acct_fences,
            tx_bloom,
            acct_bloom,
        })
    }

    /// Open and cryptographically verify an existing Cold SSTable file using
    /// bounded streaming I/O (64 KiB chunks; never loads entire SSTable into RAM)
    /// and strict bounds/monotonicity validation on all footer offsets.
    pub fn open_verified(path: &Path) -> BankResult<Self> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < SST_FOOTER_SIZE as u64 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("cold SSTable '{}' smaller than footer", path.display()),
            ));
        }

        // 1. Streaming CRC32C + SHA-256 verification over `[0 .. file_len - 36]`
        let checksum_split = file_len - 36;
        let mut trailer = [0u8; 36];
        file.read_exact_at(&mut trailer, checksum_split)?;
        let stored_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
        let stored_sha = &trailer[4..36];

        let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, File::open(path)?);
        let mut chunk = vec![0u8; STREAM_BUF_BYTES];
        let mut remaining = checksum_split;
        let mut crc = 0u32;
        let mut sha = Sha256::new();
        while remaining > 0 {
            let want = remaining.min(chunk.len() as u64) as usize;
            reader.read_exact(&mut chunk[..want])?;
            crc = crc32c_update(crc, &chunk[..want]);
            sha.update(&chunk[..want]);
            remaining -= want as u64;
        }
        if crc != stored_crc {
            return Err(BankError::new(
                ErrorCode::ChecksumMismatch,
                format!("cold SSTable '{}' CRC32C mismatch", path.display()),
            ));
        }
        if sha.finalize().as_slice() != stored_sha {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("cold SSTable '{}' SHA-256 mismatch", path.display()),
            ));
        }

        // 2. Parse & strictly validate footer section bounds
        let footer_start = file_len - SST_FOOTER_SIZE as u64;
        let mut footer_prefix = [0u8; SST_FOOTER_SIZE - 36];
        file.read_exact_at(&mut footer_prefix, footer_start)?;
        let mut fr = BinReader::new(&footer_prefix);
        let magic = fr.read_exact(4)?;
        if magic != SST_MAGIC {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("invalid SSTable magic in '{}'", path.display()),
            ));
        }
        let version = fr.read_u32()?;
        if version != SST_VERSION_V1 && version != SST_VERSION {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("unsupported SSTable version {version}"),
            ));
        }
        let table_id = fr.read_u64()?;
        let record_count = fr.read_u64()?;
        let acct_index_count = fr.read_u64()?;
        let min_lsn = fr.read_u64()?;
        let max_lsn = fr.read_u64()?;
        let acct_index_offset = fr.read_u64()?;
        let tx_fence_offset = fr.read_u64()?;
        let acct_fence_offset = fr.read_u64()?;
        let tx_bloom_offset = fr.read_u64()?;
        let acct_bloom_offset = fr.read_u64()?;

        // Strict monotonic offset validation prevents panicking slice/pread arithmetic.
        if !(acct_index_offset <= tx_fence_offset
            && tx_fence_offset <= acct_fence_offset
            && acct_fence_offset <= tx_bloom_offset
            && tx_bloom_offset <= acct_bloom_offset
            && acct_bloom_offset <= footer_start)
        {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "corrupt non-monotonic SSTable section offsets in '{}'",
                    path.display()
                ),
            ));
        }
        let expected_acct_index_bytes = acct_index_count
            .checked_mul(ACCT_INDEX_ENTRY_SIZE as u64)
            .ok_or_else(|| {
                BankError::new(
                    ErrorCode::CorruptRecord,
                    "SSTable acct_index_count overflow",
                )
            })?;
        if tx_fence_offset - acct_index_offset != expected_acct_index_bytes {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "corrupt SSTable acct_index size mismatch in '{}'",
                    path.display()
                ),
            ));
        }

        // Strict record_count vs data section bounds (minimum encoded transfer frame is 4 + 128 = 132 B, S-P1-01).
        if record_count == 0 {
            if acct_index_offset != 0 || acct_index_count != 0 {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!(
                        "corrupt empty SSTable with non-zero data/index in '{}'",
                        path.display()
                    ),
                ));
            }
        } else if record_count
            .checked_mul(132)
            .is_none_or(|min_bytes| min_bytes > acct_index_offset)
        {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "corrupt SSTable record_count {record_count} exceeds data section size {acct_index_offset}"
                ),
            ));
        }

        // Read ONLY the metadata trailer (`tx_fence_offset .. footer_start`), bounded safely before usize cast.
        let meta_len_u64 = footer_start - tx_fence_offset;
        if meta_len_u64 > 256 * 1024 * 1024 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("SSTable metadata section exceeds 256 MiB safety cap ({meta_len_u64} B)"),
            ));
        }
        let meta_len = meta_len_u64 as usize;
        let mut meta = vec![0u8; meta_len];
        file.read_exact_at(&mut meta, tx_fence_offset)?;

        let rel = |off: u64| (off - tx_fence_offset) as usize;
        let mut tr = BinReader::new(&meta[rel(tx_fence_offset)..rel(acct_fence_offset)]);
        let tf_len = tr.read_u32_count(24)?;
        let expected_tf_len = record_count.div_ceil(FENCE_STRIDE as u64);
        if (tf_len as u64) != expected_tf_len {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("corrupt SSTable tx_fences count {tf_len} != expected {expected_tf_len}"),
            ));
        }
        let mut tx_fences = Vec::with_capacity(tf_len);
        let mut prev_tid = 0u128;
        let mut prev_off = 0u64;
        for i in 0..tf_len {
            let tid = tr.read_u128()?;
            let off = tr.read_u64()?;
            if off >= acct_index_offset
                || (i == 0 && off != 0)
                || (i > 0 && (off <= prev_off || tid <= prev_tid))
            {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    "corrupt non-monotonic tx_fence entry in SSTable",
                ));
            }
            prev_tid = tid;
            prev_off = off;
            tx_fences.push((tid, off));
        }
        if tr.remaining() != 0 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "trailing bytes in SSTable tx_fences section",
            ));
        }

        let mut ar = BinReader::new(&meta[rel(acct_fence_offset)..rel(tx_bloom_offset)]);
        let af_len = ar.read_u32_count(20)?;
        let expected_af_len = acct_index_count.div_ceil(FENCE_STRIDE as u64);
        if (af_len as u64) != expected_af_len {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("corrupt SSTable acct_fences count {af_len} != expected {expected_af_len}"),
            ));
        }
        let mut acct_fences = Vec::with_capacity(af_len);
        let mut prev_aid = 0u128;
        let mut prev_idx = 0u32;
        for i in 0..af_len {
            let aid = ar.read_u128()?;
            let idx = ar.read_u32()?;
            if (idx as u64) >= acct_index_count
                || (i == 0 && idx != 0)
                || (i > 0 && (aid < prev_aid || idx <= prev_idx))
            {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    "corrupt acct_fence entry in SSTable",
                ));
            }
            prev_aid = aid;
            prev_idx = idx;
            acct_fences.push((aid, idx));
        }
        if ar.remaining() != 0 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "trailing bytes in SSTable acct_fences section",
            ));
        }

        let mut tbr = BinReader::new(&meta[rel(tx_bloom_offset)..rel(acct_bloom_offset)]);
        let tx_bloom = BloomFilter::decode(&mut tbr, version)?;
        if tbr.remaining() != 0 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "trailing bytes in SSTable tx_bloom section",
            ));
        }
        let mut abr = BinReader::new(&meta[rel(acct_bloom_offset)..meta.len()]);
        let acct_bloom = BloomFilter::decode(&mut abr, version)?;
        if abr.remaining() != 0 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "trailing bytes in SSTable acct_bloom section",
            ));
        }

        Ok(Self {
            table_id,
            path: path.to_path_buf(),
            record_count,
            acct_index_count,
            min_lsn,
            max_lsn,
            acct_index_offset,
            file,
            tx_fences,
            acct_fences,
            tx_bloom,
            acct_bloom,
        })
    }

    /// Fast O(1) RAM Bloom filter check + single-`pread` lookup by `TransferId`.
    pub fn get_transfer(&self, id: TransferId) -> BankResult<Option<Transfer>> {
        if self.tx_fences.is_empty() || !self.tx_bloom.may_contain_u128(id) {
            return Ok(None);
        }
        // Binary search sparse fence pointers for largest fence with `fence_id <= id`
        let block_idx = match self.tx_fences.binary_search_by_key(&id, |&(fid, _)| fid) {
            Ok(exact) => exact,
            Err(0) => return Ok(None),
            Err(ins) => ins - 1,
        };

        let start_off = self.tx_fences[block_idx].1;
        let end_off = if block_idx + 1 < self.tx_fences.len() {
            self.tx_fences[block_idx + 1].1
        } else {
            self.acct_index_offset
        };
        if end_off < start_off || end_off > self.acct_index_offset {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                "corrupt SSTable fence block bounds",
            ));
        }
        let block_len_u64 = end_off - start_off;
        if block_len_u64 > MAX_SST_BLOCK_BYTES as u64 {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("SSTable fence block {block_len_u64} exceeds safety bound"),
            ));
        }
        let block_len = block_len_u64 as usize;
        let mut buf = vec![0u8; block_len];
        self.file.read_exact_at(&mut buf, start_off)?;

        let mut r = BinReader::new(&buf);
        while r.remaining() > 0 {
            let rec_len = r.read_u32()? as usize;
            if rec_len > MAX_SST_RECORD_BYTES {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!("SSTable record length {rec_len} exceeds safety bound"),
                ));
            }
            let rec_bytes = r.read_exact(rec_len)?;
            let tx = BinReader::new(rec_bytes).read_transfer()?;
            if tx.id == id {
                return Ok(Some(tx));
            }
            if tx.id > id {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Retrieve all transfers touching `account_id` within `[from_ts_ns, to_ts_ns]`
    /// using ONLY disk `pread` (zero historical statement RAM).
    pub fn query_account_transfers(
        &self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
        out: &mut Vec<Transfer>,
    ) -> BankResult<()> {
        if self.acct_fences.is_empty() || !self.acct_bloom.may_contain_u128(account_id) {
            return Ok(());
        }

        let start_fence = match self
            .acct_fences
            .binary_search_by_key(&account_id, |&(aid, _)| aid)
        {
            Ok(mut idx) => {
                while idx > 0 && self.acct_fences[idx - 1].0 == account_id {
                    idx -= 1;
                }
                idx.saturating_sub(1)
            }
            Err(0) => 0,
            Err(ins) => ins - 1,
        };

        let mut entry_idx = self.acct_fences[start_fence].1 as u64;
        let total = self.acct_index_count;

        let mut chunk_buf = vec![0u8; FENCE_STRIDE * ACCT_INDEX_ENTRY_SIZE];
        let mut len_buf = [0u8; 4];
        let mut rec_buf = Vec::with_capacity(512);

        while entry_idx < total {
            let batch = ((total - entry_idx) as usize).min(FENCE_STRIDE);
            let byte_len = batch * ACCT_INDEX_ENTRY_SIZE;
            let off = self.acct_index_offset + entry_idx * (ACCT_INDEX_ENTRY_SIZE as u64);
            self.file.read_exact_at(&mut chunk_buf[..byte_len], off)?;

            let mut r = BinReader::new(&chunk_buf[..byte_len]);
            for _ in 0..batch {
                let aid = r.read_u128()?;
                let ts = r.read_u64()?;
                let _lsn = r.read_u64()?;
                let data_off = r.read_u64()?;

                if aid < account_id {
                    continue;
                }
                if aid > account_id {
                    return Ok(());
                }
                if ts < from_ts_ns || ts > to_ts_ns {
                    continue;
                }
                let rec_start = data_off.checked_add(4).ok_or_else(|| {
                    BankError::new(
                        ErrorCode::CorruptRecord,
                        "SSTable secondary index data_off overflow",
                    )
                })?;
                if rec_start > self.acct_index_offset {
                    return Err(BankError::new(
                        ErrorCode::CorruptRecord,
                        "corrupt SSTable secondary index data_off out of bounds",
                    ));
                }

                self.file.read_exact_at(&mut len_buf, data_off)?;
                let rec_len = u32::from_le_bytes(len_buf) as usize;
                let rec_end = rec_start.checked_add(rec_len as u64).ok_or_else(|| {
                    BankError::new(
                        ErrorCode::CorruptRecord,
                        "SSTable record end offset overflow",
                    )
                })?;
                if rec_len > MAX_SST_RECORD_BYTES || rec_end > self.acct_index_offset {
                    return Err(BankError::new(
                        ErrorCode::CorruptRecord,
                        format!("corrupt SSTable record length {rec_len} at offset {data_off}"),
                    ));
                }
                rec_buf.resize(rec_len, 0);
                self.file.read_exact_at(&mut rec_buf, rec_start)?;
                let tx = BinReader::new(&rec_buf).read_transfer()?;
                out.push(tx);
            }
            entry_idx += batch as u64;
        }

        Ok(())
    }

    /// Stream every Transfer stored in this SSTable using a fixed 64 KiB read buffer
    /// (zero full-file RAM allocation).
    pub fn stream_all_transfers<F>(&self, mut f: F) -> BankResult<()>
    where
        F: FnMut(Transfer) -> BankResult<()>,
    {
        let mut iter = ColdTableIter::new(self)?;
        while let Some(tx) = iter.next_transfer()? {
            f(tx)?;
        }
        Ok(())
    }

    /// Approximate RAM footprint of this SSTable's in-memory metadata (Bloom + fence indices).
    pub fn index_memory_bytes(&self) -> usize {
        self.tx_bloom.memory_bytes()
            + self.acct_bloom.memory_bytes()
            + self.tx_fences.len() * std::mem::size_of::<(TransferId, u64)>()
            + self.acct_fences.len() * std::mem::size_of::<(AccountId, u32)>()
    }
}

/// Handle returned by [`ColdStore::begin_compact_all`]. Old SSTables remain intact
/// on disk until [`ColdStore::commit_compact_all`] is called AFTER the new Snapshot
/// is durably renamed and fsynced.
pub struct PendingCompaction {
    pub new_table_id: u64,
    old_tables: Vec<ColdTable>,
}

// ============================================================================
// Multi-Table Cold Archive Manager with Streaming Two-Phase Compaction
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdStoreStats {
    pub table_count: usize,
    pub total_cold_transfers: u64,
    pub index_memory_bytes: usize,
    pub compactions_run: u64,
}

/// Manages an ordered list of immutable on-disk Cold SSTables (`cold-*.sst`).
pub struct ColdStore {
    dir: PathBuf,
    tables: Vec<ColdTable>,
    next_table_id: u64,
    compactions_run: u64,
}

impl ColdStore {
    /// Open ColdStore loading ONLY the verified SSTable IDs anchored by the latest Snapshot.
    /// MUST ONLY be called while the exclusive directory `LOCK` is held!
    pub fn open(dir: impl Into<PathBuf>, anchored_table_ids: &[u64]) -> BankResult<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;

        let mut tables = Vec::with_capacity(anchored_table_ids.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(anchored_table_ids.len());
        let mut max_id = 0u64;
        for &tid in anchored_table_ids {
            if tid == 0 {
                return Err(BankError::new(
                    ErrorCode::CorruptSnapshot,
                    "invalid ColdTable id 0 in snapshot",
                ));
            }
            if !seen_ids.insert(tid) {
                return Err(BankError::new(
                    ErrorCode::CorruptSnapshot,
                    format!("duplicate anchored ColdTable id {tid} in snapshot"),
                ));
            }
            let p = sst_path(&dir, tid);
            let tbl = ColdTable::open_verified(&p)?;
            if tbl.table_id != tid {
                return Err(BankError::new(
                    ErrorCode::CorruptRecord,
                    format!(
                        "ColdTable '{}' footer table_id {} != filename id {tid}",
                        p.display(),
                        tbl.table_id
                    ),
                ));
            }
            max_id = max_id.max(tid);
            tables.push(tbl);
        }

        // Remove unreferenced orphaned `.sst` or `.sst.tmp` files left by crashes before snapshot
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if s.starts_with("cold-") && s.ends_with(".sst.tmp") {
                    let _ = fs::remove_file(entry.path());
                } else if let Some(id_str) =
                    s.strip_prefix("cold-").and_then(|r| r.strip_suffix(".sst"))
                    && let Ok(id) = id_str.parse::<u64>()
                    && !anchored_table_ids.contains(&id)
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let next_table_id = max_id.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "ColdStore table_id sequence exhausted (u64::MAX)",
            )
        })?;
        Ok(Self {
            dir,
            tables,
            next_table_id,
            compactions_run: 0,
        })
    }

    pub fn table_ids(&self) -> Vec<u64> {
        self.tables.iter().map(|t| t.table_id).collect()
    }

    pub fn stats(&self) -> ColdStoreStats {
        ColdStoreStats {
            table_count: self.tables.len(),
            total_cold_transfers: self
                .tables
                .iter()
                .fold(0u64, |acc, t| acc.saturating_add(t.record_count)),
            index_memory_bytes: self
                .tables
                .iter()
                .fold(0usize, |acc, t| acc.saturating_add(t.index_memory_bytes())),
            compactions_run: self.compactions_run,
        }
    }

    /// Flush a batch of settled transfers from hot RAM to a new immutable Cold SSTable.
    pub fn flush_transfers(&mut self, transfers: Vec<Transfer>) -> BankResult<u64> {
        if transfers.is_empty() {
            return Ok(0);
        }
        let tid = self.next_table_id;
        let next_tid = tid.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "ColdStore table_id sequence exhausted",
            )
        })?;
        let tbl = ColdTable::build(&self.dir, tid, transfers)?;
        self.next_table_id = next_tid;
        self.tables.push(tbl);
        Ok(tid)
    }

    /// Roll back a newly flushed Cold SSTable when the subsequent Snapshot commit fails
    /// (prevents hot+cold transfer duplication across RAM and disk, R2-P1-05).
    pub fn rollback_flushed_table(&mut self, table_id: u64) {
        if table_id == 0 {
            return;
        }
        if let Some(pos) = self.tables.iter().rposition(|t| t.table_id == table_id) {
            let removed = self.tables.remove(pos);
            let _ = fs::remove_file(&removed.path);
            let _ = fsync_dir(&self.dir);
        }
    }

    /// Lookup a Transfer across all Cold SSTables (newest first), skipping non-matching
    /// tables in ~15ns via Bloom filters with zero disk I/O.
    pub fn get_transfer(&self, id: TransferId) -> BankResult<Option<Transfer>> {
        for tbl in self.tables.iter().rev() {
            if let Some(tx) = tbl.get_transfer(id)? {
                return Ok(Some(tx));
            }
        }
        Ok(None)
    }

    /// Query all cold transfers for `account_id` in `[from_ts_ns, to_ts_ns]`, sorted chronologically.
    pub fn query_account_transfers(
        &self,
        account_id: AccountId,
        from_ts_ns: TimestampNs,
        to_ts_ns: TimestampNs,
    ) -> BankResult<Vec<Transfer>> {
        let mut out = Vec::new();
        for tbl in &self.tables {
            tbl.query_account_transfers(account_id, from_ts_ns, to_ts_ns, &mut out)?;
        }
        out.sort_unstable_by_key(|t| (t.timestamp_ns, t.lsn, t.id));
        Ok(out)
    }

    /// Stream every cold transfer across all SSTables (for deep mathematical reconciliation).
    pub fn stream_all_transfers<F>(&self, mut f: F) -> BankResult<()>
    where
        F: FnMut(Transfer) -> BankResult<()>,
    {
        for tbl in &self.tables {
            tbl.stream_all_transfers(&mut f)?;
        }
        Ok(())
    }

    /// Phase 1 of crash-safe compaction: performs a streaming k-way merge of all
    /// existing SSTables into ONE new sorted SSTable on disk, swapping `self.tables`
    /// WITHOUT deleting old `.sst` files yet.
    ///
    /// Caller MUST call `create_snapshot()`, then either `commit_compact_all(pending)`
    /// on success or `rollback_compact_all(pending)` on error.
    pub fn begin_compact_all(&mut self) -> BankResult<Option<PendingCompaction>> {
        if self.tables.len() <= 1 {
            return Ok(None);
        }
        let expected_records: usize = self.tables.iter().fold(0usize, |acc, t| {
            acc.saturating_add(usize::try_from(t.record_count).unwrap_or(usize::MAX))
        });

        let mut iters: Vec<ColdTableIter> = Vec::with_capacity(self.tables.len());
        let mut heap: BinaryHeap<MergeHeapItem> = BinaryHeap::with_capacity(self.tables.len());
        for (idx, tbl) in self.tables.iter().enumerate() {
            let mut it = ColdTableIter::new(tbl)?;
            if let Some(tx) = it.next_transfer()? {
                heap.push(MergeHeapItem {
                    tx,
                    source_idx: idx,
                });
            }
            iters.push(it);
        }

        // Streaming k-way merge iterator with TransferId deduplication (keeping highest LSN).
        struct KWayMergeIter {
            iters: Vec<ColdTableIter>,
            heap: BinaryHeap<MergeHeapItem>,
            last_emitted_id: Option<TransferId>,
        }
        impl Iterator for KWayMergeIter {
            type Item = BankResult<Transfer>;
            fn next(&mut self) -> Option<Self::Item> {
                while let Some(item) = self.heap.pop() {
                    match self.iters[item.source_idx].next_transfer() {
                        Ok(Some(next_tx)) => {
                            self.heap.push(MergeHeapItem {
                                tx: next_tx,
                                source_idx: item.source_idx,
                            });
                        }
                        Ok(None) => {}
                        Err(e) => return Some(Err(e)),
                    }
                    if self.last_emitted_id == Some(item.tx.id) {
                        continue;
                    }
                    self.last_emitted_id = Some(item.tx.id);
                    return Some(Ok(item.tx));
                }
                None
            }
        }

        let new_tid = self.next_table_id;
        let next_tid = new_tid.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "ColdStore table_id sequence exhausted",
            )
        })?;
        let merge_iter = KWayMergeIter {
            iters,
            heap,
            last_emitted_id: None,
        };
        let compacted =
            ColdTable::build_from_sorted_stream(&self.dir, new_tid, expected_records, merge_iter)?;
        self.next_table_id = next_tid;

        let old_tables = std::mem::replace(&mut self.tables, vec![compacted]);
        Ok(Some(PendingCompaction {
            new_table_id: new_tid,
            old_tables,
        }))
    }

    /// Phase 2 (commit): unlink superseded old `.sst` files ONLY AFTER the new
    /// snapshot referencing `pending.new_table_id` is durably on disk.
    pub fn commit_compact_all(&mut self, pending: PendingCompaction) -> BankResult<()> {
        for old in pending.old_tables {
            let p = old.path.clone();
            drop(old);
            let _ = fs::remove_file(p);
        }
        fsync_dir(&self.dir)?;
        self.compactions_run += 1;
        Ok(())
    }

    /// Phase 2 (rollback): restore prior tables and delete the unanchored compacted `.sst`
    /// if the subsequent snapshot failed.
    pub fn rollback_compact_all(&mut self, pending: PendingCompaction) {
        let new_tables = std::mem::replace(&mut self.tables, pending.old_tables);
        for tbl in new_tables {
            let p = tbl.path.clone();
            drop(tbl);
            let _ = fs::remove_file(p);
        }
    }

    /// Convenience one-step compaction (for standalone ColdStore use/tests).
    pub fn compact_all(&mut self) -> BankResult<Option<u64>> {
        if let Some(pending) = self.begin_compact_all()? {
            let tid = pending.new_table_id;
            self.commit_compact_all(pending)?;
            Ok(Some(tid))
        } else {
            Ok(None)
        }
    }
}

fn sst_path(dir: &Path, table_id: u64) -> PathBuf {
    dir.join(format!("cold-{table_id:08}.sst"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::transfer::{TransferFlags, TransferStatus};
    use crate::types::FixedStr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("anvil_sst_{tag}_{ts}"));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn test_bloom_filter_zero_false_negatives() {
        let mut bf = BloomFilter::with_capacity(10_000);
        for i in 1u128..=10_000 {
            bf.insert_u128(i);
        }
        for i in 1u128..=10_000 {
            assert!(bf.may_contain_u128(i));
        }
        let mut fps = 0usize;
        for i in 100_001u128..=110_000 {
            if bf.may_contain_u128(i) {
                fps += 1;
            }
        }
        assert!(fps < 300, "unexpectedly high FP rate: {fps}/10000");
    }

    #[test]
    fn test_cold_store_flush_lookup_statement_and_compaction() {
        let dir = tmp_dir("basic");
        let mut store = ColdStore::open(&dir, &[]).unwrap();

        let make_tx = |id: u128, d: u128, c: u128, ts: u64| Transfer {
            id,
            debit_account_id: d,
            credit_account_id: c,
            ledger_id: 1,
            requested_amount: 500,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: 1,
            flags: TransferFlags::NONE,
            status: TransferStatus::Posted,
            lsn: id as u64,
            timestamp_ns: ts,
            memo: FixedStr::from_str_trunc("cold"),
        };

        let batch1: Vec<Transfer> = (1..=300u128)
            .map(|i| make_tx(i, 1000 + (i % 5), 2000 + (i % 7), i as u64 * 1000))
            .collect();
        let batch2: Vec<Transfer> = (301..=600u128)
            .map(|i| make_tx(i, 1000 + (i % 5), 2000 + (i % 7), i as u64 * 1000))
            .collect();

        store.flush_transfers(batch1).unwrap();
        store.flush_transfers(batch2).unwrap();
        assert_eq!(store.stats().table_count, 2);
        assert_eq!(store.stats().total_cold_transfers, 600);

        assert_eq!(store.get_transfer(1).unwrap().unwrap().id, 1);
        assert_eq!(store.get_transfer(450).unwrap().unwrap().id, 450);
        assert!(store.get_transfer(999_999).unwrap().is_none());

        let acct_txs = store.query_account_transfers(1000, 0, u64::MAX).unwrap();
        assert_eq!(acct_txs.len(), 120);

        // Two-phase compaction rollback test
        let pending = store.begin_compact_all().unwrap().unwrap();
        assert_eq!(store.stats().table_count, 1);
        store.rollback_compact_all(pending);
        assert_eq!(store.stats().table_count, 2);

        // Commit compaction
        assert!(store.compact_all().unwrap().is_some());
        assert_eq!(store.stats().table_count, 1);
        assert_eq!(store.stats().total_cold_transfers, 600);
        assert_eq!(store.get_transfer(450).unwrap().unwrap().id, 450);

        let ids = store.table_ids();
        drop(store);

        let reopened = ColdStore::open(&dir, &ids).unwrap();
        assert_eq!(reopened.stats().total_cold_transfers, 600);
        assert_eq!(reopened.get_transfer(450).unwrap().unwrap().id, 450);
        let _ = fs::remove_dir_all(&dir);
    }
}
