//! Segmented, hardware-CRC32C + SHA-256 hash-chained Write-Ahead Log (WAL).
//!
//! # Integrity Guarantees
//! - Every WAL record is protected by a 96-byte binary header containing:
//!   - Magic bytes (`AWAL`) and schema version
//!   - Strictly monotonic Log Sequence Number (`lsn`)
//!   - Hardware-accelerated Castagnoli **CRC32C** over header + payload
//!   - Cryptographic **SHA-256 hash chain** (`prev_hash` -> `record_hash`) linking
//!     every committed mutation from Genesis (LSN 1) through HEAD
//! - Exclusive OS lockfile (`LOCK`) prevents concurrent multi-process corruption
//! - Group-commit batching flushes an entire batch with a single `write_all` + `fdatasync`
//! - Crash recovery cleanly truncates an incomplete torn tail record while refusing
//!   silent corruption in any committed frame or hash chain link.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{Sha256, crc32c, crc32c_update};
use crate::types::{Lsn, TimestampNs};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const WAL_MAGIC: [u8; 4] = *b"AWAL";
pub const WAL_VERSION: u8 = 1;
pub const WAL_HEADER_SIZE: usize = 96;
pub const DEFAULT_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 32 * 1024 * 1024; // 32 MiB safety bound
/// Replication ring holds at least as many frames as `ReplicationHub` (8192)
/// while enforcing a strict byte ceiling so large frames cannot OOM RAM.
const REPLICATION_RING_CAPACITY: usize = 16_384;
const REPLICATION_RING_MAX_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

/// Genesis chain hash anchoring LSN 1.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Durability policy controlling kernel flush behavior per WAL append/batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    /// Call `fdatasync` (`File::sync_data`) on every committed batch (production default).
    Fdatasync,
    /// Call full `fsync` (`File::sync_all`) on every committed batch (strictest).
    Fsync,
    /// Rely on OS page cache without forcing disk sync (benchmarks / ephemeral testing).
    None,
}

impl SyncPolicy {
    pub fn parse(s: &str) -> BankResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "fdatasync" => Ok(Self::Fdatasync),
            "fsync" => Ok(Self::Fsync),
            "none" => Ok(Self::None),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("sync policy must be 'fdatasync', 'fsync', or 'none', got '{s}'"),
            )),
        }
    }
}

/// How WAL recovery handles a truncated tail record caused by power loss mid-write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    /// Safely truncate incomplete tail bytes on the final WAL segment (production default).
    TruncateTornTail,
    /// Fail immediately on any trailing incomplete bytes (strict forensic mode).
    Strict,
}

/// Discriminant identifying the state-transition payload inside a WAL frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalRecordType {
    RegisterLedger = 1,
    CreateCustomer = 2,
    UpdateCustomer = 3,
    CreateProduct = 4,
    CreateAccount = 5,
    UpdateAccount = 6,
    CommitTransferBatch = 7,
    AccrueInterestBatch = 8,
    CapitalizeInterestBatch = 9,
    ExpirePendingBatch = 10,
    CollectMaintenanceFeeBatch = 11,
    /// Privileged online virtual-bucket migration account upsert (preserves EOD/nano/KYC metadata).
    UpsertMigratedAccount = 12,
    /// Durable 2PC late-prepare abort tombstone (`pending_id: u128`, R3-P1-01).
    RecordAbortPendingTombstone = 13,
}

impl WalRecordType {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::RegisterLedger),
            2 => Ok(Self::CreateCustomer),
            3 => Ok(Self::UpdateCustomer),
            4 => Ok(Self::CreateProduct),
            5 => Ok(Self::CreateAccount),
            6 => Ok(Self::UpdateAccount),
            7 => Ok(Self::CommitTransferBatch),
            8 => Ok(Self::AccrueInterestBatch),
            9 => Ok(Self::CapitalizeInterestBatch),
            10 => Ok(Self::ExpirePendingBatch),
            11 => Ok(Self::CollectMaintenanceFeeBatch),
            12 => Ok(Self::UpsertMigratedAccount),
            13 => Ok(Self::RecordAbortPendingTombstone),
            _ => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("unknown WAL record_type discriminant: {v}"),
            )),
        }
    }
}

/// Decoded verified WAL record yielded during recovery or audit verification.
#[derive(Debug, Clone)]
pub struct WalRecord {
    pub lsn: Lsn,
    pub timestamp_ns: TimestampNs,
    pub record_type: WalRecordType,
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
    pub payload: Vec<u8>,
}

/// Result of verifying the complete WAL chain in a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalAuditReport {
    pub segments_checked: usize,
    pub records_verified: u64,
    pub first_lsn: Lsn,
    pub last_lsn: Lsn,
    pub head_hash: [u8; 32],
    pub truncated_tail_bytes: u64,
}

/// WAL configuration parameters.
#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub sync_policy: SyncPolicy,
    pub segment_max_bytes: u64,
    pub recovery_mode: RecoveryMode,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            sync_policy: SyncPolicy::Fdatasync,
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            recovery_mode: RecoveryMode::TruncateTornTail,
        }
    }
}

/// Segmented durable Write-Ahead Log with exclusive OS lockfile and
/// in-memory raw-frame replication ring buffer for zero-disk-read follower streaming.
pub struct Wal {
    config: WalConfig,
    /// Held open for the lifetime of `Wal` to maintain OS-level exclusive flock.
    _lock_file: File,
    active_segment_id: u64,
    active_file: File,
    active_size: u64,
    last_lsn: Lsn,
    head_hash: [u8; 32],
    write_buf: Vec<u8>,
    /// Recent raw committed frames `(lsn, frame_bytes)` for hot replication streaming.
    repl_ring: VecDeque<(Lsn, Vec<u8>)>,
    repl_ring_bytes: usize,
    /// Set to `true` if a disk write/sync fails and rollback truncation fails
    /// (or fsync returns an indeterminate I/O error), preventing corrupt appends.
    poisoned: bool,
}

/// Acquire the exclusive OS-level `LOCK` file inside `dir`.
/// Must be called BEFORE touching snapshots, ColdStore SSTables, or WAL segments.
pub fn acquire_dir_lock(dir: &Path) -> BankResult<File> {
    fs::create_dir_all(dir)?;
    let lock_path = dir.join("LOCK");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    lock_file.try_lock().map_err(|e| {
        BankError::new(
            ErrorCode::LockContention,
            format!(
                "failed to acquire exclusive lock '{}': {e}",
                lock_path.display()
            ),
        )
    })?;
    Ok(lock_file)
}

impl Wal {
    /// Open or initialize a WAL directory, acquiring an exclusive OS lockfile,
    /// verifying all existing segments and pre/post-anchor hash chains, and
    /// returning all verified records after `anchor_lsn` to replay.
    pub fn open(
        config: WalConfig,
        anchor_lsn: Lsn,
        anchor_hash: [u8; 32],
    ) -> BankResult<(Self, Vec<WalRecord>, WalAuditReport)> {
        let lock_file = acquire_dir_lock(&config.dir)?;
        Self::open_with_lock(config, lock_file, anchor_lsn, anchor_hash)
    }

    /// Open a WAL directory using an already-acquired exclusive `LOCK` handle
    /// (ensuring snapshots & ColdStore are never accessed before locking).
    pub fn open_with_lock(
        config: WalConfig,
        lock_file: File,
        anchor_lsn: Lsn,
        anchor_hash: [u8; 32],
    ) -> BankResult<(Self, Vec<WalRecord>, WalAuditReport)> {
        fs::create_dir_all(&config.dir)?;

        let segments = list_wal_segments(&config.dir)?;
        let mut replay_records = Vec::new();
        let mut expected_lsn: Option<Lsn> = if anchor_lsn == 0 {
            Some(1)
        } else {
            anchor_lsn.checked_add(1)
        };
        let mut expected_prev_hash = anchor_hash;
        let mut last_lsn = anchor_lsn;
        let mut head_hash = anchor_hash;
        let mut records_verified: u64 = 0;
        let mut first_lsn: Lsn = 0;
        let mut truncated_tail_bytes: u64 = 0;

        // Track full chain continuity even for frames strictly below `anchor_lsn`,
        // and verify that non-empty WAL segments do not terminate short of `anchor_lsn`.
        let mut prev_seen_lsn: Option<Lsn> = None;
        let mut prev_seen_hash: Option<[u8; 32]> = None;
        let mut saw_anchor = anchor_lsn == 0;
        let mut saw_any_frame = false;

        let total_segments = segments.len();
        for (seg_idx, (_seg_id, seg_path)) in segments.iter().enumerate() {
            let is_last_segment = seg_idx + 1 == total_segments;
            let file_len = fs::metadata(seg_path)?.len();
            let mut file = OpenOptions::new().read(true).write(true).open(seg_path)?;
            let mut raw = Vec::with_capacity(file_len as usize);
            file.read_to_end(&mut raw)?;

            let mut offset = 0usize;
            while offset < raw.len() {
                let f = match parse_and_verify_wal_frame(&raw[offset..]) {
                    Ok(frame) => frame,
                    Err(WalFrameParseErr::TruncatedHeader { remaining }) => {
                        if is_last_segment && config.recovery_mode == RecoveryMode::TruncateTornTail
                        {
                            truncated_tail_bytes += remaining as u64;
                            file.set_len(offset as u64)?;
                            file.sync_all()?;
                            break;
                        }
                        return Err(BankError::new(
                            ErrorCode::CorruptRecord,
                            format!(
                                "truncated WAL header in '{}' at offset {offset} ({remaining} bytes)",
                                seg_path.display()
                            ),
                        ));
                    }
                    Err(WalFrameParseErr::BadMagic) => {
                        // Only truncate if the ENTIRE remaining tail of the final segment is zeroed,
                        // preventing a mid-segment zero hole from silently dropping committed frames.
                        if is_last_segment
                            && config.recovery_mode == RecoveryMode::TruncateTornTail
                            && raw[offset..].iter().all(|&b| b == 0)
                        {
                            truncated_tail_bytes += (raw.len() - offset) as u64;
                            file.set_len(offset as u64)?;
                            file.sync_all()?;
                            break;
                        }
                        return Err(BankError::new(
                            ErrorCode::CorruptRecord,
                            format!(
                                "invalid WAL magic in '{}' at offset {offset}",
                                seg_path.display()
                            ),
                        ));
                    }
                    Err(WalFrameParseErr::TruncatedPayload {
                        needed, remaining, ..
                    }) => {
                        if is_last_segment && config.recovery_mode == RecoveryMode::TruncateTornTail
                        {
                            truncated_tail_bytes += remaining as u64;
                            file.set_len(offset as u64)?;
                            file.sync_all()?;
                            break;
                        }
                        return Err(BankError::new(
                            ErrorCode::CorruptRecord,
                            format!(
                                "truncated WAL payload in '{}' at offset {offset}: need {needed}, have {remaining}",
                                seg_path.display()
                            ),
                        ));
                    }
                    Err(WalFrameParseErr::Fatal(e)) => return Err(e),
                };
                let VerifiedWalFrame {
                    lsn,
                    timestamp_ns,
                    record_type,
                    prev_hash,
                    record_hash,
                    payload,
                    frame_len,
                } = f;

                // Verify full cryptographic continuity across ALL observed frames (including pre-anchor).
                if lsn == 1 && prev_hash != GENESIS_HASH {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!(
                            "WAL LSN 1 does not chain from GENESIS_HASH in '{}'",
                            seg_path.display()
                        ),
                    ));
                }
                if let (Some(p_lsn), Some(p_hash)) = (prev_seen_lsn, prev_seen_hash) {
                    if p_lsn.checked_add(1) != Some(lsn) {
                        return Err(BankError::new(
                            ErrorCode::HashChainBroken,
                            format!(
                                "WAL pre-anchor LSN discontinuity in '{}': prev={p_lsn}, got {lsn}",
                                seg_path.display()
                            ),
                        ));
                    }
                    if prev_hash != p_hash {
                        return Err(BankError::new(
                            ErrorCode::HashChainBroken,
                            format!(
                                "WAL pre-anchor SHA-256 chain broken at LSN {lsn} in '{}'",
                                seg_path.display()
                            ),
                        ));
                    }
                }
                saw_any_frame = true;
                prev_seen_lsn = Some(lsn);
                prev_seen_hash = Some(record_hash);

                if lsn < anchor_lsn {
                    offset += frame_len;
                    continue;
                }
                if lsn == anchor_lsn {
                    if record_hash != anchor_hash {
                        return Err(BankError::new(
                            ErrorCode::HashChainBroken,
                            format!(
                                "WAL hash at snapshot anchor LSN {anchor_lsn} does not match snapshot chain_hash"
                            ),
                        ));
                    }
                    saw_anchor = true;
                    offset += frame_len;
                    continue;
                }

                if expected_lsn != Some(lsn) {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!(
                            "WAL LSN discontinuity in '{}': expected {:?}, got {lsn}",
                            seg_path.display(),
                            expected_lsn
                        ),
                    ));
                }
                if prev_hash != expected_prev_hash {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!(
                            "WAL SHA-256 chain link broken at LSN {lsn} in '{}'",
                            seg_path.display()
                        ),
                    ));
                }

                saw_anchor = true;
                if first_lsn == 0 {
                    first_lsn = lsn;
                }
                expected_prev_hash = record_hash;
                head_hash = record_hash;
                last_lsn = lsn;
                expected_lsn = lsn.checked_add(1);
                records_verified += 1;

                replay_records.push(WalRecord {
                    lsn,
                    timestamp_ns,
                    record_type,
                    prev_hash,
                    record_hash,
                    payload: payload.to_vec(),
                });
                offset += frame_len;
            }
        }

        // If WAL segments contain frames but end strictly BEFORE `anchor_lsn`,
        // the WAL is missing committed frames up to the snapshot (possible truncation/rollback).
        if anchor_lsn > 0 && saw_any_frame && !saw_anchor {
            return Err(BankError::new(
                ErrorCode::HashChainBroken,
                format!(
                    "WAL ends at LSN {} which is behind snapshot anchor LSN {anchor_lsn}",
                    prev_seen_lsn.unwrap_or(0)
                ),
            ));
        }

        // Open the latest segment for appending, or create segment 1 if none exist.
        let (active_segment_id, active_path) = if let Some((id, path)) = segments.last() {
            (*id, path.clone())
        } else {
            let id = 1u64;
            (id, segment_path(&config.dir, id))
        };

        let mut active_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&active_path)?;
        let active_size = active_file.seek(SeekFrom::End(0))?;
        if segments.is_empty() {
            fsync_dir(&config.dir)?;
        }

        let audit = WalAuditReport {
            segments_checked: total_segments,
            records_verified,
            first_lsn,
            last_lsn,
            head_hash,
            truncated_tail_bytes,
        };

        let wal = Self {
            config,
            _lock_file: lock_file,
            active_segment_id,
            active_file,
            active_size,
            last_lsn,
            head_hash,
            write_buf: Vec::with_capacity(64 * 1024),
            repl_ring: VecDeque::with_capacity(1024),
            repl_ring_bytes: 0,
            poisoned: false,
        };

        Ok((wal, replay_records, audit))
    }

    #[inline]
    pub fn last_lsn(&self) -> Lsn {
        self.last_lsn
    }

    #[inline]
    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    #[inline]
    pub fn dir(&self) -> &Path {
        &self.config.dir
    }

    /// Append a single WAL record and sync according to [`SyncPolicy`].
    pub fn append(
        &mut self,
        record_type: WalRecordType,
        timestamp_ns: TimestampNs,
        payload: &[u8],
    ) -> BankResult<Lsn> {
        self.append_batch(&[(record_type, timestamp_ns, payload)])
    }

    /// Group-commit append: encodes all records into a single contiguous buffer
    /// and commits them with ONE `write_all` + ONE `sync_data`/`sync_all`.
    /// Returns the LSN of the last record in the batch.
    pub fn append_batch(
        &mut self,
        entries: &[(WalRecordType, TimestampNs, &[u8])],
    ) -> BankResult<Lsn> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after an unrecoverable I/O error; restart required",
            ));
        }
        if entries.is_empty() {
            return Ok(self.last_lsn);
        }

        // Rotate segment if current file exceeded threshold before writing batch.
        if self.active_size >= self.config.segment_max_bytes {
            self.rotate_segment()?;
        }

        self.write_buf.clear();
        let mut next_lsn = self.last_lsn;
        let mut prev_hash = self.head_hash;
        let mut frame_spans: Vec<(Lsn, usize, usize)> = Vec::with_capacity(entries.len());

        for &(record_type, timestamp_ns, payload) in entries {
            if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
                return Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!("WAL payload {} exceeds max limit", payload.len()),
                ));
            }
            next_lsn = next_lsn.checked_add(1).ok_or_else(|| {
                BankError::new(
                    ErrorCode::ArithmeticOverflow,
                    "WAL LSN exhausted (u64::MAX)",
                )
            })?;
            let mut hdr = [0u8; WAL_HEADER_SIZE];
            hdr[0..4].copy_from_slice(&WAL_MAGIC);
            hdr[4] = WAL_VERSION;
            hdr[5] = record_type as u8;
            hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
            hdr[8..16].copy_from_slice(&next_lsn.to_le_bytes());
            hdr[16..24].copy_from_slice(&timestamp_ns.to_le_bytes());
            hdr[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            let crc = compute_frame_crc32c(&hdr[0..28], payload);
            hdr[28..32].copy_from_slice(&crc.to_le_bytes());
            hdr[32..64].copy_from_slice(&prev_hash);
            let record_hash = compute_record_hash(&prev_hash, &hdr[0..32], payload);
            hdr[64..96].copy_from_slice(&record_hash);

            let start = self.write_buf.len();
            self.write_buf.extend_from_slice(&hdr);
            self.write_buf.extend_from_slice(payload);
            let end = self.write_buf.len();
            frame_spans.push((next_lsn, start, end));
            prev_hash = record_hash;
        }

        self.write_and_sync_buf()?;

        let committed_len = self.write_buf.len();
        let buf_copy = std::mem::take(&mut self.write_buf);
        for (lsn, start, end) in frame_spans {
            self.push_repl_ring(lsn, buf_copy[start..end].to_vec());
        }
        self.write_buf = buf_copy;

        self.active_size += committed_len as u64;
        self.last_lsn = next_lsn;
        self.head_hash = prev_hash;
        Ok(self.last_lsn)
    }

    fn push_repl_ring(&mut self, lsn: Lsn, frame: Vec<u8>) {
        let flen = frame.len();
        while self.repl_ring.len() >= REPLICATION_RING_CAPACITY
            || (self.repl_ring_bytes + flen > REPLICATION_RING_MAX_BYTES
                && !self.repl_ring.is_empty())
        {
            if let Some((_, old)) = self.repl_ring.pop_front() {
                self.repl_ring_bytes = self.repl_ring_bytes.saturating_sub(old.len());
            }
        }
        self.repl_ring_bytes += flen;
        self.repl_ring.push_back((lsn, frame));
    }

    /// Write `self.write_buf` and fsync according to policy. On ANY write or sync
    /// error, immediately rewind & truncate `active_file` back to `self.active_size`
    /// so subsequent appends can never land after partial bytes; if rollback fails
    /// or fsync fails, poison this WAL instance cleanly.
    fn write_and_sync_buf(&mut self) -> BankResult<()> {
        if let Err(write_err) = self.active_file.write_all(&self.write_buf) {
            let rewind_ok = self.active_file.set_len(self.active_size).is_ok()
                && self
                    .active_file
                    .seek(SeekFrom::Start(self.active_size))
                    .is_ok()
                && self.active_file.sync_all().is_ok();
            if !rewind_ok {
                self.poisoned = true;
            }
            return Err(BankError::io(write_err));
        }

        let sync_res = match self.config.sync_policy {
            SyncPolicy::Fdatasync => self.active_file.sync_data(),
            SyncPolicy::Fsync => self.active_file.sync_all(),
            SyncPolicy::None => Ok(()),
        };
        if let Err(sync_err) = sync_res {
            // After an fsync/fdatasync failure on Linux, dirty page state is
            // indeterminate — attempt truncation and poison the WAL so the node
            // halts writes rather than silently risking hash-chain corruption.
            let _ = self.active_file.set_len(self.active_size);
            let _ = self.active_file.seek(SeekFrom::Start(self.active_size));
            self.poisoned = true;
            return Err(BankError::io(sync_err));
        }
        Ok(())
    }

    /// Read raw verified WAL frames strictly after `after_lsn` for streaming to
    /// Follower replicas. Uses the in-memory replication ring buffer when available
    /// (zero disk reads!) and seamlessly falls back to on-disk WAL segments for
    /// lagging followers.
    pub fn read_raw_frames_after(
        &self,
        after_lsn: Lsn,
        max_frames: usize,
        max_bytes: usize,
    ) -> BankResult<Vec<Vec<u8>>> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after an unrecoverable I/O error; refusing frame read",
            ));
        }
        if after_lsn >= self.last_lsn || max_frames == 0 {
            return Ok(Vec::new());
        }
        let wanted = after_lsn.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "WAL LSN overflow in read_raw_frames_after",
            )
        })?;

        // Fast path: serve directly from hot replication ring buffer (zero disk I/O)
        if let Some((first_ring_lsn, _)) = self.repl_ring.front()
            && wanted >= *first_ring_lsn
        {
            let mut out = Vec::new();
            let mut bytes = 0usize;
            for (lsn, frame) in &self.repl_ring {
                if *lsn < wanted {
                    continue;
                }
                if !out.is_empty() && (out.len() >= max_frames || bytes + frame.len() > max_bytes) {
                    break;
                }
                bytes += frame.len();
                out.push(frame.clone());
            }
            return Ok(out);
        }

        // Slow path: stream from on-disk WAL segments for lagging follower catch-up
        let segments = list_wal_segments(&self.config.dir)?;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut expected_next: Option<Lsn> = Some(wanted);
        let mut prev_record_hash: Option<[u8; 32]> = if wanted == 1 {
            Some(GENESIS_HASH)
        } else {
            None
        };

        for (seg_id, seg_path) in segments {
            let is_active = seg_id == self.active_segment_id;
            let raw = fs::read(&seg_path)?;
            let scan_len = if is_active {
                let committed_len = usize::try_from(self.active_size).map_err(|_| {
                    BankError::new(ErrorCode::CorruptRecord, "active WAL size exceeds usize")
                })?;
                if raw.len() < committed_len {
                    return Err(BankError::new(
                        ErrorCode::CorruptRecord,
                        format!(
                            "active WAL segment '{}' shorter than committed size ({} < {})",
                            seg_path.display(),
                            raw.len(),
                            committed_len
                        ),
                    ));
                }
                committed_len
            } else {
                raw.len()
            };
            let mut offset = 0usize;
            while offset < scan_len {
                let f = parse_and_verify_wal_frame(&raw[offset..scan_len])
                    .map_err(|e| e.into_bank_error(seg_path.as_path(), offset))?;
                if f.lsn > self.last_lsn {
                    return Err(BankError::new(
                        ErrorCode::CorruptRecord,
                        format!(
                            "WAL frame LSN {} out of committed range 1..={} in '{}'",
                            f.lsn,
                            self.last_lsn,
                            seg_path.display()
                        ),
                    ));
                }
                if f.lsn < wanted {
                    if f.lsn.checked_add(1) == Some(wanted) {
                        prev_record_hash = Some(f.record_hash);
                    }
                } else {
                    if Some(f.lsn) != expected_next {
                        return Err(BankError::new(
                            ErrorCode::HashChainBroken,
                            format!(
                                "WAL LSN gap while streaming from disk: expected {:?}, got {}",
                                expected_next, f.lsn
                            ),
                        ));
                    }
                    if let Some(p_hash) = prev_record_hash
                        && f.prev_hash != p_hash
                    {
                        return Err(BankError::new(
                            ErrorCode::HashChainBroken,
                            format!(
                                "WAL prev_hash broken at LSN {} while streaming from disk",
                                f.lsn
                            ),
                        ));
                    }
                    if !out.is_empty()
                        && (out.len() >= max_frames || bytes + f.frame_len > max_bytes)
                    {
                        return Ok(out);
                    }
                    bytes += f.frame_len;
                    out.push(raw[offset..offset + f.frame_len].to_vec());
                    prev_record_hash = Some(f.record_hash);
                    expected_next = f.lsn.checked_add(1);
                }
                offset += f.frame_len;
            }
        }
        Ok(out)
    }

    /// Ingest raw WAL frames streamed from a Primary Leader onto a Follower's WAL.
    /// Cryptographically verifies EVERY frame's magic, LSN continuity, CRC32C,
    /// `prev_hash`, and SHA-256 digest before persisting and returning decoded records.
    pub fn append_raw_verified_frames(
        &mut self,
        raw_frames: &[Vec<u8>],
    ) -> BankResult<Vec<WalRecord>> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after an unrecoverable I/O error; restart required",
            ));
        }
        if raw_frames.is_empty() {
            return Ok(Vec::new());
        }
        if self.active_size >= self.config.segment_max_bytes {
            self.rotate_segment()?;
        }

        let mut next_lsn = self.last_lsn;
        let mut expected_prev_hash = self.head_hash;
        let mut decoded = Vec::with_capacity(raw_frames.len());
        self.write_buf.clear();

        for frame in raw_frames {
            next_lsn = next_lsn.checked_add(1).ok_or_else(|| {
                BankError::new(
                    ErrorCode::ArithmeticOverflow,
                    "WAL LSN exhausted (u64::MAX)",
                )
            })?;
            let f = parse_and_verify_wal_frame_exact(frame, "replicated WAL")?;
            if f.lsn != next_lsn {
                return Err(BankError::new(
                    ErrorCode::HashChainBroken,
                    format!(
                        "replicated WAL LSN mismatch: expected {next_lsn}, got {}",
                        f.lsn
                    ),
                ));
            }
            if f.prev_hash != expected_prev_hash {
                return Err(BankError::new(
                    ErrorCode::HashChainBroken,
                    format!("replicated WAL prev_hash mismatch at LSN {}", f.lsn),
                ));
            }

            self.write_buf.extend_from_slice(frame);
            decoded.push(WalRecord {
                lsn: f.lsn,
                timestamp_ns: f.timestamp_ns,
                record_type: f.record_type,
                prev_hash: f.prev_hash,
                record_hash: f.record_hash,
                payload: f.payload.to_vec(),
            });
            expected_prev_hash = f.record_hash;
        }

        self.write_and_sync_buf()?;
        for (rec, frame) in decoded.iter().zip(raw_frames.iter()) {
            self.push_repl_ring(rec.lsn, frame.clone());
        }

        self.active_size += self.write_buf.len() as u64;
        self.last_lsn = next_lsn;
        self.head_hash = expected_prev_hash;
        Ok(decoded)
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Safely prune closed WAL segments whose records are strictly older than
    /// `checkpoint_lsn` (already sealed inside a verified Snapshot + Cold SSTables).
    /// Never removes the active segment. Returns the number of segments deleted.
    pub fn prune_segments_before(&mut self, checkpoint_lsn: Lsn) -> BankResult<usize> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after prior durability failure; refusing to prune segments",
            ));
        }
        if checkpoint_lsn == 0 {
            return Ok(0);
        }
        let segments = list_wal_segments(&self.config.dir)?;
        let mut pruned = 0usize;

        for (seg_id, seg_path) in segments {
            if seg_id >= self.active_segment_id {
                continue;
            }
            let max_lsn = segment_max_lsn(&seg_path)?;
            if max_lsn > 0 && max_lsn < checkpoint_lsn {
                fs::remove_file(&seg_path)?;
                pruned += 1;
            }
        }
        if pruned > 0 {
            fsync_dir(&self.config.dir)?;
        }
        Ok(pruned)
    }

    /// Return committed raw frames in the ring buffer with `lsn > prev_lsn`
    /// so `CoreBankEngine` can immediately publish them to `ReplicationHub`.
    pub fn latest_frames_since(&self, prev_lsn: Lsn) -> Vec<(Lsn, Vec<u8>)> {
        let mut out = Vec::new();
        for (lsn, raw) in &self.repl_ring {
            if *lsn > prev_lsn {
                out.push((*lsn, raw.clone()));
            }
        }
        out
    }

    /// Force an explicit `fsync` of the active segment (used during clean shutdown).
    pub fn sync_all(&mut self) -> BankResult<()> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after prior durability failure",
            ));
        }
        if let Err(e) = self.active_file.sync_all() {
            self.poisoned = true;
            return Err(BankError::io(e));
        }
        Ok(())
    }

    fn rotate_segment(&mut self) -> BankResult<()> {
        if self.poisoned {
            return Err(BankError::new(
                ErrorCode::StorageIo,
                "WAL is poisoned after prior durability failure; refusing segment rotation",
            ));
        }
        let next_id = self.active_segment_id.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "WAL segment ID sequence exhausted (u64::MAX)",
            )
        })?;
        if let Err(e) = self.active_file.sync_all() {
            self.poisoned = true;
            return Err(BankError::io(e));
        }
        let next_path = segment_path(&self.config.dir, next_id);
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&next_path)?;
        if let Err(e) = fsync_dir(&self.config.dir) {
            drop(file);
            let _ = fs::remove_file(&next_path);
            return Err(e);
        }
        self.active_segment_id = next_id;
        self.active_file = file;
        self.active_size = 0;
        Ok(())
    }

    /// Read-only offline audit verification of all WAL segments in `dir` from Genesis
    /// (or from an explicit `(anchor_lsn, anchor_hash)`).
    pub fn verify_directory(
        dir: &Path,
        anchor_lsn: Lsn,
        anchor_hash: [u8; 32],
    ) -> BankResult<WalAuditReport> {
        let segments = list_wal_segments(dir)?;
        let mut expected_lsn: Option<Lsn> = if anchor_lsn == 0 {
            Some(1)
        } else {
            anchor_lsn.checked_add(1)
        };
        let mut expected_prev_hash = anchor_hash;
        let mut last_lsn = anchor_lsn;
        let mut head_hash = anchor_hash;
        let mut records_verified: u64 = 0;
        let mut first_lsn: Lsn = 0;
        let mut prev_seen_lsn: Option<Lsn> = None;
        let mut prev_seen_hash: Option<[u8; 32]> = None;
        let mut saw_anchor = anchor_lsn == 0;
        let mut saw_any_frame = false;

        for (_seg_id, seg_path) in &segments {
            let raw = fs::read(seg_path)?;
            let mut offset = 0usize;
            while offset < raw.len() {
                let f = parse_and_verify_wal_frame(&raw[offset..])
                    .map_err(|e| e.into_bank_error(seg_path.as_path(), offset))?;
                let VerifiedWalFrame {
                    lsn,
                    prev_hash,
                    record_hash,
                    frame_len,
                    ..
                } = f;
                if lsn == 1 && prev_hash != GENESIS_HASH {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!(
                            "LSN 1 prev_hash != GENESIS_HASH in '{}'",
                            seg_path.display()
                        ),
                    ));
                }
                if let (Some(p_lsn), Some(p_hash)) = (prev_seen_lsn, prev_seen_hash)
                    && (p_lsn.checked_add(1) != Some(lsn) || prev_hash != p_hash)
                {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!("pre-anchor hash chain broken at LSN {lsn}"),
                    ));
                }
                saw_any_frame = true;
                prev_seen_lsn = Some(lsn);
                prev_seen_hash = Some(record_hash);

                if lsn <= anchor_lsn {
                    if lsn == anchor_lsn {
                        if record_hash != anchor_hash {
                            return Err(BankError::new(
                                ErrorCode::HashChainBroken,
                                format!("anchor hash mismatch at LSN {lsn}"),
                            ));
                        }
                        saw_anchor = true;
                    }
                    offset += frame_len;
                    continue;
                }
                if expected_lsn != Some(lsn) || prev_hash != expected_prev_hash {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!("hash chain continuity broken at LSN {lsn}"),
                    ));
                }
                saw_anchor = true;
                if first_lsn == 0 {
                    first_lsn = lsn;
                }
                expected_prev_hash = record_hash;
                head_hash = record_hash;
                last_lsn = lsn;
                expected_lsn = lsn.checked_add(1);
                records_verified += 1;
                offset += frame_len;
            }
        }

        if anchor_lsn > 0 && saw_any_frame && !saw_anchor {
            return Err(BankError::new(
                ErrorCode::HashChainBroken,
                format!(
                    "WAL ends at LSN {} which is behind snapshot anchor LSN {anchor_lsn}",
                    prev_seen_lsn.unwrap_or(0)
                ),
            ));
        }

        Ok(WalAuditReport {
            segments_checked: segments.len(),
            records_verified,
            first_lsn,
            last_lsn,
            head_hash,
            truncated_tail_bytes: 0,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifiedWalFrame<'a> {
    pub lsn: Lsn,
    pub timestamp_ns: TimestampNs,
    pub record_type: WalRecordType,
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
    pub payload: &'a [u8],
    pub frame_len: usize,
}

pub(crate) enum WalFrameParseErr {
    TruncatedHeader {
        remaining: usize,
    },
    BadMagic,
    TruncatedPayload {
        lsn: Lsn,
        needed: usize,
        remaining: usize,
    },
    Fatal(BankError),
}

impl WalFrameParseErr {
    pub(crate) fn into_bank_error(self, seg_path: &Path, offset: usize) -> BankError {
        match self {
            Self::TruncatedHeader { remaining } => BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "truncated WAL header in '{}' at offset {offset} ({remaining} bytes)",
                    seg_path.display()
                ),
            ),
            Self::BadMagic => BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "corrupt WAL magic in '{}' at offset {offset}",
                    seg_path.display()
                ),
            ),
            Self::TruncatedPayload {
                lsn,
                needed,
                remaining,
            } => BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "truncated WAL payload at LSN {lsn} in '{}' at offset {offset}: need {needed}, have {remaining}",
                    seg_path.display()
                ),
            ),
            Self::Fatal(e) => e,
        }
    }
}

/// Single-source cryptographic WAL frame parser and verifier (magic, version, record type,
/// non-zero LSN, payload bounds, hardware CRC32C, and SHA-256 record digest).
pub(crate) fn parse_and_verify_wal_frame(
    buf: &[u8],
) -> Result<VerifiedWalFrame<'_>, WalFrameParseErr> {
    let remaining = buf.len();
    if remaining < WAL_HEADER_SIZE {
        return Err(WalFrameParseErr::TruncatedHeader { remaining });
    }
    let hdr = &buf[0..WAL_HEADER_SIZE];
    if hdr[0..4] != WAL_MAGIC {
        return Err(WalFrameParseErr::BadMagic);
    }
    let version = hdr[4];
    if version != WAL_VERSION {
        return Err(WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::CorruptRecord,
            format!("unsupported WAL version {version}"),
        )));
    }
    let record_type = WalRecordType::from_u8(hdr[5]).map_err(WalFrameParseErr::Fatal)?;
    let lsn = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if lsn == 0 {
        return Err(WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::CorruptRecord,
            "invalid WAL LSN 0",
        )));
    }
    let timestamp_ns = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let payload_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
    let stored_crc = u32::from_le_bytes(hdr[28..32].try_into().unwrap());
    if payload_len > MAX_RECORD_PAYLOAD_BYTES {
        return Err(WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::CorruptRecord,
            format!("WAL payload_len {payload_len} exceeds safety limit"),
        )));
    }
    let frame_len = WAL_HEADER_SIZE.checked_add(payload_len).ok_or_else(|| {
        WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::CorruptRecord,
            "WAL frame length overflow",
        ))
    })?;
    if remaining < frame_len {
        return Err(WalFrameParseErr::TruncatedPayload {
            lsn,
            needed: frame_len,
            remaining,
        });
    }
    let payload = &buf[WAL_HEADER_SIZE..frame_len];
    let computed_crc = compute_frame_crc32c(&hdr[0..28], payload);
    if computed_crc != stored_crc {
        return Err(WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::ChecksumMismatch,
            format!(
                "WAL CRC32C mismatch at LSN {lsn}: stored={stored_crc:#010x} computed={computed_crc:#010x}"
            ),
        )));
    }
    let mut prev_hash = [0u8; 32];
    prev_hash.copy_from_slice(&hdr[32..64]);
    let mut record_hash = [0u8; 32];
    record_hash.copy_from_slice(&hdr[64..96]);
    if compute_record_hash(&prev_hash, &hdr[0..32], payload) != record_hash {
        return Err(WalFrameParseErr::Fatal(BankError::new(
            ErrorCode::HashChainBroken,
            format!("WAL SHA-256 record digest mismatch at LSN {lsn}"),
        )));
    }
    Ok(VerifiedWalFrame {
        lsn,
        timestamp_ns,
        record_type,
        prev_hash,
        record_hash,
        payload,
        frame_len,
    })
}

/// Verify a standalone raw WAL frame slice whose length must exactly equal `WAL_HEADER_SIZE + payload_len`.
pub(crate) fn parse_and_verify_wal_frame_exact<'a>(
    frame: &'a [u8],
    context: &str,
) -> BankResult<VerifiedWalFrame<'a>> {
    let verified = parse_and_verify_wal_frame(frame).map_err(|e| match e {
        WalFrameParseErr::TruncatedHeader { .. } => BankError::new(
            ErrorCode::CorruptRecord,
            format!("{context} frame shorter than {WAL_HEADER_SIZE}-byte header"),
        ),
        WalFrameParseErr::BadMagic => BankError::new(
            ErrorCode::CorruptRecord,
            format!("{context} frame has invalid magic"),
        ),
        WalFrameParseErr::TruncatedPayload { lsn, needed, .. } => BankError::new(
            ErrorCode::CorruptRecord,
            format!(
                "{context} frame length mismatch at LSN {lsn}: got {}, expected {needed}",
                frame.len()
            ),
        ),
        WalFrameParseErr::Fatal(err) => err,
    })?;
    if frame.len() != verified.frame_len {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            format!(
                "{context} frame length mismatch at LSN {}: got {}, expected {}",
                verified.lsn,
                frame.len(),
                verified.frame_len
            ),
        ));
    }
    Ok(verified)
}

#[inline]
fn compute_frame_crc32c(header_prefix_28: &[u8], payload: &[u8]) -> u32 {
    let c = crc32c(header_prefix_28);
    crc32c_update(c, payload)
}

#[inline]
fn compute_record_hash(prev_hash: &[u8; 32], header_prefix_32: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(header_prefix_32);
    h.update(payload);
    h.finalize()
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("wal-{id:08}.log"))
}

pub(crate) fn list_wal_segments(dir: &Path) -> BankResult<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("wal-").and_then(|r| r.strip_suffix(".log"))
            && let Ok(id) = rest.parse::<u64>()
        {
            out.push((id, entry.path()));
        }
    }
    out.sort_by_key(|(id, _)| *id);
    Ok(out)
}

/// Strictly scan & cryptographically verify (CRC32C + SHA-256 chain + strict LSN
/// monotonicity + valid record type) a closed WAL segment to find its highest committed LSN.
/// Aborts pruning on ANY corruption or trailing bytes so a damaged segment is never
/// silently deleted (R2-P2-02, S-P2-04).
fn segment_max_lsn(path: &Path) -> BankResult<Lsn> {
    let raw = fs::read(path)?;
    let mut offset = 0usize;
    let mut prev_lsn: Option<Lsn> = None;
    let mut prev_record_hash: Option<[u8; 32]> = None;
    while offset < raw.len() {
        let f = parse_and_verify_wal_frame(&raw[offset..])
            .map_err(|e| e.into_bank_error(path, offset))?;
        if let Some(p_lsn) = prev_lsn
            && p_lsn.checked_add(1) != Some(f.lsn)
        {
            return Err(BankError::new(
                ErrorCode::HashChainBroken,
                format!(
                    "non-monotonic LSN in closed segment '{}': prev={p_lsn}, got {}",
                    path.display(),
                    f.lsn
                ),
            ));
        }
        if let Some(p_hash) = prev_record_hash
            && f.prev_hash != p_hash
        {
            return Err(BankError::new(
                ErrorCode::HashChainBroken,
                format!(
                    "prev_hash mismatch in closed segment '{}' at LSN {}",
                    path.display(),
                    f.lsn
                ),
            ));
        }
        prev_lsn = Some(f.lsn);
        prev_record_hash = Some(f.record_hash);
        offset += f.frame_len;
    }
    Ok(prev_lsn.unwrap_or(0))
}

/// Fsync a directory entry so newly created or renamed files survive power loss.
pub fn fsync_dir(dir: &Path) -> BankResult<()> {
    let d = File::open(dir)?;
    d.sync_all()?;
    Ok(())
}
