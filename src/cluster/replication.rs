//! Real-Time Primary-Follower WAL Streaming Replication, Fencing Terms,
//! SyncQuorum (RPO=0) Commit Tracking, and Safe Failover Promotion.
//!
//! # Zero-Contention Architecture
//! - Primary's `CoreBankEngine` publishes committed raw WAL frames into a shared
//!   `Arc<ReplicationHub>` immediately after local WAL append.
//! - Followers pull frames via long-polling (`Condvar` wakeup, sub-ms latency)
//!   over the Binary TCP protocol without blocking the Primary's core engine thread.
//! - Each Follower cryptographically verifies every raw frame's CRC32C, LSN
//!   continuity, and SHA-256 hash chain before durably appending to its local WAL
//!   and replaying deterministically into its local state machine.
//! - When `min_sync_replicas > 0` (`SyncQuorum`), the Primary waits on
//!   `ReplicationHub::wait_for_quorum` until at least `min_sync_replicas` Followers
//!   durably fsync and ACK `>= committed_lsn`, guaranteeing RPO = 0.

use crate::engine::BankClient;
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{FastMap, Sha256, crc32c, crc32c_update};
use crate::protocol::binary::BinaryClient;
use crate::storage::wal::{
    GENESIS_HASH, MAX_RECORD_PAYLOAD_BYTES, WAL_HEADER_SIZE, WAL_MAGIC, WAL_VERSION, WalRecordType,
};
use crate::types::Lsn;
use std::collections::VecDeque;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HUB_RING_CAPACITY: usize = 8_192;
const HUB_RING_MAX_BYTES: usize = 64 * 1024 * 1024; // 64 MiB hard RAM cap

/// Fencing role of a Core Banking node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    /// Accepts client reads & writes, streams WAL frames to Followers.
    Primary { term: u64 },
    /// Read-only standby accepting replicated WAL frames from Primary.
    /// Rejects all client write commands with `ErrorCode::NotLeader`.
    Follower { term: u64 },
}

impl NodeRole {
    #[inline]
    pub const fn is_primary(self) -> bool {
        matches!(self, Self::Primary { .. })
    }

    #[inline]
    pub const fn term(self) -> u64 {
        match self {
            Self::Primary { term } | Self::Follower { term } => term,
        }
    }
}

/// Quorum durability policy for multi-instance replication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicationPolicy {
    /// Minimum number of Follower replicas that must durably fsync a commit before
    /// the Primary acknowledges success to clients (`0` = Async, `>= 1` = SyncQuorum RPO=0).
    pub min_sync_replicas: usize,
    /// Maximum wait for quorum acknowledgement before returning `QuorumTimeout`.
    pub quorum_timeout: Duration,
}

impl Default for ReplicationPolicy {
    fn default() -> Self {
        Self {
            min_sync_replicas: 0,
            quorum_timeout: Duration::from_secs(5),
        }
    }
}

struct HubState {
    is_primary: bool,
    term: u64,
    /// LSN at which this node entered the current leadership term (or recovered at startup).
    /// Any LSN `> term_start_lsn` MUST be streamed to a replica in this term before that
    /// replica's ACK can satisfy SyncQuorum (prevents diverged old-Primary ACK forgery!).
    term_start_lsn: Lsn,
    latest_lsn: Lsn,
    committed_lsn: Lsn,
    ring: VecDeque<(Lsn, Vec<u8>)>,
    ring_bytes: usize,
    /// Map `replica_id -> (term, acked_lsn)` bound strictly to the active term.
    replica_acks: FastMap<u64, (u64, Lsn)>,
    /// Map `replica_id -> (term, highest_sent_lsn)` actually streamed by this Primary in `term`.
    replica_sent_lsn: FastMap<u64, (u64, Lsn)>,
    /// Optional strict allowlist of replica IDs permitted to count toward SyncQuorum.
    allowed_replicas: Option<Vec<u64>>,
    closed: bool,
}

/// Thread-safe replication broadcast hub + quorum ACK tracker shared between
/// `CoreBankEngine`, `BankService`, and `BinaryServer`.
pub struct ReplicationHub {
    wal_dir: Option<PathBuf>,
    state: Mutex<HubState>,
    frame_cv: Condvar,
    ack_cv: Condvar,
}

impl ReplicationHub {
    pub fn new(wal_dir: Option<PathBuf>, term: u64, initial_lsn: Lsn) -> Arc<Self> {
        Arc::new(Self {
            wal_dir,
            state: Mutex::new(HubState {
                is_primary: true,
                term,
                term_start_lsn: initial_lsn,
                latest_lsn: initial_lsn,
                committed_lsn: initial_lsn,
                ring: VecDeque::with_capacity(1024),
                ring_bytes: 0,
                replica_acks: FastMap::with_capacity(16),
                replica_sent_lsn: FastMap::with_capacity(16),
                allowed_replicas: None,
                closed: false,
            }),
            frame_cv: Condvar::new(),
            ack_cv: Condvar::new(),
        })
    }

    /// Update the node's role and fencing term (called on open, promotion, demotion, and follower sync).
    /// Immediately stops WAL streaming, aborts active `wait_for_quorum` when demoted (DS-P1-02),
    /// resets `term_start_lsn` / `replica_sent_lsn`, and clears the hot ring whenever role/term
    /// changes or LSN advances past the ring head so HA failback (`A -> B -> A`) NEVER leaves
    /// stale frames or LSN holes in the ring!
    pub fn set_role(&self, role: NodeRole, current_lsn: Lsn) {
        let mut st = self.state.lock().unwrap();
        let new_primary = role.is_primary();
        let new_term = role.term();
        let ring_back = st.ring.back().map(|(l, _)| *l).unwrap_or(0);
        if new_term != st.term || new_primary != st.is_primary {
            st.term = new_term;
            st.is_primary = new_primary;
            st.replica_acks.clear();
            st.replica_sent_lsn.clear();
            st.ring.clear();
            st.ring_bytes = 0;
            if current_lsn > st.latest_lsn {
                st.latest_lsn = current_lsn;
            }
            st.term_start_lsn = st.latest_lsn;
        } else {
            if current_lsn > st.latest_lsn {
                st.latest_lsn = current_lsn;
                if st.ring.is_empty() && st.replica_sent_lsn.is_empty() {
                    st.term_start_lsn = st.latest_lsn;
                }
            }
            if current_lsn > ring_back && !st.ring.is_empty() {
                st.ring.clear();
                st.ring_bytes = 0;
            }
        }
        self.frame_cv.notify_all();
        self.ack_cv.notify_all();
    }

    /// Restrict quorum ACK accounting to an explicit allowlist of authenticated replica IDs.
    pub fn set_allowed_replicas(&self, allowed: Option<Vec<u64>>) {
        let mut st = self.state.lock().unwrap();
        st.allowed_replicas = allowed;
    }

    /// Highest LSN confirmed across the active SyncQuorum (or local head when async).
    pub fn committed_lsn(&self) -> Lsn {
        self.state.lock().unwrap().committed_lsn
    }

    /// Update the leader's fencing term (called on failover promotion).
    /// Clears stale replica ACKs from prior terms so old-term ACKs can never
    /// satisfy quorum under the new term.
    pub fn set_term(&self, new_term: u64, current_lsn: Lsn) {
        let mut st = self.state.lock().unwrap();
        let ring_back = st.ring.back().map(|(l, _)| *l).unwrap_or(0);
        if new_term != st.term {
            st.term = new_term;
            st.replica_acks.clear();
            st.replica_sent_lsn.clear();
            st.ring.clear();
            st.ring_bytes = 0;
            if current_lsn > st.latest_lsn {
                st.latest_lsn = current_lsn;
            }
            st.term_start_lsn = st.latest_lsn;
        } else {
            if current_lsn > st.latest_lsn {
                st.latest_lsn = current_lsn;
                if st.ring.is_empty() && st.replica_sent_lsn.is_empty() {
                    st.term_start_lsn = st.latest_lsn;
                }
            }
            if current_lsn > ring_back && !st.ring.is_empty() {
                st.ring.clear();
                st.ring_bytes = 0;
            }
        }
        self.frame_cv.notify_all();
        self.ack_cv.notify_all();
    }

    /// Publish newly committed raw WAL frames to all waiting Follower streams.
    pub fn publish_frames(&self, term: u64, frames: Vec<(Lsn, Vec<u8>)>) {
        if frames.is_empty() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        if term != st.term {
            st.term = term;
            st.replica_acks.clear();
            st.replica_sent_lsn.clear();
            st.ring.clear();
            st.ring_bytes = 0;
            st.term_start_lsn = st.latest_lsn;
        }
        for (lsn, raw) in frames {
            // Strictly enforce contiguous LSN invariant inside the in-memory ring:
            // if a gap ever exists (e.g. post-failback), reset the ring so lagging
            // followers cleanly fall back to verified on-disk WAL segments.
            if st
                .ring
                .back()
                .is_some_and(|(back_lsn, _)| back_lsn.checked_add(1) != Some(lsn))
            {
                st.ring.clear();
                st.ring_bytes = 0;
            }
            if lsn > st.latest_lsn {
                st.latest_lsn = lsn;
            }
            let flen = raw.len();
            while st.ring.len() >= HUB_RING_CAPACITY
                || (st.ring_bytes + flen > HUB_RING_MAX_BYTES && !st.ring.is_empty())
            {
                if let Some((_, old)) = st.ring.pop_front() {
                    st.ring_bytes = st.ring_bytes.saturating_sub(old.len());
                }
            }
            st.ring_bytes += flen;
            st.ring.push_back((lsn, raw));
        }
        self.frame_cv.notify_all();
    }

    fn record_ack_locked(st: &mut HubState, replica_id: u64, acked_lsn: Lsn) -> bool {
        if replica_id == 0 {
            return false;
        }
        if let Some(allowed) = &st.allowed_replicas
            && !allowed.contains(&replica_id)
        {
            return false;
        }
        // Strictly clamp to `st.latest_lsn` so a rogue/buggy peer sending
        // `acked_lsn = u64::MAX` can NEVER forge ACKs for future uncommitted LSNs.
        let clamped = acked_lsn.min(st.latest_lsn);
        let term = st.term;
        let prev = st
            .replica_acks
            .get(&replica_id)
            .copied()
            .filter(|(t, _)| *t == term)
            .map(|(_, l)| l)
            .unwrap_or(0);
        if clamped > prev {
            st.replica_acks.insert(replica_id, (term, clamped));
            true
        } else {
            false
        }
    }

    /// Record a Follower's durable fsync ACK and wake any `SyncQuorum` waiters.
    pub fn record_replica_ack(&self, replica_id: u64, acked_lsn: Lsn) {
        let mut st = self.state.lock().unwrap();
        if Self::record_ack_locked(&mut st, replica_id, acked_lsn) {
            self.ack_cv.notify_all();
        }
    }

    /// Long-poll for raw WAL frames strictly after `after_lsn`.
    /// Also records `replica_id`'s durable `acked_lsn` in the same round-trip!
    pub fn fetch_frames_blocking(
        &self,
        replica_id: u64,
        acked_lsn: Lsn,
        after_lsn: Lsn,
        max_frames: usize,
        max_bytes: usize,
        wait_timeout: Duration,
    ) -> BankResult<(u64, Vec<Vec<u8>>)> {
        let max_frames = max_frames.clamp(1, 512);
        let max_bytes = max_bytes.clamp(4096, 8 * 1024 * 1024);
        let deadline = Instant::now() + wait_timeout;

        let mut st = self.state.lock().unwrap();
        if !st.is_primary {
            return Err(BankError::new(
                ErrorCode::NotLeader,
                format!(
                    "node is read-only Follower (term={}); refusing to stream WAL frames",
                    st.term
                ),
            ));
        }
        // CRITICAL: Immediately reject any peer whose cursor or ACK is strictly ahead of this
        // Primary's committed LSN (diverged old Primary branch -> HashChainBroken, NO ACK!).
        if after_lsn > st.latest_lsn || acked_lsn > st.latest_lsn {
            return Err(BankError::new(
                ErrorCode::HashChainBroken,
                format!(
                    "replica {replica_id} diverged ahead of Primary term {} (peer after={after_lsn}, acked={acked_lsn}, primary latest={})",
                    st.term, st.latest_lsn
                ),
            ));
        }
        // CRITICAL: Bound SyncQuorum ACKs to LSNs <= `term_start_lsn` OR LSNs actually
        // streamed to `replica_id` in this term so a diverged old Primary at the same LSN
        // can NEVER forge a SyncQuorum ACK for new transactions committed in this term!
        let sent_lsn = st
            .replica_sent_lsn
            .get(&replica_id)
            .copied()
            .filter(|(t, _)| *t == st.term)
            .map(|(_, l)| l)
            .unwrap_or(0);
        let safe_ack = acked_lsn.min(st.term_start_lsn.max(sent_lsn));
        if Self::record_ack_locked(&mut st, replica_id, safe_ack) {
            self.ack_cv.notify_all();
        }

        loop {
            if !st.is_primary {
                return Err(BankError::new(
                    ErrorCode::NotLeader,
                    format!(
                        "node demoted to Follower (term={}) while streaming WAL frames",
                        st.term
                    ),
                ));
            }
            if st.latest_lsn > after_lsn {
                let term = st.term;
                let max_committed_lsn = st.latest_lsn;
                let wanted = after_lsn + 1;
                // Hot path: serve directly from in-memory ring ONLY when the contiguous ring
                // spans `[first_lsn..=last_lsn]` up to `st.latest_lsn` and covers `wanted`.
                if let (Some((first_lsn, _)), Some((last_lsn, _))) =
                    (st.ring.front(), st.ring.back())
                    && wanted >= *first_lsn
                    && wanted <= *last_lsn
                    && *last_lsn == st.latest_lsn
                {
                    let mut out = Vec::new();
                    let mut total_bytes = 0usize;
                    let mut last_sent: Lsn = 0;
                    for (lsn, raw) in &st.ring {
                        if *lsn < wanted {
                            continue;
                        }
                        if !out.is_empty()
                            && (out.len() >= max_frames || total_bytes + raw.len() > max_bytes)
                        {
                            break;
                        }
                        total_bytes += raw.len();
                        last_sent = *lsn;
                        out.push(raw.clone());
                    }
                    if replica_id != 0 && last_sent > 0 {
                        let prev = st
                            .replica_sent_lsn
                            .get(&replica_id)
                            .copied()
                            .filter(|(t, _)| *t == term)
                            .map(|(_, l)| l)
                            .unwrap_or(0);
                        // Only advance proven sent watermark when this batch starts contiguously
                        // at or below `term_start_lsn.max(prev)` (closes gap-bypass ACK forgery!).
                        if after_lsn <= st.term_start_lsn.max(prev) && last_sent > prev {
                            st.replica_sent_lsn.insert(replica_id, (term, last_sent));
                        }
                    }
                    return Ok((term, out));
                }

                // Cold fallback: release lock and stream verified frames from on-disk WAL segments
                drop(st);
                let frames = if let Some(dir) = &self.wal_dir {
                    read_disk_wal_frames_after(
                        dir,
                        after_lsn,
                        max_committed_lsn,
                        max_frames,
                        max_bytes,
                    )?
                } else {
                    Vec::new()
                };
                // Re-verify leadership & term after disk I/O so a concurrent demotion NEVER
                // serves orphaned WAL frames under an outdated/new term (DS-P1-02).
                let mut post = self.state.lock().unwrap();
                if !post.is_primary || post.term != term {
                    return Err(BankError::new(
                        ErrorCode::NotLeader,
                        "node role or term changed while reading WAL frames from disk",
                    ));
                }
                if replica_id != 0
                    && let Some(last_frame) = frames.last()
                    && last_frame.len() >= WAL_HEADER_SIZE
                {
                    let last_sent = u64::from_le_bytes(last_frame[8..16].try_into().unwrap());
                    let prev = post
                        .replica_sent_lsn
                        .get(&replica_id)
                        .copied()
                        .filter(|(t, _)| *t == term)
                        .map(|(_, l)| l)
                        .unwrap_or(0);
                    if after_lsn <= post.term_start_lsn.max(prev) && last_sent > prev {
                        post.replica_sent_lsn.insert(replica_id, (term, last_sent));
                    }
                }
                return Ok((term, frames));
            }

            if st.closed {
                return Ok((st.term, Vec::new()));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok((st.term, Vec::new()));
            }
            let rem = deadline - now;
            let (guard, timeout_res) = self.frame_cv.wait_timeout(st, rem).unwrap();
            st = guard;
            if !st.is_primary {
                return Err(BankError::new(
                    ErrorCode::NotLeader,
                    format!(
                        "node demoted to Follower (term={}) during WAL long-poll",
                        st.term
                    ),
                ));
            }
            if timeout_res.timed_out() && st.latest_lsn <= after_lsn {
                return Ok((st.term, Vec::new()));
            }
        }
    }

    /// Block until at least `min_sync_replicas` distinct Follower nodes have
    /// durably ACKed `>= target_lsn` in the current term (RPO = 0 SyncQuorum guarantee).
    pub fn wait_for_quorum(
        &self,
        target_lsn: Lsn,
        min_sync_replicas: usize,
        timeout: Duration,
    ) -> BankResult<()> {
        if min_sync_replicas == 0 || target_lsn == 0 {
            return Ok(());
        }
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap();
        let start_term = st.term;
        loop {
            if !st.is_primary || st.term != start_term {
                return Err(BankError::new(
                    ErrorCode::FencedTerm,
                    format!(
                        "leader lost primary status or term changed (start_term={start_term}, current_term={}, is_primary={}) while waiting for quorum at LSN {target_lsn}",
                        st.term, st.is_primary
                    ),
                ));
            }
            let acked_count = st
                .replica_acks
                .iter()
                .filter(|(_, (term, lsn))| *term == start_term && *lsn >= target_lsn)
                .count();
            if acked_count >= min_sync_replicas {
                if target_lsn > st.committed_lsn {
                    st.committed_lsn = target_lsn;
                }
                return Ok(());
            }
            if st.closed {
                return Err(BankError::new(
                    ErrorCode::EngineShuttingDown,
                    "replication hub closed while waiting for sync quorum",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(BankError::new(
                    ErrorCode::QuorumTimeout,
                    format!(
                        "quorum timeout waiting for LSN {target_lsn}: {acked_count}/{min_sync_replicas} sync replicas acked"
                    ),
                ));
            }
            let (guard, _) = self.ack_cv.wait_timeout(st, deadline - now).unwrap();
            st = guard;
        }
    }

    /// Snapshot of all connected Follower replication progress `(replica_id, acked_lsn)`
    /// for the active term.
    pub fn replica_progress(&self) -> Vec<(u64, Lsn)> {
        let st = self.state.lock().unwrap();
        let term = st.term;
        let mut out: Vec<(u64, Lsn)> = st
            .replica_acks
            .iter()
            .filter(|(_, (t, _))| *t == term)
            .map(|(&id, &(_, lsn))| (id, lsn))
            .collect();
        out.sort_unstable_by_key(|(id, _)| *id);
        out
    }

    /// Minimum ACKed LSN across active Followers (used to avoid pruning WAL segments
    /// still needed by catching-up Followers).
    pub fn min_replica_acked_lsn(&self) -> Option<Lsn> {
        let st = self.state.lock().unwrap();
        let term = st.term;
        st.replica_acks
            .iter()
            .filter(|(_, (t, _))| *t == term)
            .map(|(_, &(_, lsn))| lsn)
            .min()
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        self.frame_cv.notify_all();
        self.ack_cv.notify_all();
    }
}

fn read_disk_wal_frames_after(
    dir: &Path,
    after_lsn: Lsn,
    max_committed_lsn: Lsn,
    max_frames: usize,
    max_bytes: usize,
) -> BankResult<Vec<Vec<u8>>> {
    let mut segs: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("wal-").and_then(|r| r.strip_suffix(".log"))
            && let Ok(id) = rest.parse::<u64>()
        {
            segs.push((id, entry.path()));
        }
    }
    segs.sort_by_key(|(id, _)| *id);

    let wanted = after_lsn + 1;
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let mut expected_lsn: Option<Lsn> = Some(wanted);
    let mut prev_record_hash: Option<[u8; 32]> = if wanted == 1 {
        Some(GENESIS_HASH)
    } else {
        None
    };

    'segs: for (_, seg_path) in segs {
        let raw = fs::read(&seg_path)?;
        let mut offset = 0usize;
        while offset + WAL_HEADER_SIZE <= raw.len() {
            let hdr = &raw[offset..offset + WAL_HEADER_SIZE];
            if hdr[0..4] != WAL_MAGIC || hdr[4] != WAL_VERSION {
                break;
            }
            let lsn = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if lsn > max_committed_lsn {
                // Never serve un-fsynced/uncommitted bytes past `max_committed_lsn`.
                break 'segs;
            }
            let payload_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
            if payload_len > MAX_RECORD_PAYLOAD_BYTES {
                break;
            }
            let frame_len = WAL_HEADER_SIZE + payload_len;
            if offset + frame_len > raw.len() {
                break;
            }
            if lsn < wanted {
                if lsn.checked_add(1) == Some(wanted) {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&hdr[64..96]);
                    prev_record_hash = Some(h);
                }
            } else {
                // Strictly enforce contiguous LSNs starting at `wanted`: never silently skip
                // pruned/missing segments or concatenate non-contiguous frames!
                if Some(lsn) != expected_lsn {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!(
                            "disk WAL LSN gap while streaming: expected {:?}, got {lsn}",
                            expected_lsn
                        ),
                    ));
                }
                let _record_type = WalRecordType::from_u8(hdr[5])?;
                let stored_crc = u32::from_le_bytes(hdr[28..32].try_into().unwrap());
                let payload = &raw[offset + WAL_HEADER_SIZE..offset + frame_len];
                if crc32c_update(crc32c(&hdr[0..28]), payload) != stored_crc {
                    return Err(BankError::new(
                        ErrorCode::ChecksumMismatch,
                        format!("disk WAL CRC32C mismatch at LSN {lsn}"),
                    ));
                }
                let mut prev_hash = [0u8; 32];
                prev_hash.copy_from_slice(&hdr[32..64]);
                let mut record_hash = [0u8; 32];
                record_hash.copy_from_slice(&hdr[64..96]);
                if let Some(p_hash) = prev_record_hash
                    && prev_hash != p_hash
                {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!("disk WAL prev_hash broken at LSN {lsn}"),
                    ));
                }
                let mut h = Sha256::new();
                h.update(&prev_hash);
                h.update(&hdr[0..32]);
                h.update(payload);
                if h.finalize() != record_hash {
                    return Err(BankError::new(
                        ErrorCode::HashChainBroken,
                        format!("disk WAL SHA-256 mismatch at LSN {lsn}"),
                    ));
                }
                if !out.is_empty() && (out.len() >= max_frames || bytes + frame_len > max_bytes) {
                    return Ok(out);
                }
                bytes += frame_len;
                out.push(raw[offset..offset + frame_len].to_vec());
                prev_record_hash = Some(record_hash);
                if lsn == max_committed_lsn {
                    return Ok(out);
                }
                expected_lsn = lsn.checked_add(1);
            }
            offset += frame_len;
        }
    }
    if out.is_empty() {
        return Err(BankError::new(
            ErrorCode::HashChainBroken,
            format!(
                "disk WAL missing committed LSN {wanted}..={max_committed_lsn} (pruned or truncated)"
            ),
        ));
    }
    Ok(out)
}

// ============================================================================
// Background Follower Streaming Pull Worker (`FollowerReplicator`)
// ============================================================================

/// Thread-safe handle allowing `BinaryServer` (`WireOpcode::FollowLeader`) or
/// operators to dynamically retarget a node's [`FollowerReplicator`] to a newly
/// promoted Primary without restarting the process (R2-P1-12, D-P1-01).
#[derive(Clone)]
pub struct ReplicatorHandle {
    state: Arc<(Mutex<Option<SocketAddr>>, Condvar)>,
}

impl ReplicatorHandle {
    pub fn set_leader_addr(&self, new_leader: SocketAddr) {
        let (lock, cvar) = &*self.state;
        *lock.lock().unwrap() = Some(new_leader);
        cvar.notify_all();
    }

    pub fn clear_leader_addr(&self) {
        let (lock, cvar) = &*self.state;
        *lock.lock().unwrap() = None;
        cvar.notify_all();
    }

    pub fn leader_addr(&self) -> Option<SocketAddr> {
        let (lock, _) = &*self.state;
        *lock.lock().unwrap()
    }
}

/// Background worker running on a cluster node that streams verified raw WAL
/// frames from the current Primary's `BinaryServer` whenever this node is in
/// `NodeRole::Follower`, and sleeps dormant (zero sockets, zero polling) whenever
/// this node is `NodeRole::Primary` so a future demotion seamlessly resumes replication!
pub struct FollowerReplicator {
    stop: Arc<AtomicBool>,
    control: ReplicatorHandle,
    handle: Option<JoinHandle<()>>,
}

impl FollowerReplicator {
    pub fn start(
        replica_id: u64,
        leader_addr: SocketAddr,
        local_bank: BankClient,
        stop: Arc<AtomicBool>,
    ) -> BankResult<Self> {
        Self::start_with_auth(replica_id, leader_addr, local_bank, stop, None, None, None)
    }

    /// Start a Follower replicator with optional native TLS 1.3 / mTLS and
    /// `ANVIL_REPLICATION_TOKEN` authentication against a hardened Primary.
    pub fn start_with_auth(
        replica_id: u64,
        leader_addr: SocketAddr,
        local_bank: BankClient,
        stop: Arc<AtomicBool>,
        tls: Option<Arc<rustls::ClientConfig>>,
        server_name: Option<String>,
        auth_token: Option<String>,
    ) -> BankResult<Self> {
        Self::start_managed(
            replica_id,
            Some(leader_addr),
            local_bank,
            stop,
            tls,
            server_name,
            auth_token,
        )
    }

    /// Start a lifecycle-managed replicator (supports `initial_leader = None` on nodes
    /// starting as Primary so a subsequent `FollowLeader` demotion immediately starts
    /// streaming from the new leader without a process restart, D-P1-01).
    pub fn start_managed(
        replica_id: u64,
        initial_leader: Option<SocketAddr>,
        local_bank: BankClient,
        stop: Arc<AtomicBool>,
        tls: Option<Arc<rustls::ClientConfig>>,
        server_name: Option<String>,
        auth_token: Option<String>,
    ) -> BankResult<Self> {
        let worker_stop = Arc::clone(&stop);
        let control = ReplicatorHandle {
            state: Arc::new((Mutex::new(initial_leader), Condvar::new())),
        };
        let worker_ctl = control.clone();
        let handle = thread::Builder::new()
            .name(format!("anvil-repl-{replica_id}"))
            .spawn(move || {
                let mut conn: Option<BinaryClient> = None;
                let mut connected_addr: Option<SocketAddr> = None;

                while !worker_stop.load(Ordering::Relaxed) {
                    // Stay alive across promotions/demotions: sleep dormant while Primary
                    // and resume pulling immediately if demoted + retargeted via FollowLeader (D-P1-01)!
                    let (local_lsn, local_term) = match local_bank.metrics() {
                        Ok(m) if !m.role_is_primary => (m.last_lsn, m.term),
                        Ok(_) => {
                            conn = None;
                            connected_addr = None;
                            let (lock, cvar) = &*worker_ctl.state;
                            let guard = lock.lock().unwrap();
                            let _ = cvar.wait_timeout(guard, Duration::from_millis(50));
                            continue;
                        }
                        Err(_) => break,
                    };

                    let target_addr = {
                        let (lock, cvar) = &*worker_ctl.state;
                        let guard = lock.lock().unwrap();
                        match *guard {
                            Some(addr) => addr,
                            None => {
                                conn = None;
                                connected_addr = None;
                                let _ = cvar.wait_timeout(guard, Duration::from_millis(50));
                                continue;
                            }
                        }
                    };
                    if connected_addr != Some(target_addr) {
                        conn = None;
                    }

                    if conn.is_none() {
                        let connected = if let Some(ref tls_cfg) = tls {
                            let sni_owned;
                            let sni = match &server_name {
                                Some(s) => s.as_str(),
                                None => {
                                    sni_owned = target_addr.ip().to_string();
                                    sni_owned.as_str()
                                }
                            };
                            BinaryClient::connect_tls_with_timeout(
                                target_addr,
                                sni,
                                Arc::clone(tls_cfg),
                                Duration::from_secs(3),
                                Duration::from_secs(10),
                            )
                        } else {
                            BinaryClient::connect_with_timeout(
                                target_addr,
                                Duration::from_secs(3),
                                Duration::from_secs(10),
                            )
                        };
                        match connected {
                            Ok(mut c) => {
                                if let Some(ref tok) = auth_token {
                                    if let Err(e) = c.authenticate(tok) {
                                        eprintln!(
                                            "[anvil-repl-{replica_id}] auth failed against {target_addr}: {e}"
                                        );
                                        thread::sleep(Duration::from_millis(200));
                                        continue;
                                    }
                                }
                                connected_addr = Some(target_addr);
                                conn = Some(c);
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(25));
                                continue;
                            }
                        }
                    }

                    let client = conn.as_mut().unwrap();
                    match client.fetch_wal_frames(replica_id, local_lsn, local_lsn, 256, 50) {
                        Ok((leader_term, frames)) => {
                            if !frames.is_empty() || leader_term > local_term {
                                if let Err(err) =
                                    local_bank.apply_replicated_frames(leader_term, frames)
                                {
                                    match err.code {
                                        ErrorCode::CorruptRecord
                                        | ErrorCode::ChecksumMismatch
                                        | ErrorCode::HashChainBroken
                                        | ErrorCode::StorageIo
                                        | ErrorCode::EngineShuttingDown => {
                                            eprintln!(
                                                "[anvil-repl-{replica_id}] fatal replay error (halting follower): {err}"
                                            );
                                            break;
                                        }
                                        _ => {
                                            thread::sleep(Duration::from_millis(20));
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            conn = None;
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
            })?;

        Ok(Self {
            stop,
            control,
            handle: Some(handle),
        })
    }

    pub fn handle(&self) -> ReplicatorHandle {
        self.control.clone()
    }

    /// Dynamically retarget this Follower to stream WAL from a newly promoted Primary (R2-P1-12).
    pub fn set_leader_addr(&self, new_leader: SocketAddr) {
        self.control.set_leader_addr(new_leader);
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let (_, cvar) = &*self.control.state;
        cvar.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for FollowerReplicator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let (_, cvar) = &*self.control.state;
        cvar.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
