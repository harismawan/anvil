# Anvil Architecture

## System Topology

```mermaid
flowchart TB
    subgraph External["External Plane"]
        Clients["Client Apps (HTTP/1.1 + TLS 1.3 + ANVIL_API_TOKEN)"]
        Ops["Operators & Admin (Isolated --admin-http-addr + ANVIL_ADMIN_TOKEN)"]
    end

    subgraph Router["Dedicated Cluster Gateway (anvil-router)"]
        HttpEdge["Hardened HTTP/1.1 Edge (Pre-Body RBAC, RFC 9110 tchar, Read/Write Deadlines)"]
        BucketRouter["Virtual-Bucket Router (1024 Buckets, BucketGate, cluster-topo.bin)"]
        Coord2PC["ACID 2PC & Local Intent Coordinator (coord-2pc.log: A2PC / ALOC v2)"]
        FailoverMon["Health Monitor & Recovery Sweeper (Auto-Failover, FollowLeader, Anti-SSRF Allowlist)"]
    end

    subgraph Shard0["HA Shard Group 0 (Binary TCP + mTLS + ANVIL_SHARD_ADMIN_TOKEN)"]
        subgraph S0P["Shard 0 Primary (anvil-server)"]
            S0Svc["BankService Group-Commit Coalescer"]
            S0Eng["Single-Threaded CoreBankEngine (Double-Entry, 256-bit Math, Holds, Loans, EOD)"]
            S0Wal["Segmented WAL (CRC32C + SHA-256 Chain + fdatasync + flock)"]
            S0Tier["Tiered Storage (Snapshot v6 + Cold SSTables OR Hybrid CDC Eviction)"]
            S0Hub["ReplicationHub (SyncQuorum RPO=0, term_start_lsn & replica_sent_lsn)"]
        end
        S0F["Shard 0 Standby Followers (FollowerReplicator::start_managed, Read Replicas)"]
    end

    subgraph ShardN["HA Shard Group 1..N (Elastic Scale-Out via add_shard / rebalance)"]
        S1P["Shard N Primary (anvil-server + CoreBankEngine + WAL + ReplicationHub)"]
        S1F["Shard N Standby Followers (Dynamic FollowLeader Retargeting)"]
    end

    subgraph CDC["Analytical & Long-Term Storage Plane"]
        CdcWorker["anvil-cdc Streamer (FetchWalFrames + Pure-Rust PG Wire v3 + TLS 1.3 + SCRAM-SHA-256)"]
        PG["PostgreSQL (Idempotent pg_advisory_xact_lock CTEs, RYOW Statements, EOD Reconcile)"]
    end

    Clients --> HttpEdge
    Ops --> HttpEdge
    HttpEdge --> BucketRouter
    BucketRouter -->|"Intra-Shard Fast Path (1-Hop + ALOC Intent)"| S0Svc
    BucketRouter -->|"Cross-Shard Transfer"| Coord2PC
    Coord2PC -->|"Phase 1/2 via SYSTEM_TRANSIT GL"| S0Svc
    Coord2PC -->|"Phase 1/2 via SYSTEM_TRANSIT GL"| S1P
    FailoverMon -.->|"Probe, Fence Stale Primary, Promote & FollowLeader"| S0P
    FailoverMon -.->|"Probe, Fence Stale Primary, Promote & FollowLeader"| S0F
    FailoverMon -.->|"Online Bucket Migration"| S1P

    S0Svc --> S0Eng
    S0Eng --> S0Wal
    S0Eng --> S0Tier
    S0Wal --> S0Hub
    S0Hub -->|"Verified WAL Frames + Quorum ACK"| S0F
    S1P -->|"Verified WAL Frames + Quorum ACK"| S1F

    S0Hub -->|"FetchWalFrames (ANVIL_REPLICATION_TOKEN)"| CdcWorker
    S1P -->|"FetchWalFrames"| CdcWorker
    CdcWorker -->|"Atomic Tx + Checkpoints"| PG
    CdcWorker -.->|"AckCdcLsn (Unlocks Safe Eviction & WAL Pruning)"| S0Svc
```

## Cross-Shard ACID 2PC & SyncQuorum Commit Flow

```mermaid
sequenceDiagram
    participant Client as Client App
    participant Router as anvil-router (Coord2PC)
    participant S0 as Shard 0 Primary (Debit)
    participant S0F as Shard 0 Follower
    participant S1 as Shard 1 Primary (Credit)
    participant S1F as Shard 1 Follower

    Client->>Router: POST /v1/transfers (Acct A -> Acct B)
    Router->>Router: Acquire BucketGate (shared) & fsync A2PC Preparing to coord-2pc.log
    par Phase 1 Prepare (ClientCrossShard: enforces KYC & limits)
        Router->>S0: PENDING (Acct A -> SYSTEM_TRANSIT)
        S0->>S0F: Stream WAL frame (CRC32C + SHA-256)
        S0F-->>S0: Durable fdatasync ACK (SyncQuorum RPO=0)
        S0-->>Router: Committed (Pending)
    and
        Router->>S1: PENDING (SYSTEM_TRANSIT -> Acct B)
        S1->>S1F: Stream WAL frame (CRC32C + SHA-256)
        S1F-->>S1: Durable fdatasync ACK (SyncQuorum RPO=0)
        S1-->>Router: Committed (Pending)
    end

    alt Both Phase 1 Prepares Succeeded
        Router->>Router: fsync A2PC Committing to coord-2pc.log
        par Phase 2 Commit (System origin)
            Router->>S0: POST_PENDING (settles debit leg)
            S0-->>Router: Committed
        and
            Router->>S1: POST_PENDING (settles credit leg)
            S1-->>Router: Committed
        end
        Router->>Router: Append A2PC Committed
        Router-->>Client: 201 Created (CrossShardCommitted, Sum TransitGL == 0)
    else Either Prepare Failed or Timed Out
        Router->>Router: fsync A2PC Aborting to coord-2pc.log
        par Phase 2 Presumed Abort (records durable abort tombstones if leg missing)
            Router->>S0: VOID_PENDING
            S0-->>Router: Voided / Tombstoned
        and
            Router->>S1: VOID_PENDING
            S1-->>Router: Voided / Tombstoned
        end
        Router->>Router: Append A2PC Aborted
        Router-->>Client: 422 / 409 (CrossShardAborted, zero partial debit/credit)
    end
```

## Core Architectural Pillars

### 1. Financial & Mathematical Integrity
- **Zero Floating-Point Arithmetic**: All balances (`u128`/`i128` minor units, bounded by `MAX_SAFE_ACCOUNT_BALANCE`), interest rates (`RatePpm`), fees (`RateBps`), trial balances (`I256`), and declining-balance loan amortization schedules use exact **256-bit fixed-point integer math (`U256`/`I256`)** with **Banker's Rounding (Round Half to Even)** and checked overflow protection.
- **Strict Double-Entry Accounting**: Balances are immutable except via balanced debit/credit legs enforcing:
  - $\sum \text{Debits}_{\text{posted}} = \sum \text{Credits}_{\text{posted}}$
  - $\sum \text{Debits}_{\text{pending}} = \sum \text{Credits}_{\text{pending}}$
  - $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$ (GAAP accounting equation)
- **Multi-Currency Isolation**: Every `LedgerId` is bound to one ISO-4217 `Currency`; cross-ledger transfers are rejected.
- **Two-Phase Holds (`PENDING` / `POST_PENDING` / `VOID_PENDING`)**: Uncleared pending credits cannot be spent; partial settlement automatically releases excess holds and refunds unused daily KYC debit usage; timed-out holds expire cleanly at EOD; durable 2PC abort tombstones (`RecordAbortPendingTombstone` WAL + Snapshot v6 + same-batch/same-wave tombstone guard) prevent late-arriving zombie holds.
- **Linked Atomic Multi-Leg Transfers (`LINKED` / `LINKED_MEMBER`)**: All-or-nothing chains (Principal + Product Fee, Loan Principal + Interest repayment, FX multi-leg) with $O(k)$ undo-log rollback on any leg failure, duplicate-ID detection inside chains, all-or-nothing idempotency, and standalone client reversal protection across every leg (including tail legs).
- **Immutable Reversals & Strict Idempotency**: Works transparently across Hot RAM, Cold SSTables, and Hybrid CDC evicted indexes (`IdempotentExists` vs `IdempotencyConflict`), with creation-time WAL serialization ensuring exact live/WAL-replay/PostgreSQL-CDC parity even for same-batch `[PENDING, POST/VOID_PENDING]` or `[Posted, REVERSAL]`.
- **Retail Banking Modules**: CIF (`Customer`), Product Catalog (`Savings`, `Checking`, `TimeDeposit`, `Loan`, `InternalGl`), Interest Accrual & Capitalization (nano-unit zero-drift), Loan Amortization, Fee Engine, Cryptographic Statements, EOD & Trial Balance.

### 2. Beyond-RAM Storage

Anvil supports two beyond-RAM storage strategies selectable at startup via `--retention-mode`:

- **Mode A — Hybrid Core Banking + PostgreSQL CDC (Recommended for Production)**:
  - Run Anvil with `--retention-mode hybrid-cdc --max-hot-transfers 100000 --hot-retain 25000`: zero local SSTable compaction overhead on the hot write path.
  - **`anvil-cdc`** runs a **2-stage pipelined `CdcWorker`** (Stage 1 WAL fetch + CRC32C/SHA-256 chain verification overlapped with Stage 2 coalesced PostgreSQL projection up to 2,000 records/tx, sending `AckCdcLsn` strictly post-commit) over a **64 KiB buffered pure-Rust PostgreSQL Wire Protocol v3.0 client** supporting native **TLS 1.3 (`sslmode=require|prefer|disable`)**, mutual-auth RFC 7677 `SCRAM-SHA-256`, `standard_conforming_strings = on` enforcement, wall-clock read/write deadlines, incremental body reads, and automatic `25P02` aborted-transaction `ROLLBACK`.
  - Atomic `BEGIN; SELECT pg_advisory_xact_lock(...); WITH ins AS (INSERT INTO anvil_transfers ... ON CONFLICT DO NOTHING RETURNING ...) ... UPDATE anvil_cdc_checkpoints; COMMIT;` with Set-Based multi-row batching (up to 2,000 rows/CTE) and streamlined 4-index `anvil_transfers` DDL guarantees **strictly idempotent, exactly-once** projection across crashes and concurrent workers.
  - **WAL Pruning & Eviction Guard**: Anvil retains a rolling evicted-transfer idempotency index (persisted in **v6 snapshots**, backward-compatible with v1..v5), refuses fabricated partial statements after eviction (`EvictedDataUnavailable`), and only prunes closed WAL segments `<= min(snapshot_lsn, cdc_acked_lsn)` after full SHA-256 chain verification.
  - **RYOW Hybrid Statements (`build_hybrid_ryow_statement`)** execute a **1-RTT atomic MVCC snapshot query** via session-cached `PREPARE`/`EXECUTE` with zero-allocation `DataRow` slice decoding (`PgPool` with async startup warm-up, configurable `--pg-pool-size`, and automatic PgBouncer `SQLSTATE 26000` fallback), stitching PostgreSQL (`lsn <= checkpoint`) + Anvil Hot Core (`lsn > checkpoint`, skipping hot-tail fetches whenever `ckpt >= last_lsn`) with zero gap/overlap, and **`anvil-cdc --reconcile-once`** verifies double-entry sums & SHA-256 `head_hash` cross-system at EOD.
- **Mode B — Self-Contained Immutable Cold SSTable Archive (`cold-XXXXXXXX.sst`)**:
  - For zero-external-DB appliances (`--retention-mode cold-sstable`), settled transfers spill into sorted, CRC32C + SHA-256 verified SSTables with Bloom filters (~10 bits/key, ~0.8% FP), strict monotonic sparse fence indices, RAII `.sst.tmp` cleanup, and two-phase streaming k-way compaction (>23x–130x RAM reduction, ~2–3 µs cold `pread` lookup).

### 3. Multi-Instance Scaling

- **Axis A — High Availability & Read Scaling (Leader-Follower WAL Streaming)**:
  - Primary publishes committed raw WAL frames to a zero-contention `ReplicationHub`; Followers run a lifecycle-managed `FollowerReplicator::start_managed` pulling via long-polling `Condvar` wakeups (sub-ms lag, zero disk reads on Primary) and dynamically retargeting via `WireOpcode::FollowLeader` without process restart.
  - Followers cryptographically verify **every frame's magic/version, `WalRecordType`, CRC32C, LSN continuity, `prev_hash`, and SHA-256 hash chain** locally before `fdatasync` + deterministic replay, and persist fencing-term advancements even on idle leaders.
  - Supports **Async** and **SyncQuorum (`--min-sync-replicas N`, RPO = 0)** modes with `term_start_lsn` + contiguous `replica_sent_lsn` watermarks (blocking diverged old-Primary ACK forgery), immediate `NotLeader`/`FencedTerm` fencing on demotion, clean ring-reset on HA failback (`A -> B -> A`), and full SHA-256 contiguity validation on cold-disk WAL catch-up.
- **Axis B — Elastic Horizontal Scale-Out (Virtual-Bucket Resharding + Dedicated `anvil-router` + ACID 2PC)**:
  - **Online Elastic Resharding (`ShardStrategy::VirtualBuckets`)**: Accounts map to stable virtual buckets (`default=1024`) decoupled from shard count $N$. Dynamically add shards online (`add_shard` / `POST /v1/admin/shards`, optionally restricted by anti-SSRF `--allowed-shard-ips`) with automatic Ledger/`TRANSIT_GL`/Customer/Product bootstrapping, then run crash-safe forward-recoverable double-entry `rebalance` / `migrate_bucket` serialized per-bucket via a deadlock-free `BucketGate` and persisted in CRC32C `cluster-topo.bin` with monotonic `epoch`.
  - **Dedicated Cluster Gateway (`anvil-router`)**: Exposes a unified HTTP/1.1 + TLS 1.3/mTLS + RBAC API (with zero-AST streaming `POST /v1/transfers` JSON parsing and coalesced `<= 16 KiB` single-write framing) in front of $N$ HA shards with strict security-plane isolation, background 2PC/migration/`ALOC(Intent)` recovery, and **automatic Primary → Follower SyncQuorum failover** (fencing all stale Primaries and retargeting surviving replicas via `FollowLeader`).
  - **Intra-Shard Fast Path & Cross-Shard ACID 2PC**: 1-hop local commits intra-shard backed by batch-lock coalesced, Leader-Follower **Group-Commit `CoordinatorLog`** write-ahead `ALOC(Intent)` (`coord-2pc.log` v2, backward-compatible with 57-byte v1 records, coalescing concurrent `fdatasync` calls across HTTP/2PC workers, automatically bypassed under static `--strategy hash|modulo`) with read-only origin-shard probe across migrations; crash-safe Presumed-Abort 2PC cross-shard via protected `SYSTEM_TRANSIT` GLs, audited by `consolidated_trial_balance()` ($\sum_s \text{TRANSIT\_GL}_s \equiv 0$).

## Measured Benchmarks

Measured on Linux 6.12 x86_64 (Intel Core i5-13400, 8 cores, `rustc 1.100.1`, release fat-LTO, `unsafe_code = "forbid"`) via `cargo run --release --bin anvil-bench`:

| Benchmark | Throughput | Latency / Efficiency |
|---|---:|---|
| In-Memory Batch Engine (`batch=1000`, 100k txs) | **4,434,950 TPS** | 100k transfers in **22.55 ms** (full reconciliation OK) |
| In-Memory Single Transfer (50k txs) | **3,341,918 TPS** | p50 = **238 ns**, p95 = 335 ns, p99 = 611 ns, p99.9 = 4.21 µs |
| Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **308,268 TPS** | 50k txs in 162.20 ms; cold recovery + SHA-256 audit in **37.40 ms** |
| Binary TCP Group-Commit (8 workers, `fdatasync`) | **35,546 TPS** | p50 batch = **4.43 ms**, p95 = 4.80 ms, p99 = 6.15 ms (1,500 batches merged) |
| Beyond-RAM Tiered Cold SSTable (`max_hot=5000`, `fdatasync`) | **108,246 TPS** (write) / **401,943 RPS** (cold lookup) | **49.9x RAM reduction** (136 KB vs ~6,796 KB), cold lookup p50 = **2 µs**, p99 = 6 µs, recovery **52.08 ms** |
| 3-Node HA SyncQuorum Replication (**RPO=0**, `fdatasync`) | **32,620 TPS** | Quorum p50 = **6.23 ms**, p95 = 6.95 ms, p99 = 7.04 ms (Primary/Follower `fdatasync` + SHA-256 parity) |
| 4-Shard Horizontal Scale-Out (Binary TCP, `fdatasync`) | **368,513 TPS** (intra) / **198 TPS** (8-worker ACID 2PC) | 80k intra-shard txs in 217.09 ms; Group-Commit 2PC p50 = **33.37 ms**; `∑TransitGL == 0` |
| End-to-End HTTP/1.1 Router Gateway (`anvil-router`, 2 shards, Cold SSTable, 8 workers) | **21,041 TPS** (elastic batch=50) / **35,461 TPS** (static hash) / **248 TPS** (2PC) / **3,273 RPS** (cold stmt) / **65,252 RPS** (cold lookup) | Elastic p50 = **15.79 ms**, Static p50 = **8.03 ms** (1-fsync); HTTP 2PC p50 = **31.19 ms** (p99 = 43.12 ms); Cold Stmt p50 = **2.49 ms**; Cold Lookup p50 = **88 µs** |
| Live PostgreSQL 16 Hybrid CDC + Router RYOW (`--pg-dsn`, `scram-sha-256`, `PgPool`, 2 shards, 8 workers) | **36,635 TPS** (Set-Based Pipelined CDC) / **4,310 RPS** (1-RTT Zero-Alloc RYOW stmt) / **14,756 RPS** (Prepared PG lookup) | 3,940 txs evicted (`0` Cold SSTables); RYOW Stmt p50 = **1.42 ms** (p99 = 3.93 ms); PG Lookup p50 = **433 µs** (p99 = 4.04 ms); EOD reconcile **0 drift** |
