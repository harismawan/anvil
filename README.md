# Anvil — Pure-Rust Retail Core Banking Engine

Anvil is a high-performance, integrity-first, **horizontally scalable Retail Core Banking Engine** built in pure Rust with strictly **4 direct dependencies** (`libc`, `rustls`, `rustls-pemfile`, `webpki-roots`).

## Architecture

### System Topology (Gateway, Elastic HA Shards & Hybrid PostgreSQL CDC)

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

### Cross-Shard ACID 2PC & SyncQuorum Commit Flow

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

### 2. Beyond-RAM Storage (Hybrid PostgreSQL CDC or Self-Contained Cold SSTables)
- **Mode A — Hybrid Core Banking + PostgreSQL CDC (Recommended for Production)**:
  - Run Anvil with `--retention-mode hybrid-cdc --max-hot-transfers 100000 --hot-retain 25000`: zero local SSTable compaction overhead on the hot write path.
  - **`anvil-cdc`** streams cryptographically verified WAL frames (`FetchWalFrames`, CRC32C + SHA-256 chain) into **PostgreSQL** via a **pure-Rust PostgreSQL Wire Protocol v3.0 client** supporting native **TLS 1.3 (`sslmode=require|prefer|disable`)**, mutual-auth RFC 7677 `SCRAM-SHA-256`, `standard_conforming_strings = on` enforcement, wall-clock read/write deadlines, incremental body reads, and automatic `25P02` aborted-transaction `ROLLBACK`.
  - Atomic `BEGIN; SELECT pg_advisory_xact_lock(...); WITH ins AS (INSERT INTO anvil_transfers ... ON CONFLICT DO NOTHING RETURNING ...) ... UPDATE anvil_cdc_checkpoints; COMMIT;` guarantees **strictly idempotent, exactly-once** projection across crashes and concurrent workers.
  - **WAL Pruning & Eviction Guard**: Anvil retains a rolling evicted-transfer idempotency index (persisted in **v6 snapshots**, backward-compatible with v1..v5), refuses fabricated partial statements after eviction (`EvictedDataUnavailable`), and only prunes closed WAL segments `<= min(snapshot_lsn, cdc_acked_lsn)` after full SHA-256 chain verification.
  - **RYOW Hybrid Statements (`build_hybrid_ryow_statement`)** stitch PostgreSQL (`lsn <= checkpoint`) + Anvil Hot Core (`lsn > checkpoint`) with zero gap/overlap, and **`anvil-cdc --reconcile-once`** verifies double-entry sums & SHA-256 `head_hash` cross-system at EOD.
- **Mode B — Self-Contained Immutable Cold SSTable Archive (`cold-XXXXXXXX.sst`)**:
  - For zero-external-DB appliances (`--retention-mode cold-sstable`), settled transfers spill into sorted, CRC32C + SHA-256 verified SSTables with Bloom filters (~10 bits/key, ~0.8% FP), strict monotonic sparse fence indices, RAII `.sst.tmp` cleanup, and two-phase streaming k-way compaction (>23x–130x RAM reduction, ~2–3 µs cold `pread` lookup).

### 3. Multi-Instance Scaling (HA Replication + Elastic Horizontal Sharding)
- **Axis A — High Availability & Read Scaling (Leader-Follower WAL Streaming)**:
  - Primary publishes committed raw WAL frames to a zero-contention `ReplicationHub`; Followers run a lifecycle-managed `FollowerReplicator::start_managed` pulling via long-polling `Condvar` wakeups (sub-ms lag, zero disk reads on Primary) and dynamically retargeting via `WireOpcode::FollowLeader` without process restart.
  - Followers cryptographically verify **every frame's magic/version, `WalRecordType`, CRC32C, LSN continuity, `prev_hash`, and SHA-256 hash chain** locally before `fdatasync` + deterministic replay, and persist fencing-term advancements even on idle leaders.
  - Supports **Async** and **SyncQuorum (`--min-sync-replicas N`, RPO = 0)** modes with `term_start_lsn` + contiguous `replica_sent_lsn` watermarks (blocking diverged old-Primary ACK forgery), immediate `NotLeader`/`FencedTerm` fencing on demotion, clean ring-reset on HA failback (`A -> B -> A`), and full SHA-256 contiguity validation on cold-disk WAL catch-up.
- **Axis B — Elastic Horizontal Scale-Out (Virtual-Bucket Resharding + Dedicated `anvil-router` + ACID 2PC)**:
  - **Online Elastic Resharding (`ShardStrategy::VirtualBuckets`)**: Accounts map to stable virtual buckets (`default=1024`) decoupled from shard count $N$. Dynamically add shards online (`add_shard` / `POST /v1/admin/shards`, optionally restricted by anti-SSRF `--allowed-shard-ips`) with automatic Ledger/`TRANSIT_GL`/Customer/Product bootstrapping, then run crash-safe forward-recoverable double-entry `rebalance` / `migrate_bucket` serialized per-bucket via a deadlock-free `BucketGate` and persisted in CRC32C `cluster-topo.bin` with monotonic `epoch`.
  - **Dedicated Cluster Gateway (`anvil-router`)**: Exposes a unified HTTP/1.1 + TLS 1.3/mTLS + RBAC API in front of $N$ HA shards with strict security-plane isolation (clients hold `ANVIL_API_TOKEN`; only `anvil-router` holds `ANVIL_SHARD_ADMIN_TOKEN` + mTLS certs for `TRANSIT_GL` 2PC & promotions), background 2PC/migration/`ALOC(Intent)` recovery, and **automatic Primary → Follower SyncQuorum failover** (fencing all stale Primaries and retargeting surviving replicas via `FollowLeader`).
  - **Intra-Shard Fast Path & Cross-Shard ACID 2PC**: 1-hop local commits intra-shard backed by write-ahead `ALOC(Intent)` (`coord-2pc.log` v2, backward-compatible with 57-byte v1 records) with read-only origin-shard probe across migrations; crash-safe Presumed-Abort 2PC cross-shard via protected `SYSTEM_TRANSIT` GLs, audited by `consolidated_trial_balance()` ($\sum_s \text{TRANSIT\_GL}_s \equiv 0$).

### 4. Security Hardening, Retail Banking Modules & Minimal Dependencies
- **Transport, Anti-DoS & Access Control**:
  - Native **TLS 1.3 / mTLS** (`--tls-cert`, `--tls-key`, `--tls-client-ca`) across Binary TCP, HTTP REST, Router, and PostgreSQL CDC using step-by-step `rustls` I/O with strict wall-clock `read_deadline` and `write_deadline` enforcement (zero `complete_io` loops — defeats TLS handshake Slowloris, post-handshake TLS record Slowloris, and slow-read DoS).
  - Fail-closed constant-time **RBAC Bearer Tokens** (`ANVIL_API_TOKEN`, `ANVIL_ADMIN_TOKEN`, `ANVIL_REPLICATION_TOKEN`) with strict admin-plane listener isolation (`--admin-http-addr` gating both routes and `ExecutionOrigin::System`).
  - Pre-body RBAC / admin-plane / `GET`-body rejection in `HttpServer` & `RouterServer` and pre-payload unauthenticated rejection (`<= 4 KiB`, `Ping`/`Authenticate` only) in `BinaryServer`; strict RFC 9112 / RFC 9110 `tchar` anti-smuggling HTTP parser; OS-seeded DoS-resistant `FastMap` hashing.
- **Privilege & Financial Hardening**:
  - Pre-recovery exclusive OS lock (`flock`), WAL write-failure poisoning + truncate rollback, **v6 header-authenticated snapshots** (with `aborted_pending_tombstones` and `.bin.tmp` cleanup), durable `(role, term)` consensus metadata rejecting sentinel `u64::MAX` terms, and chunked EOD batches.
  - Strict client vs system privilege separation: unprivileged clients cannot mint non-deposit/unbounded-overdraft accounts, touch `SYSTEM_TRANSIT` GLs, spoof reserved system transfer codes (including `LOAN_DISBURSEMENT`), directly debit or reverse-debit `Loan` accounts, settle/void System-originated pending holds, or reverse `SYSTEM_EXEMPT_LIMITS` / `LINKED` transfers.
- **Retail Modules**: CIF (`Customer`), Product Catalog (`Savings`, `Checking`, `TimeDeposit`, `Loan`, `InternalGl`), Interest Accrual & Capitalization (nano-unit zero-drift), Loan Amortization, Fee Engine, Cryptographic Statements, EOD & Trial Balance.
- **Direct Dependencies (`cargo tree --depth 1`)**:
  ```
  anvil v0.1.0
  ├── libc v0.2.192
  ├── rustls v0.23.49
  ├── rustls-pemfile v2.2.0
  └── webpki-roots v1.0.12
  ```

## Measured Benchmarks (`cargo run --release --bin anvil-bench`)

Measured on Linux x86_64 (release LTO, post-hardening):

| Benchmark | Throughput | Latency / Efficiency |
|---|---:|---|
| In-Memory Batch Engine (`batch=1000`) | **2,576,378 TPS** | 100k transfers in 38.81 ms (full reconciliation OK) |
| In-Memory Single Transfer | **2,553,457 TPS** | p50 = **295 ns**, p95 = 482 ns, p99 = 757 ns |
| Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **323,887 TPS** | Cold recovery 50k txs + SHA-256 audit in **33.66 ms** |
| Binary TCP Group-Commit (8 workers, `fdatasync`) | **31,944 TPS** | p50 batch = 4.64 ms (1,500 client batches coalesced) |
| Beyond-RAM Tiered Cold SSTable (`max_hot=5000`, `fdatasync`) | **111,270 TPS** | **49.9x RAM reduction**, cold lookup p50 = **2 µs**, recovery 51.37 ms |
| 3-Node HA SyncQuorum Replication (**RPO=0**, `fdatasync`) | **4,497 TPS** | Term-bound quorum ACK + Primary/Follower `fdatasync` & SHA-256 parity |
| 4-Shard Horizontal Scale-Out (Binary TCP, `fdatasync`) | **173,741 TPS** (intra) / **128 TPS** (8-worker ACID 2PC) | Consolidated Global Trial Balance: `∑TransitGL == 0` |

## Quick Start

### 1. Hybrid Core Banking (Anvil Hot Core + PostgreSQL CDC — Recommended)
```bash
# Terminal 1 — Start Anvil Hot Core in Hybrid CDC mode (zero local SSTable compaction)
anvil-server \
  --data-dir ./anvil-data \
  --retention-mode hybrid-cdc \
  --max-hot-transfers 100000 \
  --hot-retain 25000 \
  --bin-addr 127.0.0.1:7000 \
  --http-addr 127.0.0.1:8080

# Terminal 2 — Start pure-Rust PostgreSQL CDC streamer (pass DSN via env or --pg-dsn-file)
ANVIL_PG_DSN="postgres://anvil:secret@127.0.0.1:5432/anvil_core?sslmode=require" \
ANVIL_REPLICATION_TOKEN="repl-tok" \
anvil-cdc \
  --anvil-addr 127.0.0.1:7000 \
  --shard-id 0 \
  --init-schema

# Inspect PostgreSQL DDL or run Cross-System EOD Reconciliation:
anvil-cdc --print-schema
ANVIL_PG_DSN="postgres://anvil:secret@127.0.0.1:5432/anvil_core?sslmode=require" \
ANVIL_ADMIN_TOKEN="admin-tok" \
anvil-cdc --anvil-addr 127.0.0.1:7000 --reconcile-once
```

### 2. Self-Contained Single Node with Local Cold SSTables
```bash
cargo run --release --bin anvil-server -- \
  --data-dir ./anvil-data \
  --retention-mode cold-sstable \
  --max-hot-transfers 100000 \
  --bin-addr 127.0.0.1:7000 \
  --http-addr 127.0.0.1:8080
```

### 3. Multi-Instance High-Availability Cluster (Primary + 2 Followers, RPO=0 SyncQuorum)
```bash
# Terminal 1 — Primary (requires >=1 sync follower ACK per commit)
anvil-server --data-dir ./node-p --role primary --term 1 --min-sync-replicas 1 \
  --bin-addr 127.0.0.1:7001 --http-addr 127.0.0.1:8081

# Terminal 2 — Follower 1 (read-only standby streaming WAL from Primary)
anvil-server --data-dir ./node-f1 --role follower --term 1 --replica-id 11 \
  --leader-addr 127.0.0.1:7001 --bin-addr 127.0.0.1:7002 --http-addr 127.0.0.1:8082

# Terminal 3 — Follower 2
anvil-server --data-dir ./node-f2 --role follower --term 1 --replica-id 12 \
  --leader-addr 127.0.0.1:7001 --bin-addr 127.0.0.1:7003 --http-addr 127.0.0.1:8083

# Failover promotion if Primary goes down:
ANVIL_AUTH_TOKEN="admin-tok" anvil-cli --addr 127.0.0.1:7002 promote 2
```

### 4. Elastic Horizontal Multi-Shard Cluster (`anvil-router` & `anvil-cluster`)
```bash
# Start dedicated cluster router fronting 2 HA shard groups (Primary+Follower each)
# with Virtual Buckets, mTLS + RBAC isolation, anti-SSRF allowlist, auto-failover, and 2PC recovery:
ANVIL_API_TOKEN="client-tok" \
ANVIL_ADMIN_TOKEN="admin-tok" \
ANVIL_SHARD_ADMIN_TOKEN="internal-shard-admin" \
anvil-router \
  --shards 127.0.0.1:7101+127.0.0.1:7102,127.0.0.1:7201+127.0.0.1:7202 \
  --strategy virtual-buckets --virtual-buckets 1024 \
  --allowed-shard-ips 127.0.0.1 \
  --coord-dir ./router-data \
  --http-addr 127.0.0.1:8080 \
  --admin-http-addr 127.0.0.1:9090

# Scale out online (add Shard 2 + live zero-downtime rebalance) via Admin HTTP:
curl -X POST http://127.0.0.1:9090/v1/admin/shards -H "Authorization: Bearer admin-tok" \
  -d '{"replicas":["127.0.0.1:7301","127.0.0.1:7302"]}'
curl -X POST http://127.0.0.1:9090/v1/admin/rebalance -H "Authorization: Bearer admin-tok" -d '{}'

# Or operate directly via CLI (`anvil-cluster`):
ANVIL_SHARD_ADMIN_TOKEN="internal-shard-admin" \
anvil-cluster --shards 127.0.0.1:7101,127.0.0.1:7201 --strategy virtual-buckets register-ledger 1 IDR
anvil-cluster --shards 127.0.0.1:7101,127.0.0.1:7201 --strategy virtual-buckets add-shard 127.0.0.1:7301
anvil-cluster --shards 127.0.0.1:7101,127.0.0.1:7201 --strategy virtual-buckets rebalance
anvil-cluster --shards 127.0.0.1:7101,127.0.0.1:7201 --strategy virtual-buckets trial-balance
```

### 5. HTTP/1.1 REST API Endpoints
- **Single-Node (`anvil-server`)**:
  - Public: `GET /health`
  - Client: `GET /metrics`, `GET /v1/ledgers`, `POST /v1/customers`, `GET /v1/customers/{id}`, `GET /v1/products`, `GET /v1/products/{id}`, `POST /v1/accounts`, `GET /v1/accounts/{id}`, `GET /v1/accounts/{id}/statement`, `POST /v1/transfers`, `GET /v1/transfers/{id}`, `POST /v1/loans/repay`, `POST /v1/loans/schedule`, `GET /v1/trial-balance`
  - Admin (`--admin-http-addr` when separated): `POST /v1/ledgers`, `PATCH /v1/customers/{id}`, `POST /v1/products`, `PATCH /v1/accounts/{id}`, `POST /v1/loans/disburse`, `POST /v1/eod`, `POST /v1/snapshots`, `GET /v1/integrity`, `POST /v1/admin/{spill,compact,prune-wal,cdc-ack,promote}`, `GET /v1/cluster/replicas`
- **Cluster Gateway (`anvil-router`)**:
  - Public: `GET /health`
  - Client: `POST /v1/customers`, `POST /v1/accounts`, `GET /v1/accounts/{id}`, `POST /v1/transfers`, `GET /v1/trial-balance`
  - Admin (`--admin-http-addr` when separated): `GET /v1/cluster/topology`, `POST /v1/ledgers`, `POST /v1/products`, `POST /v1/admin/{shards,rebalance,migrate-bucket,failover,recover-2pc}`

## Verification & Test Suite
```bash
# Run all 66 unit, integration, crash-recovery, tiered-storage, sharding, CDC & security regression tests:
RUSTFLAGS="-D warnings" cargo test

# Build all 6 optimized release binaries (anvil-server, anvil-router, anvil-cdc, anvil-cluster, anvil-cli, anvil-bench):
RUSTFLAGS="-D warnings" cargo build --release --bins
```
