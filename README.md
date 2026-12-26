# Anvil

**Anvil** is a high-performance, integrity-first, horizontally scalable **Retail Core Banking Engine** written in pure Rust.

## Highlights

- **Exact Financial Accounting**: Strict double-entry ledger ($\sum \text{Debits} = \sum \text{Credits}$, $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$), zero floating-point arithmetic (`U256`/`I256` fixed-point with Banker's Rounding), multi-currency isolation, two-phase holds, atomic multi-leg `LINKED` chains, and immutable reversals.
- **Retail Banking Primitives**: CIF (`Customer`), Product Catalog (`Savings`, `Checking`, `TimeDeposit`, `Loan`, `InternalGl`), nano-unit daily interest accrual & capitalization, declining-balance loan amortization, fee schedules, cryptographic statements, and EOD trial balance.
- **Beyond-RAM Durability**: Tamper-evident segmented WAL (CRC32C + SHA-256 hash chain + `fdatasync`), Snapshot v6, plus two retention modes — **Hybrid PostgreSQL CDC** (`anvil-cdc`) or self-contained **Cold SSTables** (`cold-*.sst`).
- **Elastic HA Scale-Out**: Leader-Follower **SyncQuorum (RPO=0)** WAL streaming, dynamic `FollowLeader` failover, **Virtual-Bucket** online resharding, dedicated **Cluster Gateway (`anvil-router`)**, and crash-safe cross-shard **ACID 2PC**.
- **Production Hardening**: 100% safe Rust (`unsafe_code = "forbid"`), native Post-Quantum TLS 1.3 (`X25519MLKEM768`) / mTLS, fail-closed constant-time RBAC, isolated admin plane, anti-Slowloris wall-clock read/write deadlines, and strict client-vs-system privilege separation.

## Performance

Measured on Linux 6.12 x86_64 (Intel Core i5-13400, 8 cores, `rustc 1.100.1`, release fat-LTO) via `cargo run --release --bin anvil-bench`:

| Workload | Throughput | Latency / Notes |
|---|---:|---|
| In-Memory Batch (`batch=1000`, 100k txs) | **4,929,195 TPS** | 20.29 ms elapsed, full trial-balance reconciliation |
| In-Memory Single Transfer (50k txs) | **3,143,049 TPS** | p50 = **250 ns**, p95 = 379 ns, p99 = 663 ns |
| Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **217,290 TPS** | 50k txs in 230.11 ms; cold recovery + audit **38.20 ms** |
| Binary TCP Group-Commit (8 workers, `fdatasync`) | **35,692 TPS** | Batch p50 = **4.40 ms**, p99 = 7.63 ms |
| Beyond-RAM Cold SSTable (`max_hot=5000`, `fdatasync`) | **112,098 TPS** (write) / **384,236 RPS** (cold lookup) | **49.9x RAM reduction**, cold lookup p50 = **2 µs**, p99 = 6 µs |
| 3-Node HA SyncQuorum (**RPO=0**, `fdatasync`) | **32,290 TPS** | Quorum p50 = **6.28 ms**, p99 = 7.60 ms (SHA-256 parity) |
| 4-Shard Scale-Out (Binary TCP, `fdatasync`) | **365,698 TPS** (intra) / **129 TPS** (2PC) | 80k intra-shard txs in 218.76 ms; `∑TransitGL == 0` |
| HTTP/1.1 Router Gateway (`anvil-router`, 2 shards, Cold SSTable) | **8,100 TPS** (batch) / **4,075 RPS** (stmt) / **51,939 RPS** (lookup) | HTTP 2PC = **116 TPS**; cold stmt p50 = **1.72 ms**, lookup p50 = **76 µs** |
| Live PostgreSQL 16 Hybrid CDC + Router RYOW (`--pg-dsn`, `PgPool`) | **32,847 TPS** (CDC) / **2,371 RPS** (RYOW stmt) / **11,392 RPS** (PG lookup) | 3,940 txs evicted (`0` SSTables); RYOW stmt p50 = **2.84 ms**, lookup p50 = **585 µs**, 0 drift |

## Quick Start

```bash
# Run a single durable node (Binary TCP :7000, HTTP/1.1 :8080)
cargo run --release --bin anvil-server -- --data-dir ./anvil-data

# Run the full test suite
cargo test

# Run the performance benchmark suite
cargo run --release --bin anvil-bench

# Build all release binaries
cargo build --release --bins
```

## Documentation

- **[API.md](API.md)** & **[docs/openapi.yaml](docs/openapi.yaml)** — Complete HTTP/1.1 REST API reference (OpenAPI 3.1), error codes, RBAC scopes, and Binary TCP wire opcodes.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — System topology & 2PC/SyncQuorum diagrams, accounting invariants, storage modes, HA & elastic sharding design, and measured benchmarks.
- **[USAGE.md](USAGE.md)** — Deployment guides (Hybrid CDC, Cold SSTable, HA SyncQuorum, Multi-Shard Router, Docker & Kubernetes), CLI binaries, and environment variables.
- **[SECURITY.md](SECURITY.md)** — Threat model, Post-Quantum TLS 1.3/mTLS & anti-Slowloris hardening, RBAC & admin-plane isolation, and ledger/storage/consensus integrity controls.
