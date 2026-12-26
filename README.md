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
| In-Memory Batch (`batch=1000`, 100k txs) | **4,434,950 TPS** | 22.55 ms elapsed, full trial-balance reconciliation |
| In-Memory Single Transfer (50k txs) | **3,341,918 TPS** | p50 = **238 ns**, p95 = 335 ns, p99 = 611 ns |
| Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **308,268 TPS** | 50k txs in 162.20 ms; cold recovery + audit **37.40 ms** |
| Binary TCP Group-Commit (8 workers, `fdatasync`) | **35,546 TPS** | Batch p50 = **4.43 ms**, p99 = 6.15 ms |
| Beyond-RAM Cold SSTable (`max_hot=5000`, `fdatasync`) | **108,246 TPS** (write) / **401,943 RPS** (cold lookup) | **49.9x RAM reduction**, cold lookup p50 = **2 µs**, p99 = 6 µs |
| 3-Node HA SyncQuorum (**RPO=0**, `fdatasync`) | **32,620 TPS** | Quorum p50 = **6.23 ms**, p99 = 7.04 ms (SHA-256 parity) |
| 4-Shard Scale-Out (Binary TCP, `fdatasync`) | **368,513 TPS** (intra) / **198 TPS** (2PC) | 80k intra-shard txs in 217.09 ms; Group-Commit 2PC p50 = **33.37 ms**; `∑TransitGL == 0` |
| HTTP/1.1 Router Gateway (`anvil-router`, 2 shards, Cold SSTable) | **21,041 TPS** (elastic batch) / **35,461 TPS** (static hash) / **65,252 RPS** (lookup) | Elastic p50 = **15.79 ms**, static p50 = **8.03 ms** (1-fsync); HTTP 2PC = **248 TPS** (p50 = **31.19 ms**); stmt **3,273 RPS** |
| Live PostgreSQL 16 Hybrid CDC + Router RYOW (`--pg-dsn`, `PgPool`) | **36,635 TPS** (CDC) / **4,310 RPS** (RYOW stmt) / **14,756 RPS** (PG lookup) | 3,940 txs evicted (`0` SSTables); 1-RTT zero-alloc RYOW p50 = **1.42 ms**, lookup p50 = **433 µs**, 0 drift |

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
