# Anvil

**Anvil** is a high-performance, integrity-first, horizontally scalable **Retail Core Banking Engine** written in pure Rust.

## Highlights

- **Exact Financial Accounting**: Strict double-entry ledger ($\sum \text{Debits} = \sum \text{Credits}$, $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$), zero floating-point arithmetic (`U256`/`I256` fixed-point with Banker's Rounding), multi-currency isolation, two-phase holds, atomic multi-leg `LINKED` chains, and immutable reversals.
- **Retail Banking Primitives**: CIF (`Customer`), Product Catalog (`Savings`, `Checking`, `TimeDeposit`, `Loan`, `InternalGl`), nano-unit daily interest accrual & capitalization, declining-balance loan amortization, fee schedules, cryptographic statements, and EOD trial balance.
- **Beyond-RAM Durability**: Tamper-evident segmented WAL (CRC32C + SHA-256 hash chain + `fdatasync`), Snapshot v6, plus two retention modes — **Hybrid PostgreSQL CDC** (`anvil-cdc`) or self-contained **Cold SSTables** (`cold-*.sst`).
- **Elastic HA Scale-Out**: Leader-Follower **SyncQuorum (RPO=0)** WAL streaming, dynamic `FollowLeader` failover, **Virtual-Bucket** online resharding, dedicated **Cluster Gateway (`anvil-router`)**, and crash-safe cross-shard **ACID 2PC**.
- **Production Hardening**: 100% safe Rust (`unsafe_code = "forbid"`), native Post-Quantum TLS 1.3 (`X25519MLKEM768`) / mTLS, fail-closed constant-time RBAC, isolated admin plane, unified fail-closed `anvil.toml` configuration (zero inline plaintext secrets), and strict client-vs-system privilege separation.

## Architecture

```mermaid
flowchart LR
    Clients["Clients & Ops (HTTP/1.1 + PQ TLS 1.3 + RBAC)"] --> Router["anvil-router (Virtual-Bucket / Static Router + ACID 2PC)"]
    Router -->|"Binary TCP + mTLS"| S0P["Shard 0..N Primary (CoreBankEngine + WAL fdatasync)"]
    S0P -->|"SyncQuorum RPO=0"| S0F["Standby Followers (Verified WAL + Auto-Failover)"]
    S0P -->|"WAL Stream"| CDC["anvil-cdc (Pipelined Pure-Rust PG Wire v3)"]
    CDC -->|"Idempotent CTEs"| PG["PostgreSQL (History, EOD Reconcile & RYOW)"]
    Router -.->|"1-RTT RYOW Pool"| PG
```

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for full topology, cross-shard ACID 2PC sequence diagrams, and storage/consensus internals.

## Performance at a Glance

Measured on Linux 6.12 x86_64 (Intel Core i5-13400, 8 cores, `rustc 1.100.1`, release fat-LTO) via `anvil-bench`:

| Production Workload | Throughput | Latency / Notes |
|---|---:|---|
| Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **308,268 TPS** | Cold recovery + SHA-256 audit **37.40 ms** |
| 3-Node HA SyncQuorum (**RPO=0**, `fdatasync`) | **32,620 TPS** | Quorum p50 = **6.23 ms**, p99 = 7.04 ms |
| HTTP/1.1 Router Gateway (`anvil-router`, 2 shards) | **35,461 TPS** (static) / **21,041 TPS** (elastic) | Static p50 = **8.03 ms**, elastic p50 = **15.79 ms**; lookup **65,252 RPS** |
| Live PostgreSQL 16 Hybrid CDC + Router RYOW | **36,635 TPS** (CDC) / **4,310 RPS** (RYOW stmt) | 1-RTT RYOW p50 = **1.42 ms**, PG lookup **14,756 RPS** (433 µs), 0 drift |

See **[BENCHMARKS.md](BENCHMARKS.md)** for all 9 benchmark scenarios (including in-memory, Cold SSTables, 4-shard 2PC, sharding trade-offs, and reproduction commands).

## Quick Start

```bash
# Run a single durable node using a ready-to-use TOML config
cargo run --release --bin anvil-server -- --config deploy/config/single-node-cold-sstable.toml

# Run the full unit, security, failover, 2PC, CDC & config test suite
cargo test

# Run the performance benchmark suite
cargo run --release --bin anvil-bench

# Build all optimized release binaries
cargo build --release --bins
```

## Documentation

- **[API.md](API.md)** & **[docs/openapi.yaml](docs/openapi.yaml)** — Complete HTTP/1.1 REST API reference (OpenAPI 3.1), error codes, RBAC scopes, and Binary TCP wire opcodes.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — System topology & 2PC/SyncQuorum diagrams, accounting invariants, storage modes, and HA & elastic sharding design.
- **[BENCHMARKS.md](BENCHMARKS.md)** — Full 9-scenario benchmark matrix, `virtual-buckets` vs `hash` trade-offs, and reproduction / PGO instructions.
- **[USAGE.md](USAGE.md)** — Unified `anvil.toml` configuration (`deploy/config/anvil.recommended.toml` & per-mode templates), CLI guides, Docker Compose, and Kubernetes (`Axle` Ingress).
- **[SECURITY.md](SECURITY.md)** — Threat model, Post-Quantum TLS 1.3/mTLS & anti-Slowloris hardening, RBAC & admin-plane isolation, and ledger/storage/consensus integrity controls.
