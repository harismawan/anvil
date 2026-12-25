# Anvil

**Anvil** is a high-performance, integrity-first, horizontally scalable **Retail Core Banking Engine** written in pure Rust.

## Highlights

- **Exact Financial Accounting**: Strict double-entry ledger ($\sum \text{Debits} = \sum \text{Credits}$, $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$), zero floating-point arithmetic (`U256`/`I256` fixed-point with Banker's Rounding), multi-currency isolation, two-phase holds, atomic multi-leg `LINKED` chains, and immutable reversals.
- **Retail Banking Primitives**: CIF (`Customer`), Product Catalog (`Savings`, `Checking`, `TimeDeposit`, `Loan`, `InternalGl`), nano-unit daily interest accrual & capitalization, declining-balance loan amortization, fee schedules, cryptographic statements, and EOD trial balance.
- **Beyond-RAM Durability**: Tamper-evident segmented WAL (CRC32C + SHA-256 hash chain + `fdatasync`), Snapshot v6, plus two retention modes — **Hybrid PostgreSQL CDC** (`anvil-cdc`) or self-contained **Cold SSTables** (`cold-*.sst`).
- **Elastic HA Scale-Out**: Leader-Follower **SyncQuorum (RPO=0)** WAL streaming, dynamic `FollowLeader` failover, **Virtual-Bucket** online resharding, dedicated **Cluster Gateway (`anvil-router`)**, and crash-safe cross-shard **ACID 2PC**.
- **Production Hardening**: Native TLS 1.3 / mTLS, fail-closed constant-time RBAC, isolated admin plane, anti-Slowloris wall-clock read/write deadlines, and strict client-vs-system privilege separation.

## Quick Start

```bash
# Run a single durable node (Binary TCP :7000, HTTP/1.1 :8080)
cargo run --release --bin anvil-server -- --data-dir ./anvil-data

# Run the full test suite
RUSTFLAGS="-D warnings" cargo test

# Build all release binaries
RUSTFLAGS="-D warnings" cargo build --release --bins
```

## Documentation

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — System topology & 2PC/SyncQuorum diagrams, accounting invariants, storage modes, HA & elastic sharding design, and measured benchmarks.
- **[USAGE.md](USAGE.md)** — Deployment guides (Hybrid CDC, Cold SSTable, HA SyncQuorum, Multi-Shard Router), CLI binaries, environment variables, and full HTTP/1.1 REST API reference.
- **[SECURITY.md](SECURITY.md)** — Threat model, TLS 1.3/mTLS & anti-Slowloris hardening, RBAC & admin-plane isolation, and ledger/storage/consensus integrity controls.
