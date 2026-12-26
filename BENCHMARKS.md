# Anvil Benchmarks

All results below were measured on **Linux 6.12 x86_64** (Intel Core i5-13400, 8 cores, `rustc 1.100.1`, `--release` fat-LTO, `unsafe_code = "forbid"`).

## Summary Matrix

| # | Workload | Throughput | Latency / Efficiency |
|---:|---|---:|---|
| 1 | In-Memory Batch Engine (`batch=1000`, 100k txs) | **4,434,950 TPS** | 100k transfers in **22.55 ms** (full trial-balance reconciliation OK) |
| 2 | In-Memory Single Transfer (50k txs) | **3,341,918 TPS** | p50 = **238 ns**, p95 = 335 ns, p99 = 611 ns, p99.9 = 4.21 µs |
| 3 | Durable WAL Batch (`fdatasync`, CRC32C + SHA-256) | **308,268 TPS** | 50k txs in 162.20 ms; cold recovery + SHA-256 audit in **37.40 ms** |
| 4 | Binary TCP Group-Commit (8 workers, `fdatasync`) | **35,546 TPS** | Batch p50 = **4.43 ms**, p95 = 4.80 ms, p99 = 6.15 ms (1,500 batches merged) |
| 5 | Beyond-RAM Cold SSTable (`max_hot=5000`, `fdatasync`) | **108,246 TPS** (write) / **401,943 RPS** (cold lookup) | **49.9x RAM reduction** (136 KB vs ~6,796 KB); cold lookup p50 = **2 µs**, p99 = 6 µs; recovery **52.08 ms** |
| 6 | 3-Node HA SyncQuorum (**RPO=0**, `fdatasync`) | **32,620 TPS** | Quorum p50 = **6.23 ms**, p95 = 6.95 ms, p99 = 7.04 ms (Primary + Follower `fdatasync` + SHA-256 parity) |
| 7 | 4-Shard Horizontal Scale-Out (Binary TCP, `fdatasync`) | **368,513 TPS** (intra) / **198 TPS** (8-worker ACID 2PC) | 80k intra-shard txs in 217.09 ms; Group-Commit 2PC p50 = **33.37 ms**; `∑TransitGL == 0` |
| 8 | HTTP/1.1 Router Gateway (`anvil-router`, 2 shards, Cold SSTable, 8 workers) | **21,041 TPS** (elastic batch=50) / **35,461 TPS** (static hash) / **248 TPS** (2PC) / **3,273 RPS** (cold stmt) / **65,252 RPS** (cold lookup) | Elastic p50 = **15.79 ms**, Static p50 = **8.03 ms** (1-fsync); HTTP 2PC p50 = **31.19 ms** (p99 = 43.12 ms); Cold Stmt p50 = **2.49 ms**; Cold Lookup p50 = **88 µs** |
| 9 | Live PostgreSQL 16 Hybrid CDC + Router RYOW (`--pg-dsn`, `scram-sha-256`, `PgPool`, 2 shards, 8 workers) | **36,635 TPS** (Set-Based Pipelined CDC) / **4,310 RPS** (1-RTT Zero-Alloc RYOW stmt) / **14,756 RPS** (Prepared PG lookup) | 3,940 txs evicted (`0` Cold SSTables); RYOW Stmt p50 = **1.42 ms** (p99 = 3.93 ms); PG Lookup p50 = **433 µs** (p99 = 4.04 ms); EOD reconcile **0 drift** |

## Sharding Strategy Trade-Off (`virtual-buckets` vs `hash`)

| Strategy | Intra-Shard `fdatasync` Path | Measured HTTP Batch TPS (2 Shards, 8 Workers) | Online Resharding |
|---|---|---:|---|
| `virtual-buckets` *(default)* | **2× `fdatasync`** (`ALOC(Intent)` in `coord-2pc.log` + shard WAL) | **21,041 TPS** (p50 = 15.79 ms) | Yes (`add-shard` + zero-downtime `rebalance`) |
| `hash` / `modulo` *(static)* | **1× `fdatasync`** (shard WAL only; `ALOC` bypassed automatically) | **35,461 TPS** (p50 = 8.03 ms) | No (fixed shard count; cross-shard 2PC still durable) |

> On `virtual-buckets`, mounting `--coord-dir` on a dedicated NVMe volume separate from shard WAL disks removes coordinator vs shard `fdatasync` contention.

## Reproducing Benchmarks

```bash
# Run core + HA + 4-shard + HTTP/1.1 router benchmarks (Scenarios 1–8)
cargo run --release --bin anvil-bench

# Include live PostgreSQL 16 Hybrid CDC + RYOW benchmark (Scenario 9)
ANVIL_PG_DSN="postgres://anvil:secret@127.0.0.1:5432/anvil_core?sslmode=disable" \
  cargo run --release --bin anvil-bench -- --pg-bench

# Run PostgreSQL Hybrid CDC + RYOW benchmark only
ANVIL_PG_DSN="postgres://anvil:secret@127.0.0.1:5432/anvil_core?sslmode=disable" \
  cargo run --release --bin anvil-bench -- --pg-only

# Optional: build LLVM PGO-optimized binaries (trains on full scenarios 1–8, or 1–9 with ANVIL_PG_DSN)
./scripts/build_pgo.sh
```
