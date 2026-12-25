# Anvil Usage & API Guide

## Binaries

| Binary | Purpose |
|---|---|
| `anvil-server` | Core banking shard daemon (Binary TCP + HTTP/1.1 REST API + WAL/Snapshot/ColdStore + Leader/Follower replication) |
| `anvil-router` | Dedicated elastic sharding HTTP/1.1 gateway fronting $N$ HA shard groups with auto-failover & 2PC recovery |
| `anvil-cdc` | Pure-Rust PostgreSQL WAL CDC streamer, checkpoint manager, and cross-system EOD reconciler |
| `anvil-cluster` | Administrative CLI for multi-shard cluster operations (`add-shard`, `rebalance`, `migrate-bucket`, `failover`, `trial-balance`) |
| `anvil-cli` | Single-node Binary TCP CLI client & offline cryptographic WAL/Snapshot auditor (`audit <data_dir>`) |
| `anvil-bench` | Full benchmark suite (in-memory, WAL, group-commit, Cold SSTable, 3-node SyncQuorum HA, 4-shard 2PC) |

Run any binary with `--help` for complete CLI flags.

## Deployment Guides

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

# Manual failover promotion if Primary goes down:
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

## Environment Variables

Credentials are read from environment variables (or `--pg-dsn-file`) so secrets stay out of `/proc/cmdline`:

| Variable | Used By | Purpose |
|---|---|---|
| `ANVIL_API_TOKEN` | `anvil-server`, `anvil-router`, `anvil-cdc` | Client-scope Bearer / Binary TCP auth token |
| `ANVIL_ADMIN_TOKEN` | `anvil-server`, `anvil-router`, `anvil-cdc`, `anvil-cluster` | Admin-scope Bearer / Binary TCP auth token |
| `ANVIL_REPLICATION_TOKEN` | `anvil-server`, `anvil-cdc` | Replication & CDC WAL streaming token |
| `ANVIL_SHARD_ADMIN_TOKEN` | `anvil-router`, `anvil-cluster` | Internal privileged token used by router/CLI → backend shards |
| `ANVIL_AUTH_TOKEN` | `anvil-cli`, `anvil-cdc` | Generic Binary TCP auth token override |
| `ANVIL_PG_DSN` | `anvil-cdc` | PostgreSQL DSN (preferred over `--pg-dsn`) |

## HTTP/1.1 REST API Reference

### Single-Node (`anvil-server`)

| Scope | Endpoints |
|---|---|
| **Public** | `GET /health` |
| **Client** | `GET /metrics`, `GET /v1/ledgers`, `POST /v1/customers`, `GET /v1/customers/{id}`, `GET /v1/products`, `GET /v1/products/{id}`, `POST /v1/accounts`, `GET /v1/accounts/{id}`, `GET /v1/accounts/{id}/statement`, `POST /v1/transfers`, `GET /v1/transfers/{id}`, `POST /v1/loans/repay`, `POST /v1/loans/schedule`, `GET /v1/trial-balance` |
| **Admin** (`--admin-http-addr`) | `POST /v1/ledgers`, `PATCH /v1/customers/{id}`, `POST /v1/products`, `PATCH /v1/accounts/{id}`, `POST /v1/loans/disburse`, `POST /v1/eod`, `POST /v1/snapshots`, `GET /v1/integrity`, `POST /v1/admin/{spill,compact,prune-wal,cdc-ack,promote}`, `GET /v1/cluster/replicas` |

### Cluster Gateway (`anvil-router`)

| Scope | Endpoints |
|---|---|
| **Public** | `GET /health` |
| **Client** | `POST /v1/customers`, `POST /v1/accounts`, `GET /v1/accounts/{id}`, `POST /v1/transfers`, `GET /v1/trial-balance` |
| **Admin** (`--admin-http-addr`) | `GET /v1/cluster/topology`, `POST /v1/ledgers`, `POST /v1/products`, `POST /v1/admin/{shards,rebalance,migrate-bucket,failover,recover-2pc}` |

## Building, Testing & Offline Auditing

```bash
# Run all 66 unit, integration, crash-recovery, tiered-storage, sharding, CDC & security tests:
RUSTFLAGS="-D warnings" cargo test

# Build all 6 optimized release binaries:
RUSTFLAGS="-D warnings" cargo build --release --bins

# Run offline cryptographic Snapshot + WAL SHA-256 hash-chain audit:
anvil-cli audit ./anvil-data
```
