# Anvil Usage & API Guide

## Binaries

| Binary | Purpose |
|---|---|
| `anvil-server` | Core banking shard daemon (Binary TCP + HTTP/1.1 REST API + WAL/Snapshot/ColdStore + Leader/Follower replication) |
| `anvil-router` | Dedicated elastic sharding HTTP/1.1 gateway fronting $N$ HA shard groups with auto-failover & 2PC recovery |
| `anvil-cdc` | Pure-Rust PostgreSQL WAL CDC streamer, checkpoint manager, and cross-system EOD reconciler |
| `anvil-cluster` | Administrative CLI for multi-shard cluster operations (`add-shard`, `rebalance`, `migrate-bucket`, `failover`, `trial-balance`) |
| `anvil-cli` | Single-node Binary TCP CLI client & offline cryptographic WAL/Snapshot auditor (`audit <data_dir>`) |
| `anvil-bench` | Full benchmark suite (in-memory, WAL, group-commit, Cold SSTable, 3-node SyncQuorum HA, 4-shard 2PC, HTTP/1.1 `anvil-router` gateway, optional live PostgreSQL Hybrid CDC + RYOW via `--pg-dsn` / `--pg-only`) |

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

#### Sharding Strategy Trade-Off (`virtual-buckets` vs `hash` / `modulo`)

| Strategy | Online `add-shard` & `rebalance` | Intra-Shard `fdatasync` Path | Best For |
|---|---|---|---|
| `virtual-buckets` *(default)* | Yes (zero-downtime bucket migration) | **2× `fdatasync`** (`ALOC(Intent)` in `coord-2pc.log` + shard WAL) to guarantee cross-migration idempotency | Growing clusters requiring live elastic resharding; place `--coord-dir` on dedicated NVMe separate from shard WAL disks for optimal latency |
| `hash` / `modulo` *(static)* | No (fixed shard count) | **1× `fdatasync`** (shard WAL only; `ALOC` bypassed automatically, `coord-2pc.log` used only for cross-shard 2PC) | Fixed-size clusters maximizing intra-shard HTTP batch TPS (~1.7× higher TPS & ~50% lower p50 vs `virtual-buckets`, matching direct Binary TCP throughput) |

> Tip: Amortizing transfers into larger HTTP batches (e.g., 100–200 legs per `POST /v1/transfers`) scales durable throughput nearly linearly with batch size across both strategies.

## Unified TOML Configuration (`--config` / `ANVIL_CONFIG`)

All three long-running daemons (`anvil-server`, `anvil-router`, and `anvil-cdc`) accept a single unified **`anvil.toml`** file via `--config <PATH>` or the `ANVIL_CONFIG` environment variable:

```bash
# All three daemons can read the same unified anvil.toml (ideal for a shared K8s ConfigMap):
anvil-server --config deploy/config/anvil.recommended.toml
ANVIL_CONFIG=deploy/config/anvil.recommended.toml anvil-router
anvil-cdc --config deploy/config/anvil.recommended.toml
```

### Precedence & Security Policy

- **Strict Precedence:** `CLI flags > Environment variables > TOML config file > Built-in defaults`.
- **Fail-Closed Validation:** Unknown sections/keys, duplicate sections/keys, invalid ranges, and control characters abort startup before opening any storage or network socket.
- **No Plaintext Secrets in TOML:** Inline secret keys (`api_token`, `admin_token`, `replication_token`, `shard_admin_token`, `auth_token`, `dsn`, `pg_dsn`, `password`) are rejected by the parser. Provide secrets via `*_file` secret mount pointers (`api_token_file`, `dsn_file`, etc., max 64 KiB single-line files) or `ANVIL_*` environment variables.

### Ready-to-Use Config Templates (`deploy/config/`)

| Config File | Mode / Branch | Highlights |
|---|---|---|
| [`deploy/config/anvil.recommended.toml`](deploy/config/anvil.recommended.toml) | **Recommended Production** | Unified 1-file setup: Hybrid PG CDC + 3-node HA SyncQuorum (`RPO=0`) + elastic `virtual-buckets` router + isolated admin plane + PQ TLS 1.3/mTLS + `*_file` secrets + `PgPool` 32 + pipelined `anvil-cdc` |
| [`deploy/config/single-node-cold-sstable.toml`](deploy/config/single-node-cold-sstable.toml) | Single-Node Cold SSTable | Self-contained appliance (`retention_mode = "cold-sstable"`), zero external database |
| [`deploy/config/single-node-hybrid-cdc.toml`](deploy/config/single-node-hybrid-cdc.toml) | Single-Node Hybrid CDC | Single `anvil-server` (`hybrid-cdc`) + live `anvil-cdc` streaming into PostgreSQL |
| [`deploy/config/ha-sync-quorum-primary.toml`](deploy/config/ha-sync-quorum-primary.toml) | 3-Node HA Primary | Primary node with `min_sync_replicas = 1` (`RPO=0`), symmetric `allowed_replicas = [1, 2, 3]`, isolated admin plane (add `[server.tls]` as in `anvil.recommended.toml` for mTLS) |
| [`deploy/config/ha-sync-quorum-follower.toml`](deploy/config/ha-sync-quorum-follower.toml) | 3-Node HA Follower | Read-only standby replica (`role = "follower"`, `replica_id = 2`, `leader_addr`) with symmetric `min_sync_replicas = 1` & `allowed_replicas = [1, 2, 3]` for RPO=0 failover |
| [`deploy/config/cluster-elastic-virtual-buckets.toml`](deploy/config/cluster-elastic-virtual-buckets.toml) | Elastic Multi-Shard Cluster | `strategy = "virtual-buckets"` (`1024` buckets, zero-downtime `add-shard`/`rebalance`), `allowed_shard_ips`, PG RYOW `PgPool`, HA `anvil-cdc` |
| [`deploy/config/cluster-static-high-tps.toml`](deploy/config/cluster-static-high-tps.toml) | Static High-TPS Cluster | `strategy = "hash"` (4 fixed shards, 1-fsync intra-shard fast path bypassing `ALOC`) |
| [`deploy/config/dev-in-memory.toml`](deploy/config/dev-in-memory.toml) | Local Dev / CI | Volatile in-memory single node (`in_memory = true`, `sync = "none"`, no TLS/auth) |

## Environment Variables

Credentials and config paths are read from environment variables (or `*_file` pointers in `anvil.toml` / `--pg-dsn-file`) so secrets stay out of `/proc/cmdline`:

| Variable | Used By | Purpose |
|---|---|---|
| `ANVIL_CONFIG` | `anvil-server`, `anvil-router`, `anvil-cdc` | Path to unified `anvil.toml` (overridden by `--config <PATH>`) |
| `ANVIL_API_TOKEN` | `anvil-server`, `anvil-router`, `anvil-cdc` | Client-scope Bearer / Binary TCP auth token |
| `ANVIL_ADMIN_TOKEN` | `anvil-server`, `anvil-router`, `anvil-cdc`, `anvil-cluster` | Admin-scope Bearer / Binary TCP auth token |
| `ANVIL_REPLICATION_TOKEN` | `anvil-server`, `anvil-cdc` | Replication & CDC WAL streaming token |
| `ANVIL_SHARD_ADMIN_TOKEN` | `anvil-router`, `anvil-cluster` | Internal privileged token used by router/CLI → backend shards |
| `ANVIL_AUTH_TOKEN` | `anvil-cli`, `anvil-cdc` | Generic Binary TCP auth token override |
| `ANVIL_PG_DSN` | `anvil-cdc`, `anvil-router`, `anvil-bench` (`--pg-bench`/`--pg-only`) | PostgreSQL DSN (CDC streaming in `anvil-cdc`, optional RYOW hybrid statements & archived transfer lookup in `anvil-router`, optional live PG benchmark in `anvil-bench`; preferred over `--pg-dsn`) |
| `ANVIL_PG_POOL_SIZE` | `anvil-router` | Maximum `PgPool` connection count when `ANVIL_PG_DSN` is enabled (`1..=256`, default `16`; overridden by `--pg-pool-size`) |

## HTTP/1.1 REST & Binary API Reference

For full endpoint documentation, request/response schemas, RBAC scopes, `ErrorCode` mappings, and Binary TCP opcodes, see **[API.md](API.md)** and the machine-readable OpenAPI 3.1 specification at **[docs/openapi.yaml](docs/openapi.yaml)**.

## Container & Kubernetes Deployment

### Docker Image

```bash
# Build minimal multi-stage non-root image containing all Anvil binaries
docker build -t anvil:local .

# Run a single durable node
docker run --rm -p 7000:7000 -p 8080:8080 -v anvil-data:/var/lib/anvil anvil:local
```

### Local Full-Stack Cluster (`docker-compose.yml`)

Launches PostgreSQL 16 (SCRAM-SHA-256) + 2 HA Shard Groups (3 replicas each, 2-of-3 SyncQuorum RPO=0 with strict `--allowed-replicas` & token-plane separation) + `anvil-router` (`:8080` client, `:9090` admin) + 2 HA-aware `anvil-cdc` workers:

```bash
docker compose up --build -d

# Check gateway health & cluster topology
curl http://127.0.0.1:8080/health
curl -H "Authorization: Bearer dev-admin-token" http://127.0.0.1:9090/v1/cluster/topology

# Tear down (add -v to wipe local volumes)
docker compose down
```

### Kubernetes (`deploy/k8s/`)

Production Kustomize bundle enforcing Pod Security `restricted` (non-root UID 10001, `readOnlyRootFilesystem`, dropped capabilities), 3-replica `Parallel` headless `StatefulSet` HA shards (`PodDisruptionBudget` `minAvailable: 2`, symmetric `--min-sync-replicas` & `--allowed-replicas`), HA failover-capable `anvil-cdc`, isolated admin `Service`, **[Axle](https://github.com/harismawan/axle)** HTTPS `Ingress` (`ingressClassName: axle`), and default-deny Ingress + Egress `NetworkPolicy` restricting router `:8080` strictly to `axle-controller` in `axle-system`:

```bash
# 1. Install Gateway API CRDs (required by Axle's `classes.yaml`) and deploy Axle controller into `axle-system`
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml
kubectl apply -k 'https://github.com/harismawan/axle//deploy/k8s/controller?ref=v0.2.0'

# 2. Create namespace, Secrets (`anvil-secrets`, `anvil-ingress-tls`), and optional `anvil-pg-ca`
kubectl apply -f deploy/k8s/namespace.yaml
kubectl apply -f deploy/k8s/secret.example.yaml  # replace placeholders first or use ExternalSecrets
kubectl -n anvil create secret tls anvil-ingress-tls --cert=/path/to/tls.crt --key=/path/to/tls.key
kubectl -n anvil create configmap anvil-pg-ca --from-file=ca.crt=/path/to/pg-ca.crt  # optional for public-CA cloud PG

# 3. Apply full cluster + Axle Ingress via Kustomize
kubectl apply -k deploy/k8s/

# 4. Verify shard StatefulSets, router, Axle Ingress & NetworkPolicies
kubectl -n anvil get pods,svc,ingress,pdb,netpol
```

## Building, Testing & Offline Auditing

```bash
# Run all unit, integration, crash-recovery, tiered-storage, sharding, CDC & security tests:
cargo test

# Build all 6 optimized release binaries:
cargo build --release --bins

# Run offline cryptographic Snapshot + WAL SHA-256 hash-chain audit:
anvil-cli audit ./anvil-data
```
