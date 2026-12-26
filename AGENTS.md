# AGENTS.md — Anvil Development Rules

Guidance and non-negotiable engineering rules for agents and contributors working on **Anvil** (pure-Rust retail core banking engine).

## 1. Non-Negotiable Technical Constraints

- **Zero `unsafe` code:** `[lints.rust] unsafe_code = "forbid"` in `Cargo.toml` is permanent. Never introduce `unsafe`, FFI bindings, or lint overrides.
- **Minimal dependencies:** Keep direct dependencies strictly minimal (currently `rustls` with `aws-lc-rs` + `prefer-post-quantum`, `webpki-roots`, and `signal-hook`). Never add crates denied in `deny.toml` (`openssl`, `openssl-sys`, `native-tls`, `tokio`, `serde`, `sqlx`) or heavy web/ORM/serialization frameworks. Build protocol, JSON, TOML, PostgreSQL wire, and storage layers in pure Rust.
- **Zero warnings (without `-D warnings`):** Keep `cargo clippy --locked --all-targets` and `cargo test --locked` at **0 warnings** by fixing root causes directly. Do **not** add `-D warnings` to CI workflows or build scripts so deprecation warnings remain visible without breaking builds.
- **No floating-point monetary math:** Never use `f32`/`f64` for balances, rates, fees, interest, loans, or trial balances. Use `u128`/`i128` minor units, `U256`/`I256` fixed-point math (`src/types.rs`), checked arithmetic, and Banker's Rounding (Round Half to Even).
- **No code duplication:** Extract shared validation, parsing, serialization, TLS/auth, and protocol helpers into reusable functions/modules rather than copy-pasting logic across modules or binaries.
- **No unnecessary comments:** Keep code self-documenting; avoid narrating *what* obvious code does, leaving commented-out code, or adding redundant section banners. Write comments only to explain non-obvious *why* (financial/safety invariants, wire-format compatibility, or subtle concurrency/ordering rules).
- **Rust edition:** Target Rust `edition = "2024"` (stable toolchain).

## 2. Financial, Durability & Distributed Invariants

- **Double-entry conservation:** Every transfer must maintain $\sum \text{Debits} = \sum \text{Credits}$, $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$, strict `LedgerId` currency isolation, and $\sum \text{SYSTEM\_TRANSIT} \equiv 0$ across cross-shard 2PC.
- **WAL-first crash safety:** Never let in-memory state diverge from disk. Every committed mutation writes a CRC32C + SHA-256 hash-chained WAL frame (`fdatasync`), acquires exclusive OS `flock` (`LOCK`), rolls back via `UndoOp` and poisons the WAL on write/sync failure, and cleans up `.tmp` files atomically on error.
- **On-disk backward compatibility:** Preserve read compatibility for existing WAL segments, Snapshot versions (`v1..v6`), and `coord-2pc.log` (`v1..v2`).
- **HA & SyncQuorum (`RPO=0`):**
  - Keep `min_sync_replicas` and `allowed_replicas` symmetric across all replicas in a shard group so failover promotion never degrades durability or deadlocks quorum.
  - Reject sentinel `term == u64::MAX`, enforce `term_start_lsn` and contiguous `replica_sent_lsn` watermarks, fence stale Primaries on demotion, and verify full SHA-256 chain continuity before Follower apply or WAL pruning.
- **Sharding & 2PC:**
  - Preserve deadlock-free `BucketGate` lock ordering, durable 2PC abort tombstones across restarts/failovers, and write-ahead `ALOC(Intent)` for elastic `virtual-buckets` vs automatic 1-fsync `ALOC` bypass for static `hash`/`modulo`.
  - Keep `anvil-router` API parity with `anvil-server` for all client-facing endpoints in cluster mode.
- **Hybrid PostgreSQL CDC:** Preserve exact parity across live execution, WAL replay, and PostgreSQL projection (`pg_advisory_xact_lock`, `standard_conforming_strings = on`, `AckCdcLsn` strictly after PG `COMMIT`, eviction/WAL pruning guards, 1-RTT prepared RYOW statements with `SQLSTATE 26000` fallback).

## 3. Security & Configuration Rules (Fail-Closed)

- **Transport & DoS hardening:** Enforce native Post-Quantum TLS 1.3 (`X25519MLKEM768`) / mTLS, step-by-step wall-clock read/write deadlines (anti-Slowloris), pre-body RBAC and incremental payload caps, strict RFC 9112/9110 HTTP parsing, and OS-CSPRNG seeded `FastMap`.
- **RBAC & privilege separation:**
  - Use constant-time token comparison (`ct_eq_token`) across distinct `Public`, `Client`, `Admin`, and `Replication` scopes.
  - Isolate operator routes onto `--admin-http-addr`. Backend shards must **never** accept external client `ANVIL_API_TOKEN` (token-plane isolation: clients talk to `anvil-router`; only router/CDC hold internal `ANVIL_SHARD_ADMIN_TOKEN` / `ANVIL_REPLICATION_TOKEN`).
  - Enforce `ExecutionOrigin::Client` vs `System` boundaries (block client access to `SYSTEM_TRANSIT`, reserved transfer codes, direct loan debits, System holds, and standalone reversal of `LINKED` legs).
- **Unified TOML configuration (`src/config.rs`):**
  - Precedence is strictly **`CLI flags > Environment Variables > Config File > Defaults`** across `anvil-server`, `anvil-router`, and `anvil-cdc`.
  - **Forbid inline plaintext secrets** in TOML (`api_token`, `admin_token`, `replication_token`, `shard_admin_token`, `auth_token`, `dsn`, `pg_dsn`, `password`). Secrets must be loaded via `*_file` secret pointers (`read_secret_file`, regular file, bounded to 64 KiB, no control chars) or `ANVIL_*` env vars.
  - Validate config schema, unknown/duplicate sections & keys, bare CR/control chars, TLS pairing & SNI `server_name`, endpoints, quorum bounds, and secret files **before** opening storage directories or binding sockets.
  - Whenever CLI flags or config keys change, keep all 3 daemon `--config` pre-scans, `--help` text, and `deploy/config/*.toml` templates synchronized.

## 4. Codebase Map

| Path | Responsibility |
|---|---|
| `src/domain/` | Accounting models: accounts, customers, products, transfers, fees, interest/loans, statements, EOD |
| `src/engine.rs` | Single-threaded deterministic `CoreBankEngine` & `BankService` group-commit coalescer |
| `src/storage/` | Segmented WAL (`CRC32C`/`SHA-256`), Snapshot v6, Cold SSTables + Bloom filters, binary codec |
| `src/cluster/` | `ReplicationHub`, `FollowerReplicator`, `ShardedCluster`, `CoordinatorLog`, `ClusterTopology`, `RouterServer` |
| `src/cdc/` | Pure-Rust PostgreSQL Wire v3 client (`PgConnection`, `PgPool`, SCRAM-SHA-256), pipelined `CdcWorker`, RYOW & EOD reconcile |
| `src/protocol/` | Binary TCP server/client, hardened HTTP/1.1 server, zero-AST streaming JSON parser, `AuthConfig`, `NetEndpoint` |
| `src/config.rs` | Pure-Rust strict unified `anvil.toml` parser, validator, and `read_secret_file` |
| `src/tls.rs` | Post-Quantum TLS 1.3 (`X25519MLKEM768`) / mTLS config builders and `parse_server_name` |
| `src/bin/` | Binaries: `anvil-server`, `anvil-router`, `anvil-cdc`, `anvil-cluster`, `anvil-cli`, `anvil-bench` |
| `deploy/config/` | Recommended unified config (`anvil.recommended.toml`) and per-mode TOML templates |
| `deploy/k8s/` | Kustomize manifests (Pod Security `restricted`, Axle Ingress, default-deny `NetworkPolicy`, HA `StatefulSet`s) |

## 5. Documentation & Deployment Hygiene

- **`README.md`:** Keep concise and high-signal. Do **not** list direct dependencies in `README.md`; keep full architecture, usage, security, and benchmark details in their dedicated docs.
- **`BENCHMARKS.md`:** Single source of truth for full benchmark results and reproduction commands (do not duplicate full 9-row tables into `ARCHITECTURE.md` or `README.md`).
- **`API.md` & `docs/openapi.yaml`:** Update both whenever HTTP/Binary endpoints, status codes, error codes, or schemas change. Keep `docs/openapi.yaml` `info.version` equal to `Cargo.toml` `package.version` with valid OpenAPI 3.1.0 `$ref`s and unique `operationId`s.
- **`ARCHITECTURE.md`, `USAGE.md`, `SECURITY.md`:** Update whenever topology, flags/config/deployment workflows, or security controls change.
- **Docker & Kubernetes:** Maintain non-root UID 10001, `readOnlyRootFilesystem`, dropped Linux capabilities, `ingressClassName: axle`, default-deny Ingress+Egress `NetworkPolicy`, and symmetric HA flags across `Dockerfile`, `docker-compose.yml`, and `deploy/k8s/`.

## 6. Testing, Verification & Git Workflow

- **Test organization & naming:** Place integration tests in `tests/` named by domain/subsystem (e.g., `accounting_security_tests.rs`, `replication_failover_tests.rs`, `config_tests.rs`) — never by audit pass numbers.
- **Deterministic binary E2E tests:** Strip inherited `ANVIL_*` environment variables before spawning child binaries and wrap spawned children and temp directories in RAII `Drop` guards so failures never leak processes or files.
- **Required verification before finishing changes:**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --locked --all-targets
  cargo test --locked
  ```
  Additionally, when modifying scripts, deployment manifests, or OpenAPI specs:
  ```bash
  bash -n scripts/build_pgo.sh
  docker compose config --quiet
  ```
- **Adversarial review for critical changes:** Any non-trivial change to accounting, WAL/storage, replication/failover, 2PC/sharding, CDC/PG wire, TLS/HTTP/Binary parsers, RBAC, or config loading must be red-team audited for security, crash consistency, and edge cases until zero P0/P1/P2 issues remain.
- **Git hygiene:** Use terse Conventional Commits (`<type>(<scope>): <imperative summary>`, subject ≤ 50 chars, body only for non-obvious *why*). Do **not** commit or push unless explicitly requested by the user.
