# Anvil Security & Hardening Model

Anvil is designed with defense-in-depth across transport, authentication, protocol parsing, storage durability, consensus replication, and financial privilege boundaries.

## 1. Transport Security & Anti-DoS

- **Post-Quantum TLS 1.3 & Mutual TLS (mTLS)**: Supported natively via `rustls` (`aws-lc-rs` backend, preferring hybrid post-quantum `X25519MLKEM768` key exchange with TLS 1.2 compiled out) across Binary TCP (`anvil-server`), HTTP/1.1 REST (`anvil-server`, `anvil-router`), backend shard pools, Follower replication, and PostgreSQL Wire v3 (`anvil-cdc`). Providing `--tls-client-ca` without `--tls-cert`/`--tls-key` is rejected fail-closed at startup.
- **Step-by-Step Wall-Clock Deadlines (Anti-Slowloris & Anti-Slow-Read)**: All `NetStream` I/O replaces unbounded TLS wrapper loops with step-by-step `read_tls`/`write_tls` loops enforcing hard wall-clock `read_deadline` and `write_deadline` ceilings across handshakes, post-handshake TLS records, response writes, and PostgreSQL queries.
- **Pre-Body & Pre-Payload Memory Guards**:
  - `HttpServer` and `RouterServer` enforce path hygiene (`//`, `..`), admin-plane isolation, RBAC authorization, and `GET`-without-body checks **before** buffering request bodies incrementally (`<= 64 KiB` chunks), preventing unauthenticated body-buffering OOM attacks.
  - `BinaryServer` rejects protected opcodes and payloads `> 4 KiB` on unauthenticated sockets immediately after decoding the 24-byte header (before reading payload bytes), enforces an `unauth_deadline` on every loop iteration, and disconnects immediately upon failed `Authenticate`.
  - `PgConnection` reads PostgreSQL backend messages incrementally under wall-clock deadlines instead of pre-allocating up to 64 MiB upfront.
- **Anti-Smuggling HTTP Parser & Hash-Flooding Resistance**:
  - Strict RFC 9112 request-line and header syntax (rejects bare `\r`, CTL bytes, obs-fold, `Transfer-Encoding`, duplicate `Content-Length`, duplicate `Authorization`, and sticky `Connection: close`), plus strict RFC 9110 `tchar` header-name validation across both `HttpServer` and `RouterServer`.
  - `FastMap` uses OS-CSPRNG per-instance seeded nonlinear hashing to prevent hash-flooding DoS.

## 2. Access Control & Security-Plane Isolation

- **Fail-Closed Constant-Time RBAC**: Token verification uses constant-time comparison (`ct_eq_token`) across distinct scopes (`Public`, `Client`, `Admin`, `Replication`). Enabling only `ANVIL_REPLICATION_TOKEN` never opens `Client` or `Admin` routes, and `ANVIL_API_TOKEN` never escalates to `Admin` or `Replication`.
- **Dedicated Admin Plane (`--admin-http-addr`)**: Separates operator traffic from client traffic and gates both privileged routes and `ExecutionOrigin::System` elevation (`allow_admin_routes` / `allow_admin_opcodes`).
- **Router Credential Isolation & Anti-SSRF**: External clients hold only `ANVIL_API_TOKEN`; only `anvil-router` holds `ANVIL_SHARD_ADMIN_TOKEN` + backend mTLS client certificates for `SYSTEM_TRANSIT` 2PC legs, migrations, and promotions. Dynamic `POST /v1/admin/shards` can be pinned to trusted subnets/hosts via `--allowed-shard-ips`.

## 3. Financial & Privilege Separation

- **Client Account Creation Guardrails**: Unprivileged client account creation (`ExecutionOrigin::Client`) is restricted to `AccountType::Liability` deposit accounts with `DEBITS_MUST_NOT_EXCEED_CREDITS`, zero overdraft when `product_id == 0`, and product-bound limits that can only tighten (never weaken) product defaults.
- **System-Reserved Codes, Accounts & Holds**:
  - External clients cannot touch `SYSTEM_TRANSIT` GLs, spoof reserved `transfer_code` values (including `LOAN_DISBURSEMENT`), directly debit or reverse-debit `ProductCategory::Loan` accounts, settle (`POST_PENDING`) or cancel (`VOID_PENDING`) System-originated pending holds, or reverse `SYSTEM_EXEMPT_LIMITS` or `LINKED`/`LINKED_MEMBER` transfer legs standalone.
  - CIF-wide KYC daily debit limits and active-customer checks are enforced across both single-shard and cross-shard (`ClientCrossShard`) transfers, with exact daily-usage parity across live execution, partial/void refunds, migrated account upserts, WAL replay, and snapshots.

## 4. Storage, Consensus & CDC Integrity

- **Exclusive Locking & Crash Safety**: Exclusive OS `flock` (`LOCK`) is acquired before touching `meta.bin`, snapshots, Cold SSTables, or WAL segments. WAL durability failures poison the WAL and roll back in-memory state (`UndoOp`) so memory never diverges from disk.
- **Cryptographic Verification Everywhere**: Every WAL frame carries CRC32C + SHA-256 hash chaining (`prev_hash -> record_hash`), verified on startup recovery, closed-segment pruning, disk streaming, Follower ingestion, and offline `anvil-cli audit`. Snapshots (v6) authenticate both header and payload with CRC32C + SHA-256 and clean up `.bin.tmp` / `.sst.tmp` files on error.
- **SyncQuorum & Failover Fencing**:
  - Durable `(role, term)` metadata (`meta.bin`) prevents term regression across restarts and rejects sentinel `u64::MAX` terms across `promote_to_primary`, `demote_to_follower`, and `apply_replicated_wal_frames`.
  - `ReplicationHub` enforces `is_primary`, `term_start_lsn`, and contiguous `replica_sent_lsn` watermarks across hot-ring and cold-disk streaming so demoted/diverged old Primaries cannot serve orphaned frames or forge RPO=0 `SyncQuorum` ACKs.
  - `ShardedCluster` auto-failover fences stale Primaries (`term >= max_seen_term`), retargets surviving replicas via `FollowLeader`, persists write-ahead `ALOC(Intent)` records with fingerprint-verified recovery, and enforces durable 2PC abort tombstones across crashes and failovers.
- **PostgreSQL CDC Hardening**: Enforces `standard_conforming_strings = on`, RFC 7677 SCRAM-SHA-256 mutual auth (with anti-downgrade `require_scram`), SQL string quoting, idempotent `pg_advisory_xact_lock` CTEs, and MVCC `REPEATABLE READ` cross-system EOD reconciliation.
