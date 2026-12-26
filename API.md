# Anvil HTTP/1.1 & Binary API Reference

Machine-readable OpenAPI 3.1 specification: **[docs/openapi.yaml](docs/openapi.yaml)**

Anvil exposes two HTTP/1.1 JSON surfaces — single-node/shard **`anvil-server`** (29 endpoints) and cluster gateway **`anvil-router`** (26 endpoints, providing full client & retail banking parity across $N$ HA shards) — plus an internal **Binary TCP** wire protocol (`:7000`, 40 opcodes).

## Conventions

- **Authentication & Security Planes**:
  - `Public` — no token required (`GET /health`).
  - `Client` — `Authorization: Bearer <ANVIL_API_TOKEN>` (or `<ANVIL_ADMIN_TOKEN>`). Served on `--http-addr` (default `:8080`).
  - `Admin` — `Authorization: Bearer <ANVIL_ADMIN_TOKEN>`. Rejected with `403 Forbidden` unless called on a listener with admin routes enabled (`--admin-http-addr`, disabled by default; Docker Compose & K8s bind `:9090`).
  - When authentication tokens are not configured on a listener, requests are accepted unauthenticated (development mode only; always configure tokens in production).
- **Exact Monetary & 128-Bit Integer Encoding**:
  - All monetary amounts are exact integer **minor units** (e.g. cents/sen) — never floating point.
  - All `u128`/`i128` fields in **responses** are encoded as decimal strings (e.g. `"1000000"`) to prevent IEEE-754 precision loss in JSON parsers.
  - In **requests**, `u128` fields accept either an exact non-negative JSON integer (`1000000`) or a canonical ASCII decimal string (`"1000000"`). Leading zeros, signs, decimals, and whitespace are rejected (`400 InvalidInput`).
- **HTTP Hardening**:
  - `Content-Type: application/json` for all JSON payloads; `Transfer-Encoding` and bodies on `GET` requests are rejected (`400`/`501`).
  - Paths containing `//` or `..` are rejected (`400 InvalidInput`).
- **Error Envelopes**:
  - **`anvil-server`**: `{"error_code": 1405, "error": "InsufficientFunds", "message": "..."}`
  - **`anvil-router`**: `{"error": {"code": 1405, "message": "..."}}`

---

## Enums & Bitmask Flags

### Domain Enums

| Type | Values |
|---|---|
| `CustomerType` | `INDIVIDUAL`, `CORPORATE`, `INTERNAL_BANK` |
| `KycTier` | `UNVERIFIED`, `BASIC`, `FULL`, `ENHANCED` |
| `CustomerStatus` | `ACTIVE`, `FROZEN`, `CLOSED` |
| `ProductCategory` | `SAVINGS`, `CHECKING`, `TIME_DEPOSIT`, `LOAN`, `INTERNAL_GL` |
| `ProductStatus` | `ACTIVE`, `DEPRECATED`, `CLOSED` |
| `DayCountConvention` | `ACT_365`, `ACT_360`, `ACT_366` |
| `AccountType` | `ASSET`, `LIABILITY`, `EQUITY`, `REVENUE`, `EXPENSE` |
| `TransferStatus` | `POSTED`, `PENDING`, `PENDING_POSTED`, `PENDING_VOIDED`, `REVERSED`, `VOID_RECORD` |
| `EntryDirection` | `DEBIT`, `CREDIT` |

### `AccountFlags` Bitmask (`u32`)

| Bit | Value | Constant | Description |
|---:|---:|---|---|
| `1 << 0` | `1` | `DEBITS_MUST_NOT_EXCEED_CREDITS` | Deposit account: `debits_posted + debits_pending <= credits_posted + overdraft_limit` |
| `1 << 1` | `2` | `CREDITS_MUST_NOT_EXCEED_DEBITS` | Loan account: `credits_posted + credits_pending <= debits_posted` |
| `1 << 2` | `4` | `FROZEN` | Blocks both debits and credits (AML / compliance hold) |
| `1 << 3` | `8` | `DEBIT_FROZEN` | Blocks outbound debits; allows credits |
| `1 << 4` | `16` | `CREDIT_FROZEN` | Blocks incoming credits; allows debits |
| `1 << 5` | `32` | `CLOSED` | Permanently closed (requires zero balance & zero pending holds) |
| `1 << 6` | `64` | `IS_SYSTEM_GL` | Internal bank GL account (Admin/System only) |
| `1 << 7` | `128` | `SYSTEM_TRANSIT` | Cross-shard 2PC transit GL (Admin/System only) |
| `1 << 8` | `256` | `MIGRATED` | Account ownership migrated to another shard (Admin/System only) |

### `TransferFlags` Bitmask (`u32`) & Convenience Booleans

On both `anvil-server` and `anvil-router` `POST /v1/transfers`, flags can be set via `flags` bitmask **or** boolean fields (`linked`, `pending`, `post_pending`, `void_pending`, `reversal`, `balancing_debit`, `bypass_min_balance`).

| Bit | Value | Constant | Description |
|---:|---:|---|---|
| `1 << 0` | `1` | `LINKED` | Atomically chains this leg with the next leg in a batch |
| `1 << 1` | `2` | `PENDING` | Two-phase Phase 1: reserves funds in pending buckets |
| `1 << 2` | `4` | `POST_PENDING` | Two-phase Phase 2a: settles `pending_id` (full or partial `amount`) |
| `1 << 3` | `8` | `VOID_PENDING` | Two-phase Phase 2b: cancels `pending_id` and releases hold |
| `1 << 4` | `16` | `REVERSAL` | Reverses posted transfer `pending_id` via immutable contra-entry |
| `1 << 5` | `32` | `BALANCING_DEBIT` | Caps amount to debit account's maximum debitable balance |
| `1 << 6` | `64` | `BALANCING_CREDIT` | Caps amount to credit account's maximum creditable capacity |
| `1 << 7` | `128` | `BYPASS_MIN_BALANCE` | Allows debiting below `min_balance` |
| `1 << 8` | `256` | `SYSTEM_EXEMPT_LIMITS` | *Response-only (engine internal)*: marks system transfers exempt from customer daily debit limits |
| `1 << 9` | `512` | `LINKED_MEMBER` | *Response-only (engine internal)*: marks every leg of a multi-leg `LINKED` chain |

### `transfer_code` Constants (`u16`)

| Code | Name | Client-Allowed |
|---:|---|---|
| `1` | `STANDARD` (default) | Yes |
| `2` | `CASH_DEPOSIT` | Yes |
| `3` | `CASH_WITHDRAWAL` | Yes |
| `4` | `INTERNAL_TRANSFER` | Yes |
| `5` | `FEE` | System only (`403 ReservedSystemCode`) |
| `6` | `INTEREST_CREDIT` | System only |
| `7` | `INTEREST_DEBIT` | System only |
| `8` | `LOAN_DISBURSEMENT` | System only (use `POST /v1/loans/disburse`) |
| `9` | `LOAN_REPAYMENT_PRINCIPAL` | Yes |
| `10` | `LOAN_REPAYMENT_INTEREST` | Yes |
| `11` | `REVERSAL` | Yes |
| `12` | `FX_SETTLEMENT` | Yes |
| `13` | `MAINTENANCE_FEE` | System only |
| `14` | `ADJUSTMENT` | Yes |
| `15` | `SHARD_MIGRATION` | System only |

---

## 1. Single-Node / Shard API (`anvil-server`)

### Health & Metrics

#### `GET /health` (`Public`)
Returns `200 OK` when healthy, or `503 Service Unavailable` when WAL durability is poisoned (`wal_poisoned: true`).

```json
{"status":"ok","wal_poisoned":false,"last_lsn":128,"head_hash":"a3f1..."}
```

#### `GET /metrics` (`Client`)
Returns engine, WAL, snapshot, ColdStore, and CDC telemetry (`200 OK`):
`last_lsn`, `head_hash`, `role` (`PRIMARY` | `FOLLOWER`), `term`, `ledger_count`, `customer_count`, `product_count`, `account_count`, `transfer_count`, `hot_transfer_count`, `cold_transfer_count`, `cold_table_count`, `cold_index_memory_bytes`, `cdc_acked_lsn`, `evicted_through_lsn`, `evicted_transfer_count`, `open_pending_count`, `wal_batches_committed`, `group_commits_merged`, `snapshots_created`.

---

### Ledgers

#### `POST /v1/ledgers` (`Admin`) → `201 Created`
Registers an isolated currency ledger. The 6 built-in ISO-4217 codes (`IDR`, `USD`, `EUR`, `SGD`, `JPY`, `GBP`) only need `currency`; custom currencies can also supply `numeric` (`u16`) and `decimals` (`u8`, `0..=8`, default `2`) on both `anvil-server` and `anvil-router`.

```bash
curl -X POST http://127.0.0.1:9090/v1/ledgers \
  -H "Authorization: Bearer $ANVIL_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ledger_id":1,"currency":"IDR"}'
```
Response: `{"ledger_id":1,"currency":"IDR","decimals":2}`

#### `GET /v1/ledgers` (`Client`) → `200 OK`
Response: `{"ledgers":[{"ledger_id":1,"currency":"IDR","numeric":360,"decimals":2}]}`

---

### Customers (CIF)

#### `POST /v1/customers` (`Client`) → `201 Created`
Required: `id` (`u128`), `name` (max 96 bytes).
Optional: `customer_type` (default `"INDIVIDUAL"`), `kyc_tier` (default `"BASIC"` on `anvil-server`), `external_ref` (max 48 bytes, default `""`), `daily_debit_limit` (`u128`, default `0` = unlimited).

```bash
curl -X POST http://127.0.0.1:8080/v1/customers \
  -H "Authorization: Bearer $ANVIL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"id":1001,"name":"Budi Santoso","kyc_tier":"FULL","daily_debit_limit":5000000000}'
```
Response:
```json
{
  "id":"1001","customer_type":"INDIVIDUAL","kyc_tier":"FULL","status":"ACTIVE",
  "name":"Budi Santoso","external_ref":"","daily_debit_limit":"5000000000",
  "created_at_ns":1766700000000000000,"updated_at_ns":1766700000000000000
}
```

#### `GET /v1/customers/{id}` (`Client`) → `200 OK`
Returns the `Customer` object (`404 CustomerNotFound` if absent).

#### `PATCH /v1/customers/{id}` (`Admin`) → `200 OK`
Updates any subset of `status`, `kyc_tier`, `daily_debit_limit`. Returns the updated `Customer` object.

---

### Products

#### `POST /v1/products` (`Admin`) → `201 Created`
Required: `id` (`u32`), `code` (max 24 bytes), `name` (max 64 bytes), `category` (`ProductCategory`), `ledger_id` (`u32`).
Optional: `annual_interest_rate_ppm` (`u32`, `10_000` = 1.00%, default `0`), `day_count` (default `"ACT_365"`), `min_balance_for_interest`, `monthly_maintenance_fee`, `transfer_fee_flat`, `transfer_fee_bps` (`u32`), `transfer_fee_min`, `transfer_fee_max`, `default_overdraft_limit`, `min_balance`, `max_single_debit`, `interest_gl_account_id`, `fee_income_gl_account_id`.

#### `GET /v1/products` (`Client`) → `200 OK`
Returns `{"products":[ ... ]}`.

#### `GET /v1/products/{id}` (`Client`) → `200 OK`
Returns the `Product` object (`404 ProductNotFound` if absent).

---

### Accounts & Statements

#### `POST /v1/accounts` (`Client` or `Admin`) → `201 Created`
Required: `id` (`u128`), `ledger_id` (`u32`).
Optional: `customer_id` (default `0`), `product_id` (default `0`), `account_type` (defaults from `product_id`, else `LIABILITY` for Client / `ASSET` for Admin), `flags` (defaults from `product_id`, else `1` for Client / `0` for Admin), `overdraft_limit`, `min_balance`, `max_single_debit`, `code` (`u16`, default `0`), `name` (max 48 bytes, default `""`).

> **Privilege separation**: Unprivileged `Client` callers can only create `LIABILITY` deposit accounts with `DEBITS_MUST_NOT_EXCEED_CREDITS`, zero system flags (`IS_SYSTEM_GL`, `SYSTEM_TRANSIT`, `MIGRATED`), and limits no looser than the product defaults. `ASSET` / `EQUITY` / `REVENUE` / `EXPENSE` and bank GL accounts require an `Admin` caller on `--admin-http-addr`.

Response:
```json
{
  "id":"2001","customer_id":"1001","ledger_id":1,"product_id":10,
  "account_type":"LIABILITY","flags":1,
  "debits_posted":"0","credits_posted":"1000000",
  "debits_pending":"0","credits_pending":"0",
  "posted_balance":"1000000","available_balance":"1000000",
  "overdraft_limit":"0","min_balance":"50000","max_single_debit":"0",
  "accrued_interest_nano":"0","last_accrual_day":0,"code":0,"name":"SAVINGS-2001"
}
```

#### `GET /v1/accounts/{id}` (`Client`) → `200 OK`
Returns the `Account` object (`404 AccountNotFound` if absent).

#### `PATCH /v1/accounts/{id}` (`Admin`) → `200 OK`
Updates any subset of `flags`, `overdraft_limit`, `min_balance`, `max_single_debit`. Returns the updated `Account` object.

#### `GET /v1/accounts/{id}/statement?from={ns}&to={ns}` (`Client`) → `200 OK`
Query params: `from` (`u64` UNIX ns, default `0`), `to` (`u64` UNIX ns, default `u64::MAX`).
Returns `account_id`, `ledger_id`, `currency`, `opening_balance`, `closing_balance`, `total_debits`, `total_credits`, `sha256_digest` (tamper-evident statement seal), and `entries[]` (`transfer_id`, `lsn`, `timestamp_ns`, `direction`, `counterparty_account_id`, `amount`, `running_balance`, `code`, `memo`). Returns `410 EvictedDataUnavailable` if historical transfers were evicted in `hybrid-cdc` mode (query PostgreSQL RYOW statement instead).

---

### Transfers

#### `POST /v1/transfers` (`Client`) → `200 OK`
Supports three request shapes:
1. **Single transfer**: `{ "id", "debit_account_id", "credit_account_id", "ledger_id", "amount", "pending_id"?, "timeout_secs"?, "code"?, "flags"?, "linked"?, "pending"?, "post_pending"?, "void_pending"?, "reversal"?, "balancing_debit"?, "bypass_min_balance"?, "memo"? }`
2. **Transfer with automatic product fee**: same fields + `"apply_product_fee": true`, `"fee_transfer_id": <u128>`.
3. **Atomic batch / linked chain** (up to `MAX_TRANSFER_BATCH_SIZE = 8192` legs): `{ "transfers": [ <TransferInput>, ... ] }`.

```bash
curl -X POST http://127.0.0.1:8080/v1/transfers \
  -H "Authorization: Bearer $ANVIL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"id":90001,"debit_account_id":2001,"credit_account_id":2002,"ledger_id":1,"amount":250000,"memo":"transfer"}'
```
Response (`results[]` entries have `outcome`: `"COMMITTED"`, `"IDEMPOTENT_EXISTS"`, or `"REJECTED"`, plus optional top-level `computed_fee` when `apply_product_fee: true`):
```json
{"results":[{"outcome":"COMMITTED","id":"90001","lsn":42,"amount":"250000","status":"POSTED"}]}
```

#### `GET /v1/transfers/{id}` (`Client`) → `200 OK`
Looks up a transfer across Hot RAM and Cold SSTables (`404 TransferNotFound`).

---

### Loans

#### `POST /v1/loans/disburse` (`Admin`) → `200 OK`
Required: `transfer_id`, `loan_account_id`, `target_account_id`, `amount`. Optional: `memo` (default `"LOAN DISBURSEMENT"`). Returns `TransferOutcomesResponse`.

#### `POST /v1/loans/repay` (`Client`) → `200 OK`
Required: `source_account_id`, `loan_account_id`. Optional: `principal_transfer_id`, `interest_transfer_id`, `principal_amount`, `interest_amount`, `memo` (default `"LOAN REPAYMENT"`). Returns `TransferOutcomesResponse`.

#### `POST /v1/loans/schedule` (`Client`) → `200 OK`
Required: `principal` (`u128`), `annual_rate_ppm` (`u32`), `term_months` (`u32`). Returns exact declining-balance amortization schedule (`total_payment`, `total_interest`, `installments[]`).

---

### Accounting, EOD, Integrity & Admin Operations

| Method | Path | Scope | Request Body | Response (`200`/`201`) |
|---|---|---|---|---|
| `GET` | `/v1/trial-balance` | Client | — | `as_of_lsn`, `generated_at_ns`, `all_balanced`, `ledgers[]` |
| `POST` | `/v1/eod` | Admin | Optional `business_day` (`u32` UTC days since Unix epoch `1970-01-01 = 0`, e.g. `timestamp_ns / 86_400_000_000_000`; default today UTC), `expire_pending_holds` (`true`), `accrue_interest` (`true`), `capitalize_interest` (`false`), `collect_maintenance_fees` (`false`), `create_snapshot` (`true`), `as_of_ts_ns` (`0`) | `EodReport` (`expired_pending_count`, `accrued_accounts_count`, `total_accrued_nano`, `capitalized_*`, `maintenance_fees_*`, `snapshot_lsn`?, `trial_balance`) |
| `POST` | `/v1/snapshots` | Admin | — (`{}`) | `201` `{"snapshot_path":"..."}` |
| `GET` | `/v1/integrity` | Admin | — | `ok`, `journal_reconciled`, `pending_reconciled`, `total_accounts_checked`, `total_transfers_checked`, `trial_balance` |
| `POST` | `/v1/admin/spill` | Admin | Optional `{"retain_recent": 0}` | `{"spilled_transfers": <u64>}` |
| `POST` | `/v1/admin/compact` | Admin | — | `{"compacted": <bool>, "new_table_id"?: <u64>}` |
| `POST` | `/v1/admin/prune-wal` | Admin | — | `{"pruned_segments": <u64>}` |
| `POST` | `/v1/admin/cdc-ack` | Admin | `{"lsn": <u64>}` | `{"cdc_acked_lsn": <u64>, "evicted_hot_transfers": <u64>}` |
| `POST` | `/v1/admin/promote` | Admin | `{"term": <u64>}` | `{"role": "PRIMARY", "term": <u64>}` |
| `GET` | `/v1/cluster/replicas` | Admin | — | `role`, `term`, `last_lsn`, `replicas[]` (`replica_id`, `acked_lsn`, `lag_lsn`) |

---

## 2. Cluster Gateway API (`anvil-router`, 26 Endpoints)

Fronts $N$ HA shard groups as the single unified client & operator entry point with full retail banking parity, online Virtual-Bucket sharding, cross-shard ACID 2PC, automatic Primary→Follower failover, optional PostgreSQL RYOW hybrid statements (`--pg-dsn` / `ANVIL_PG_DSN`), and consolidated trial balance.

### Client & Global Retail Endpoints

| Method | Path | Scope | Request Body / Params | Response |
|---|---|---|---|---|
| `GET` | `/health` | Public | — | `200` `{"status":"ok","service":"anvil-router","epoch":<u64>,"shard_count":<u64>,"strategy":"virtual_buckets"\|"modulo"\|"hash"}` |
| `GET` | `/metrics` | Client | — | `200` `RouterMetrics` (`service`, `epoch`, `shard_count`, `strategy`, aggregate `ledger_count`/`customer_count`/`product_count`/`total_*`, `shards[]` per-shard telemetry) |
| `GET` | `/v1/ledgers` | Client | — | `200` `{"ledgers":[{"ledger_id","currency","numeric","decimals"}]}` |
| `POST` | `/v1/customers` | Client | `id`, `name` (max 96B), optional `customer_type` (`"INDIVIDUAL"`), `kyc_tier` (default `"FULL"` on router), `external_ref` (max 48B), `daily_debit_limit` | `201` `{"id","name","status","daily_debit_limit"}` |
| `GET` | `/v1/customers/{id}` | Client | — | `200` `Customer` |
| `GET` | `/v1/products` | Client | — | `200` `{"products":[ Product, ... ]}` |
| `GET` | `/v1/products/{id}` | Client | — | `200` `Product` |
| `POST` | `/v1/accounts` | Client* | `id`, `ledger_id`, optional `customer_id`, `product_id`, `account_type` (defaults from `product_id`, else `LIABILITY`/`ASSET`), `flags`, `overdraft_limit`, `min_balance`, `max_single_debit`, `code`, `name` (max 48B), `shard_id` (*Admin only) | `201` `RouterAccount` (`id`, `shard_id`, `bucket`?, `ledger_id`, `account_type`, `flags`, `posted_balance`, `available_balance`, `name`) |
| `GET` | `/v1/accounts/{id}` | Client | — | `200` `RouterAccount` |
| `GET` | `/v1/accounts/{id}/statement` | Client | Query `?from={ns}&to={ns}` | `200` `AccountStatement` (owning shard Hot RAM + Cold SSTables, or automatic cross-migration **RYOW Hybrid Statement** when `--pg-dsn`/`ANVIL_PG_DSN` is configured; `410 EvictedDataUnavailable` if evicted without PG) |
| `POST` | `/v1/transfers` | Client | Single `TransferInput` (supports boolean convenience flags & `pending_id` omission on single-shard `POST_PENDING`/`VOID_PENDING`/`REVERSAL`), `apply_product_fee: true` + `fee_transfer_id` (same-shard), or batch `{"transfers":[...]}` (up to 8,192 legs; atomic `LINKED` when same-shard, `400` if `LINKED` spans shards) | `200` `RouterTransferResponse` (single) or `TransferOutcomesResponse` (fee/batch) |
| `GET` | `/v1/transfers/{id}` | Client | — | `200` `Transfer` (checks `CoordinatorLog` 2PC & local routes, shards Hot RAM + Cold SSTables, and optional PostgreSQL `anvil_transfers`) |
| `POST` | `/v1/loans/repay` | Client | Same fields as `anvil-server` `POST /v1/loans/repay` (`source_account_id` and `loan_account_id` must reside on the same shard) | `200` `TransferOutcomesResponse` |
| `POST` | `/v1/loans/schedule` | Client | `{"principal","annual_rate_ppm","term_months"}` (`term_months`: `1..=600`) | `200` `LoanAmortizationSchedule` |
| `GET` | `/v1/trial-balance` | Client | — | `200` `shard_count`, `all_shards_locally_balanced`, `all_globally_balanced`, `ledgers[]` (includes `transit_gl_posted_net`, `transit_gl_pending_net`) |

### Cluster & Retail Admin Endpoints (`--admin-http-addr`)

| Method | Path | Scope | Request Body | Response |
|---|---|---|---|---|
| `GET` | `/v1/cluster/topology` | Admin | — | `200` `epoch`, `strategy`, `num_buckets`, `shard_count`, `bucket_counts[]`, `shards[]` (`shard_id`, `term`, `active_primary_idx`, `active_addr`, `replicas[]`) |
| `POST` | `/v1/ledgers` | Admin | `{"ledger_id": <u32>, "currency": "IDR", "numeric"?: <u16>, "decimals"?: <0..=8>}` | `201` `{"ledger_id","currency","shards_provisioned"}` |
| `PATCH` | `/v1/customers/{id}` | Admin | Optional `status`, `kyc_tier`, `daily_debit_limit` (broadcast across all shards) | `200` `Customer` |
| `POST` | `/v1/products` | Admin | Same fields as `anvil-server` `POST /v1/products` (broadcast across all shards; product GLs must exist on every shard) | `201` `{"id","code","name","ledger_id"}` |
| `PATCH` | `/v1/accounts/{id}` | Admin | Optional `flags` (forbids `SYSTEM_TRANSIT`/`MIGRATED`), `overdraft_limit`, `min_balance`, `max_single_debit` | `200` `RouterAccount` |
| `POST` | `/v1/loans/disburse` | Admin | Same fields as `anvil-server` `POST /v1/loans/disburse` (`loan_account_id` and `target_account_id` must reside on the same shard) | `200` `TransferOutcomesResponse` |
| `POST` | `/v1/admin/shards` | Admin | `{"addr": "host:port"}` or `{"replicas": ["p:7000","f1:7000"]}` (forbids `tls_server_name`; subject to `--allowed-shard-ips`) | `201` `{"shard_id","shard_count","epoch"}` |
| `POST` | `/v1/admin/rebalance` | Admin | `{}` | `200` `{"moved_buckets","migrated_accounts","total_balance_moved","epoch","per_shard_bucket_counts"}` |
| `POST` | `/v1/admin/migrate-bucket` | Admin | `{"bucket": <u16>, "target_shard": <usize>}` | `200` `{"bucket","source_shard","target_shard","migrated_accounts","total_balance_moved","epoch"}` |
| `POST` | `/v1/admin/failover` | Admin | `{"shard_id": <usize>, "force"?: <bool>}` | `200` `{"changed": true, "shard_id", "old_primary_idx", "new_primary_idx", "new_term", "promoted_lsn", "epoch"}` or `{"changed": false, "shard_id"}` |
| `POST` | `/v1/admin/recover-2pc` | Admin | `{}` | `200` `{"committed_recovered","aborted_recovered","migration_recovered"}` |

---

## 3. Error Codes (`ErrorCode` → HTTP Status)

| HTTP | Codes |
|---:|---|
| **400** | `1000 InvalidInput`, `1002 InvalidCurrency`, `1003 InvalidTimestamp`, `1004 BatchEmpty`, `1005 BatchTooLarge`, `1302 ProductMismatch`, `1403 SameAccountTransfer`, `1404 LedgerMismatch`, `1501 ZeroAmountTransfer`, `1505 PostAmountExceedsPending`, `1507 InvalidTransferFlags`, `1509 UnclosedLinkedChain`, `1800 ProtocolError` |
| **401** | `1808 Unauthorized` |
| **403** | `1412 ReservedSystemAccount`, `1511 ReservedSystemCode`, `1809 Forbidden` |
| **404** | `1200 CustomerNotFound`, `1300 ProductNotFound`, `1400 AccountNotFound`, `1500 TransferNotFound`, `1802 NotFound` |
| **409** | `1100 AlreadyExists`, `1101 IdempotencyConflict`, `1102 IdempotencyWindowExpired`, `1410 AccountHasNonZeroBalance`, `1411 AccountHasPendingTransfers`, `1413 AccountMigrated`, `1503 TransferAlreadySettled`, `1506 TransferAlreadyReversed`, `1600 InterestAlreadyAccrued`, `1804 FencedTerm`, `1807 CrossShardAborted` |
| **410** | `1707 EvictedDataUnavailable` |
| **422** | `1201 CustomerInactive`, `1202 KycLimitExceeded`, `1301 ProductInactive`, `1401 AccountFrozen`, `1402 AccountClosed`, `1405 InsufficientFunds`, `1406 ExceedsCredits`, `1407 ExceedsDebits`, `1408 MinimumBalanceViolation`, `1409 SingleDebitLimitExceeded`, `1502 TransferNotPending`, `1504 TransferExpired`, `1508 LinkedTransferFailed`, `1510 ReversalNotAllowed`, `1601 FeeCalculationFailed` |
| **429** | `1810 TooManyRequests` |
| **500** | `1001 ArithmeticOverflow`, `1602 TrialBalanceImbalance`, `1700 StorageIo`, `1701 ChecksumMismatch`, `1702 HashChainBroken`, `1703 CorruptRecord`, `1704 CorruptSnapshot`, `1705 LockContention`, `1706 IntegrityViolation` |
| **503** | `1801 EngineShuttingDown`, `1803 NotLeader`, `1805 QuorumTimeout`, `1806 ShardUnavailable` |

---

## 4. Binary TCP Wire Protocol (`:7000`)

Length-prefixed framed binary RPC (`24`-byte header + payload, optional Post-Quantum TLS 1.3 / mTLS, opcodes `1..=40` in [src/protocol/binary.rs](src/protocol/binary.rs)):

- **Session & Core**: `1 Ping`, `23 Authenticate`, `11 TrialBalance`, `14 Metrics`, `13 VerifyIntegrity`, `12 RunEod`, `15 CreateSnapshot`
- **Entities, Statements, Transfers & Loans**: `2 RegisterLedger`, `27 ListLedgers`, `3 CreateCustomer`, `4 GetCustomer`, `28 ListCustomers`, `34 ListCustomersPage`, `35 UpdateCustomer`, `5 CreateProduct`, `6 GetProduct`, `29 ListProducts`, `7 CreateAccount`, `8 GetAccount`, `25 UpdateAccount`, `26 ListAccounts`, `33 ListAccountsPage`, `37 GetAccountStatement`, `9 SubmitTransfers`, `10 GetTransfer`, `24 SubmitSystemTransfers`, `31 SubmitCrossShardTransfers`, `32 UpsertMigratedAccount`, `38 DisburseLoan`, `39 RepayLoan`, `40 SubmitTransferWithFee`
- **Replication, Cold Storage & CDC**: `16 FetchWalFrames`, `17 PromoteToPrimary`, `30 DemoteToFollower`, `36 FollowLeader`, `18 SpillColdStorage`, `19 CompactColdStorage`, `20 PruneWal`, `21 AckCdcLsn`, `22 GetHotTransfersAfterLsn`
