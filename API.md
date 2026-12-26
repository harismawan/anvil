# Anvil HTTP/1.1 & Binary API Reference

Machine-readable OpenAPI 3.1 specification: **[docs/openapi.yaml](docs/openapi.yaml)**

Anvil exposes two HTTP/1.1 JSON surfaces — single-node/shard **`anvil-server`** (29 endpoints) and cluster gateway **`anvil-router`** (26 endpoints, providing full client & retail banking parity across $N$ HA shards) — plus an internal CRC32C-verified **Binary TCP** wire protocol (`:7000`, 40 opcodes).

## Table of Contents

- [Conventions & Security Planes](#conventions--security-planes)
- [Choosing `anvil-server` vs `anvil-router`](#choosing-anvil-server-vs-anvil-router)
- [Enums, Bitmask Flags & Transfer Codes](#enums-bitmask-flags--transfer-codes)
- [1. Single-Node / Shard API (`anvil-server`, 29 Endpoints)](#1-single-node--shard-api-anvil-server-29-endpoints)
  - [Health & Metrics](#health--metrics)
  - [Ledgers](#ledgers)
  - [Customers (CIF)](#customers-cif)
  - [Products](#products)
  - [Accounts & Statements](#accounts--statements)
  - [Transfers](#transfers)
  - [Loans](#loans)
  - [Accounting, EOD, Snapshots & Integrity](#accounting-eod-snapshots--integrity)
  - [Storage, CDC & Replication Admin](#storage-cdc--replication-admin)
- [2. Cluster Gateway API (`anvil-router`, 26 Endpoints)](#2-cluster-gateway-api-anvil-router-26-endpoints)
  - [Router Health & Cluster Metrics](#router-health--cluster-metrics)
  - [Cluster Ledgers, Customers & Products](#cluster-ledgers-customers--products)
  - [Cluster Accounts & Hybrid RYOW Statements](#cluster-accounts--hybrid-ryow-statements)
  - [Cluster Transfers (Intra-Shard, 2PC, Fee & Batch)](#cluster-transfers-intra-shard-2pc-fee--batch)
  - [Cluster Loans & Consolidated Trial Balance](#cluster-loans--consolidated-trial-balance)
  - [Cluster Topology & Operations Admin](#cluster-topology--operations-admin)
- [3. Error Codes (`ErrorCode` → HTTP Status)](#3-error-codes-errorcode--http-status)
- [4. Binary TCP Wire Protocol (`:7000`)](#4-binary-tcp-wire-protocol-7000)

---

## Conventions & Security Planes

### Authentication & Listener Isolation

| Scope | Required Header | Default Listener | Behavior |
|---|---|---|---|
| `Public` | None | `--http-addr` (`:8080`) | Always accessible (`GET /health`) |
| `Client` | `Authorization: Bearer <ANVIL_API_TOKEN>` (or `<ANVIL_ADMIN_TOKEN>`) | `--http-addr` (`:8080`) | Client banking endpoints; missing token → `401`, wrong/insufficient token → `403` |
| `Admin` | `Authorization: Bearer <ANVIL_ADMIN_TOKEN>` | `--admin-http-addr` (`:9090` in Docker/K8s) | Rejected with `403 Forbidden` unless called on a listener with admin routes enabled |

- When no auth tokens are configured on a listener, requests are accepted unauthenticated (**local development only** — always configure tokens and TLS 1.3/mTLS in production).
- In multi-shard deployments, enforce **token-plane isolation**: external clients hold only `ANVIL_API_TOKEN` against `anvil-router`; backend `anvil-server` shards omit `ANVIL_API_TOKEN` and accept only internal `ANVIL_SHARD_ADMIN_TOKEN` / `ANVIL_REPLICATION_TOKEN`.

### Exact Monetary & 128-Bit Integer Encoding

- All monetary amounts are exact integer **minor units** (e.g. `1000000` = Rp 10,000.00 when `decimals = 2`) — never floating point.
- All `u128` / `i128` fields in **responses** are serialized as decimal strings (e.g. `"1000000"`) so 64-bit JSON parsers (JavaScript, jq, etc.) never lose precision above $2^{53}-1$.
- In **requests**, `u128` fields accept either an exact non-negative JSON integer (`1000000`) or a canonical ASCII decimal string (`"1000000"`). Leading zeros, signs, decimals, and whitespace are rejected with `400 InvalidInput`.
- Timestamps use UNIX epoch **nanoseconds** (`u64`); `business_day` uses UTC days since `1970-01-01` (`timestamp_ns / 86_400_000_000_000`).

### HTTP/1.1 Hardening

- Send `Content-Type: application/json` for all JSON request bodies (max body size `4 MiB`, max transfer batch `8,192` legs).
- Duplicate JSON object keys, `Transfer-Encoding` (chunked), duplicate `Content-Length` / `Authorization` headers, bodies on `GET` requests, and paths containing `//` or `..` are rejected fail-closed (`400` / `413` / `501`).

### Error Envelopes

**`anvil-server` error response:**

```json
{
  "error_code": 1405,
  "error": "InsufficientFunds",
  "message": "account 2001 has insufficient available balance"
}
```

**`anvil-router` error response:**

```json
{
  "error": {
    "code": 1405,
    "message": "account 2001 has insufficient available balance"
  }
}
```

---

## Choosing `anvil-server` vs `anvil-router`

| Behavior | `anvil-server` (Single Node / Shard) | `anvil-router` (Multi-Shard Gateway) |
|---|---|---|
| Target use case | Single-node appliance or direct shard operator API | Production multi-shard cluster entry point |
| Error JSON envelope | `error_code`, `error`, `message` | `error.code`, `error.message` |
| `POST /v1/ledgers` response | `ledger_id`, `currency`, `decimals` | `ledger_id`, `currency`, `shards_provisioned` |
| `POST /v1/customers` default `kyc_tier` & response | Default `"BASIC"`, returns full `Customer` | Default `"FULL"`, returns compact summary (`id`, `name`, `status`, `daily_debit_limit`) |
| `POST /v1/products` response | Full `Product` | Compact summary (`id`, `code`, `name`, `ledger_id`) |
| Account response shape | Full 19-field `Account` | `RouterAccount` (adds `shard_id` & optional `bucket`) |
| Single `POST /v1/transfers` response | `results[]` array | `mode` (`local` \| `cross_shard_committed` \| `cross_shard_aborted`) |
| Batch / fee `POST /v1/transfers` response | `computed_fee`? + `results[]` | `computed_fee`? + `results[]` (identical) |
| Statements (`GET /v1/accounts/{id}/statement`) | Local Hot RAM + Cold SSTables | Owning shard Hot+Cold, or automatic cross-migration **PostgreSQL RYOW** when `--pg-dsn`/`ANVIL_PG_DSN` is set |
| Trial balance (`GET /v1/trial-balance`) | Single-node GAAP trial balance | Consolidated cluster trial balance with `transit_gl_posted_net` & `transit_gl_pending_net` |

---

## Enums, Bitmask Flags & Transfer Codes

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

Combine multiple flags by bitwise OR (e.g. `1 | 8 = 9` for deposit account with outbound debits frozen).

| Bit | Value | Constant | Description |
|---:|---:|---|---|
| `1 << 0` | `1` | `DEBITS_MUST_NOT_EXCEED_CREDITS` | Deposit account: `debits_posted + debits_pending <= credits_posted + overdraft_limit` |
| `1 << 1` | `2` | `CREDITS_MUST_NOT_EXCEED_DEBITS` | Loan account: `credits_posted + credits_pending <= debits_posted` |
| `1 << 2` | `4` | `FROZEN` | Blocks both debits and credits (AML / compliance hold) |
| `1 << 3` | `8` | `DEBIT_FROZEN` | Blocks outbound debits; allows incoming credits |
| `1 << 4` | `16` | `CREDIT_FROZEN` | Blocks incoming credits; allows outbound debits |
| `1 << 5` | `32` | `CLOSED` | Permanently closed (requires zero balance & zero pending holds) |
| `1 << 6` | `64` | `IS_SYSTEM_GL` | Internal bank GL account (`Admin` / `System` only) |
| `1 << 7` | `128` | `SYSTEM_TRANSIT` | Cross-shard 2PC transit GL (`Admin` / `System` only) |
| `1 << 8` | `256` | `MIGRATED` | Account ownership migrated to another shard (`Admin` / `System` only) |

### `TransferFlags` Bitmask (`u32`) & Convenience Booleans

On both `anvil-server` and `anvil-router` `POST /v1/transfers`, flags can be passed via the integer `flags` bitmask **or** boolean fields (`linked`, `pending`, `post_pending`, `void_pending`, `reversal`, `balancing_debit`, `bypass_min_balance`). Both are OR-ed together.

| Bit | Value | Constant | Convenience Boolean | Description |
|---:|---:|---|---|---|
| `1 << 0` | `1` | `LINKED` | `linked` | Atomically chains this leg with the next leg in a batch |
| `1 << 1` | `2` | `PENDING` | `pending` | Two-phase Phase 1: reserves funds in pending buckets |
| `1 << 2` | `4` | `POST_PENDING` | `post_pending` | Two-phase Phase 2a: settles `pending_id` (full or partial `amount`) |
| `1 << 3` | `8` | `VOID_PENDING` | `void_pending` | Two-phase Phase 2b: cancels `pending_id` and releases hold |
| `1 << 4` | `16` | `REVERSAL` | `reversal` | Reverses posted transfer `pending_id` via immutable contra-entry |
| `1 << 5` | `32` | `BALANCING_DEBIT` | `balancing_debit` | Caps amount to debit account's maximum debitable balance |
| `1 << 6` | `64` | `BALANCING_CREDIT` | *(bitmask only)* | Caps amount to credit account's maximum creditable capacity |
| `1 << 7` | `128` | `BYPASS_MIN_BALANCE` | `bypass_min_balance` | Allows debiting below `min_balance` |
| `1 << 8` | `256` | `SYSTEM_EXEMPT_LIMITS` | *(response only)* | Internal marker for system transfers exempt from KYC daily limits |
| `1 << 9` | `512` | `LINKED_MEMBER` | *(response only)* | Internal marker set on every leg of a multi-leg `LINKED` chain |

### `transfer_code` Constants (`u16`)

| Code | Name | Client-Allowed | Notes |
|---:|---|---|---|
| `1` | `STANDARD` | Yes *(default)* | General-purpose transfer |
| `2` | `CASH_DEPOSIT` | Yes | Teller / ATM cash deposit |
| `3` | `CASH_WITHDRAWAL` | Yes | Teller / ATM cash withdrawal |
| `4` | `INTERNAL_TRANSFER` | Yes | Book transfer between internal accounts |
| `5` | `FEE` | System only | Rejected on Client origin (`403 ReservedSystemCode`); use `apply_product_fee` |
| `6` | `INTEREST_CREDIT` | System only | EOD interest capitalization |
| `7` | `INTEREST_DEBIT` | System only | EOD interest charge |
| `8` | `LOAN_DISBURSEMENT` | System only | Use `POST /v1/loans/disburse` (`Admin`) |
| `9` | `LOAN_REPAYMENT_PRINCIPAL` | Yes | Loan principal repayment |
| `10` | `LOAN_REPAYMENT_INTEREST` | Yes | Loan interest repayment |
| `11` | `REVERSAL` | Yes | Contra-entry reversal |
| `12` | `FX_SETTLEMENT` | Yes | Multi-leg FX settlement |
| `13` | `MAINTENANCE_FEE` | System only | EOD monthly maintenance fee |
| `14` | `ADJUSTMENT` | Yes | Manual accounting adjustment |
| `15` | `SHARD_MIGRATION` | System only | Virtual-bucket account migration |

---

## 1. Single-Node / Shard API (`anvil-server`, 29 Endpoints)

### Health & Metrics

#### `GET /health`
- **Scope:** `Public` | **Status:** `200 OK` (healthy) or `503 Service Unavailable` (WAL poisoned)

Response (`200 OK`):

```json
{
  "status": "ok",
  "wal_poisoned": false,
  "last_lsn": 128,
  "head_hash": "a3f19c8e0b2d4a7761f0e8c92b4d5a12c3e4f5a6b7c8d9e0f1a2b3c4d5e6f708"
}
```

Response (`503 Service Unavailable`, when WAL durability failed):

```json
{
  "status": "unhealthy",
  "wal_poisoned": true,
  "last_lsn": 128,
  "head_hash": "a3f19c8e0b2d4a7761f0e8c92b4d5a12c3e4f5a6b7c8d9e0f1a2b3c4d5e6f708"
}
```

---

#### `GET /metrics`
- **Scope:** `Client` | **Status:** `200 OK`
- Returns full engine, WAL, group-commit, ColdStore, replication, and Hybrid CDC telemetry.

Response (`200 OK`):

```json
{
  "last_lsn": 15420,
  "head_hash": "7c9e2a1f4b8d0e3c5a6f1b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5",
  "role": "PRIMARY",
  "term": 1,
  "ledger_count": 2,
  "customer_count": 1250,
  "product_count": 4,
  "account_count": 2510,
  "transfer_count": 15400,
  "hot_transfer_count": 5400,
  "cold_transfer_count": 0,
  "cold_table_count": 0,
  "cold_index_memory_bytes": 0,
  "cdc_acked_lsn": 15420,
  "evicted_through_lsn": 10020,
  "evicted_transfer_count": 10000,
  "open_pending_count": 12,
  "wal_batches_committed": 3850,
  "group_commits_merged": 2140,
  "snapshots_created": 3
}
```

---

### Ledgers

#### `POST /v1/ledgers`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `201 Created`
- Registers an isolated currency ledger. The 6 built-in ISO-4217 codes (`IDR`, `USD`, `EUR`, `SGD`, `JPY`, `GBP`) only require `ledger_id` and `currency`. Custom currencies can additionally specify `numeric` (`u16`) and `decimals` (`u8`, `0..=8`, default `2`).

Request (built-in currency):

```json
{
  "ledger_id": 1,
  "currency": "IDR"
}
```

Request (custom currency):

```json
{
  "ledger_id": 2,
  "currency": "MYR",
  "numeric": 458,
  "decimals": 2
}
```

Response (`201 Created`):

```json
{
  "ledger_id": 1,
  "currency": "IDR",
  "decimals": 2
}
```

---

#### `GET /v1/ledgers`
- **Scope:** `Client` | **Status:** `200 OK`

Response (`200 OK`):

```json
{
  "ledgers": [
    {
      "ledger_id": 1,
      "currency": "IDR",
      "numeric": 360,
      "decimals": 2
    },
    {
      "ledger_id": 2,
      "currency": "USD",
      "numeric": 840,
      "decimals": 2
    }
  ]
}
```

---

### Customers (CIF)

#### `POST /v1/customers`
- **Scope:** `Client` | **Status:** `201 Created`
- **Required:** `id` (`u128`), `name` (max 96 bytes).
- **Optional:** `customer_type` (default `"INDIVIDUAL"`), `kyc_tier` (default `"BASIC"` on `anvil-server`), `external_ref` (max 48 bytes, default `""`), `daily_debit_limit` (`u128`, default `0` = unlimited).

Request:

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "FULL",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "5000000000"
}
```

Response (`201 Created`):

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "FULL",
  "status": "ACTIVE",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "5000000000",
  "created_at_ns": 1766700000000000000,
  "updated_at_ns": 1766700000000000000
}
```

---

#### `GET /v1/customers/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 CustomerNotFound` if absent)

Response (`200 OK`):

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "FULL",
  "status": "ACTIVE",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "5000000000",
  "created_at_ns": 1766700000000000000,
  "updated_at_ns": 1766700000000000000
}
```

---

#### `PATCH /v1/customers/{id}`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Updates any subset of `status`, `kyc_tier`, and `daily_debit_limit`.

Request:

```json
{
  "status": "ACTIVE",
  "kyc_tier": "ENHANCED",
  "daily_debit_limit": "10000000000"
}
```

Response (`200 OK`):

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "ENHANCED",
  "status": "ACTIVE",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "10000000000",
  "created_at_ns": 1766700000000000000,
  "updated_at_ns": 1766703600000000000
}
```

---

### Products

#### `POST /v1/products`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `201 Created`
- **Required:** `id` (`u32`), `code` (max 24 bytes), `name` (max 64 bytes), `category` (`ProductCategory`), `ledger_id` (`u32`).
- **Optional:** `annual_interest_rate_ppm` (`u32`, `10000` = 1.00%, default `0`), `day_count` (default `"ACT_365"`), `min_balance_for_interest`, `monthly_maintenance_fee`, `transfer_fee_flat`, `transfer_fee_bps` (`u32`, `100` = 1.00%), `transfer_fee_min`, `transfer_fee_max`, `default_overdraft_limit`, `min_balance`, `max_single_debit`, `interest_gl_account_id`, `fee_income_gl_account_id`.

Request:

```json
{
  "id": 10,
  "code": "SAV-GOLD",
  "name": "Gold Retail Savings",
  "category": "SAVINGS",
  "ledger_id": 1,
  "annual_interest_rate_ppm": 35000,
  "day_count": "ACT_365",
  "min_balance_for_interest": "10000000",
  "monthly_maintenance_fee": "1500000",
  "transfer_fee_flat": "250000",
  "transfer_fee_bps": 10,
  "transfer_fee_min": "250000",
  "transfer_fee_max": "2500000",
  "default_overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "2500000000",
  "interest_gl_account_id": "100",
  "fee_income_gl_account_id": "101"
}
```

Response (`201 Created`):

```json
{
  "id": 10,
  "code": "SAV-GOLD",
  "name": "Gold Retail Savings",
  "category": "SAVINGS",
  "ledger_id": 1,
  "status": "ACTIVE",
  "annual_interest_rate_ppm": 35000,
  "day_count": "ACT_365",
  "min_balance_for_interest": "10000000",
  "monthly_maintenance_fee": "1500000",
  "transfer_fee_flat": "250000",
  "transfer_fee_bps": 10,
  "transfer_fee_min": "250000",
  "transfer_fee_max": "2500000",
  "default_overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "2500000000",
  "interest_gl_account_id": "100",
  "fee_income_gl_account_id": "101"
}
```

---

#### `GET /v1/products`
- **Scope:** `Client` | **Status:** `200 OK`

Response (`200 OK`):

```json
{
  "products": [
    {
      "id": 10,
      "code": "SAV-GOLD",
      "name": "Gold Retail Savings",
      "category": "SAVINGS",
      "ledger_id": 1,
      "status": "ACTIVE",
      "annual_interest_rate_ppm": 35000,
      "day_count": "ACT_365",
      "min_balance_for_interest": "10000000",
      "monthly_maintenance_fee": "1500000",
      "transfer_fee_flat": "250000",
      "transfer_fee_bps": 10,
      "transfer_fee_min": "250000",
      "transfer_fee_max": "2500000",
      "default_overdraft_limit": "0",
      "min_balance": "5000000",
      "max_single_debit": "2500000000",
      "interest_gl_account_id": "100",
      "fee_income_gl_account_id": "101"
    }
  ]
}
```

---

#### `GET /v1/products/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 ProductNotFound` if absent)

Response (`200 OK`):

```json
{
  "id": 10,
  "code": "SAV-GOLD",
  "name": "Gold Retail Savings",
  "category": "SAVINGS",
  "ledger_id": 1,
  "status": "ACTIVE",
  "annual_interest_rate_ppm": 35000,
  "day_count": "ACT_365",
  "min_balance_for_interest": "10000000",
  "monthly_maintenance_fee": "1500000",
  "transfer_fee_flat": "250000",
  "transfer_fee_bps": 10,
  "transfer_fee_min": "250000",
  "transfer_fee_max": "2500000",
  "default_overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "2500000000",
  "interest_gl_account_id": "100",
  "fee_income_gl_account_id": "101"
}
```

---

### Accounts & Statements

#### `POST /v1/accounts`
- **Scope:** `Client` or `Admin` | **Status:** `201 Created`
- **Required:** `id` (`u128`), `ledger_id` (`u32`).
- **Optional:** `customer_id` (default `0`), `product_id` (default `0`), `account_type` (defaults from `product_id`, else `LIABILITY` for Client / `ASSET` for Admin), `flags` (defaults from `product_id`, else `1` for Client / `0` for Admin), `overdraft_limit`, `min_balance`, `max_single_debit`, `code` (`u16`, default `0`), `name` (max 48 bytes, default `""`).
- **Privilege separation:** Unprivileged `Client` callers may only open `LIABILITY` deposit accounts with `DEBITS_MUST_NOT_EXCEED_CREDITS` (`flags = 1`), zero system flags (`IS_SYSTEM_GL`, `SYSTEM_TRANSIT`, `MIGRATED`), and limits no looser than product defaults. `ASSET`/`EQUITY`/`REVENUE`/`EXPENSE` and internal bank GL accounts require an `Admin` caller on `--admin-http-addr`.

Request (Client deposit account):

```json
{
  "id": "2001",
  "customer_id": "1001",
  "ledger_id": 1,
  "product_id": 10,
  "account_type": "LIABILITY",
  "flags": 1,
  "min_balance": "5000000",
  "name": "SAVINGS-2001"
}
```

Response (`201 Created`):

```json
{
  "id": "2001",
  "customer_id": "1001",
  "ledger_id": 1,
  "product_id": 10,
  "account_type": "LIABILITY",
  "flags": 1,
  "debits_posted": "0",
  "credits_posted": "100000000",
  "debits_pending": "0",
  "credits_pending": "0",
  "posted_balance": "100000000",
  "available_balance": "100000000",
  "overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "2500000000",
  "accrued_interest_nano": "0",
  "last_accrual_day": 0,
  "code": 0,
  "name": "SAVINGS-2001"
}
```

---

#### `GET /v1/accounts/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 AccountNotFound` if absent)
- Returns the full 19-field `Account` object shown above.

---

#### `PATCH /v1/accounts/{id}`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Updates any subset of `flags`, `overdraft_limit`, `min_balance`, and `max_single_debit`.

Request (freeze outbound debits and raise single-debit cap):

```json
{
  "flags": 9,
  "overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "5000000000"
}
```

Response (`200 OK`):

```json
{
  "id": "2001",
  "customer_id": "1001",
  "ledger_id": 1,
  "product_id": 10,
  "account_type": "LIABILITY",
  "flags": 9,
  "debits_posted": "0",
  "credits_posted": "100000000",
  "debits_pending": "0",
  "credits_pending": "0",
  "posted_balance": "100000000",
  "available_balance": "100000000",
  "overdraft_limit": "0",
  "min_balance": "5000000",
  "max_single_debit": "5000000000",
  "accrued_interest_nano": "0",
  "last_accrual_day": 0,
  "code": 0,
  "name": "SAVINGS-2001"
}
```

---

#### `GET /v1/accounts/{id}/statement?from={ns}&to={ns}`
- **Scope:** `Client` | **Status:** `200 OK` (or `410 EvictedDataUnavailable` if older history was evicted in `hybrid-cdc` mode — query via `anvil-router` with PostgreSQL RYOW enabled instead)
- **Query Params:** `from` (`u64` UNIX ns, default `0`), `to` (`u64` UNIX ns, default `u64::MAX`).

Response (`200 OK`):

```json
{
  "account_id": "2001",
  "ledger_id": 1,
  "currency": "IDR",
  "opening_balance": "100000000",
  "closing_balance": "74750000",
  "total_debits": "25250000",
  "total_credits": "0",
  "sha256_digest": "9b1a4c2d8e7f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b",
  "entries": [
    {
      "transfer_id": "90001",
      "lsn": 42,
      "timestamp_ns": 1766701200000000000,
      "direction": "DEBIT",
      "counterparty_account_id": "2002",
      "amount": "25000000",
      "running_balance": "75000000",
      "code": 1,
      "memo": "Invoice #INV-2026-01"
    },
    {
      "transfer_id": "90002",
      "lsn": 42,
      "timestamp_ns": 1766701200000000000,
      "direction": "DEBIT",
      "counterparty_account_id": "101",
      "amount": "250000",
      "running_balance": "74750000",
      "code": 5,
      "memo": "TRANSFER FEE"
    }
  ]
}
```

---

### Transfers

#### `POST /v1/transfers`
- **Scope:** `Client` | **Status:** `200 OK`
- Supports **three request shapes**:
  1. **Single transfer** (standard, two-phase `pending` / `post_pending` / `void_pending`, or `reversal`)
  2. **Single transfer with automatic product fee** (`apply_product_fee: true` + `fee_transfer_id`)
  3. **Atomic batch / `LINKED` multi-leg chain** (root `transfers` array, up to `8,192` legs)

**Shape 1A — Single Standard Transfer Request:**

```json
{
  "id": "90001",
  "debit_account_id": "2001",
  "credit_account_id": "2002",
  "ledger_id": 1,
  "amount": "25000000",
  "code": 1,
  "memo": "Invoice #INV-2026-01"
}
```

Response (`200 OK`, Shape 1A):

```json
{
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "90001",
      "lsn": 42,
      "amount": "25000000",
      "status": "POSTED"
    }
  ]
}
```

**Shape 1B — Two-Phase Hold (`PENDING`), Partial Settlement (`POST_PENDING`), Cancel (`VOID_PENDING`), and Reversal (`REVERSAL`):**

```json
{
  "id": "90100",
  "debit_account_id": "2001",
  "credit_account_id": "2002",
  "ledger_id": 1,
  "amount": "10000000",
  "pending": true,
  "timeout_secs": 3600,
  "memo": "Card pre-auth hold"
}
```

```json
{
  "id": "90101",
  "pending_id": "90100",
  "debit_account_id": "2001",
  "credit_account_id": "2002",
  "ledger_id": 1,
  "amount": "8500000",
  "post_pending": true,
  "memo": "Final capture (releases 1,500,000 unused hold)"
}
```

```json
{
  "id": "90102",
  "pending_id": "90100",
  "void_pending": true,
  "memo": "Cancel pre-auth hold"
}
```

```json
{
  "id": "90103",
  "pending_id": "90001",
  "reversal": true,
  "memo": "Refund duplicate payment"
}
```

**Shape 2 — Single Transfer with Automatic Product Fee Request:**

```json
{
  "id": "90200",
  "debit_account_id": "2001",
  "credit_account_id": "2002",
  "ledger_id": 1,
  "amount": "25000000",
  "apply_product_fee": true,
  "fee_transfer_id": "90201",
  "memo": "Transfer with product fee"
}
```

Response (`200 OK`, Shape 2 with `computed_fee`):

```json
{
  "computed_fee": "250000",
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "90200",
      "lsn": 43,
      "amount": "25000000",
      "status": "POSTED"
    },
    {
      "outcome": "COMMITTED",
      "id": "90201",
      "lsn": 43,
      "amount": "250000",
      "status": "POSTED"
    }
  ]
}
```

**Shape 3 — Atomic Batch / Multi-Leg `LINKED` Chain Request:**

```json
{
  "transfers": [
    {
      "id": "90301",
      "debit_account_id": "2001",
      "credit_account_id": "2002",
      "ledger_id": 1,
      "amount": "15000000",
      "linked": true,
      "memo": "Split leg 1"
    },
    {
      "id": "90302",
      "debit_account_id": "2001",
      "credit_account_id": "2003",
      "ledger_id": 1,
      "amount": "5000000",
      "memo": "Split leg 2 (closes linked chain)"
    }
  ]
}
```

Response (`200 OK`, showing all three possible per-leg `outcome` shapes: `COMMITTED`, `IDEMPOTENT_EXISTS`, and `REJECTED`):

```json
{
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "90301",
      "lsn": 44,
      "amount": "15000000",
      "status": "POSTED"
    },
    {
      "outcome": "IDEMPOTENT_EXISTS",
      "id": "90302",
      "lsn": 44,
      "amount": "5000000",
      "status": "POSTED"
    },
    {
      "outcome": "REJECTED",
      "id": "90303",
      "error_code": 1405,
      "error": "InsufficientFunds",
      "message": "insufficient available funds on debit account 2001"
    }
  ]
}
```

---

#### `GET /v1/transfers/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 TransferNotFound` if absent)
- Searches Hot RAM first, then Cold SSTables (in `cold-sstable` mode).

Response (`200 OK`):

```json
{
  "id": "90001",
  "debit_account_id": "2001",
  "credit_account_id": "2002",
  "ledger_id": 1,
  "amount": "25000000",
  "pending_id": "0",
  "code": 1,
  "flags": 0,
  "status": "POSTED",
  "lsn": 42,
  "timestamp_ns": 1766701200000000000,
  "memo": "Invoice #INV-2026-01"
}
```

---

### Loans

#### `POST /v1/loans/disburse`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- **Required:** `transfer_id`, `loan_account_id`, `target_account_id`, `amount`.
- **Optional:** `memo` (default `"LOAN DISBURSEMENT"`).

Request:

```json
{
  "transfer_id": "91001",
  "loan_account_id": "3001",
  "target_account_id": "2001",
  "amount": "1000000000",
  "memo": "Personal Loan #LN-2026-88"
}
```

Response (`200 OK`):

```json
{
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "91001",
      "lsn": 50,
      "amount": "1000000000",
      "status": "POSTED"
    }
  ]
}
```

---

#### `POST /v1/loans/repay`
- **Scope:** `Client` | **Status:** `200 OK`
- **Required:** `source_account_id`, `loan_account_id`.
- **Optional:** `principal_transfer_id`, `interest_transfer_id`, `principal_amount`, `interest_amount`, `memo` (default `"LOAN REPAYMENT"`). When both principal and interest are non-zero, both legs execute as an atomic `LINKED` chain.

Request:

```json
{
  "principal_transfer_id": "91010",
  "interest_transfer_id": "91011",
  "source_account_id": "2001",
  "loan_account_id": "3001",
  "principal_amount": "78848789",
  "interest_amount": "10000000",
  "memo": "Installment #1"
}
```

Response (`200 OK`):

```json
{
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "91010",
      "lsn": 51,
      "amount": "78848789",
      "status": "POSTED"
    },
    {
      "outcome": "COMMITTED",
      "id": "91011",
      "lsn": 51,
      "amount": "10000000",
      "status": "POSTED"
    }
  ]
}
```

---

#### `POST /v1/loans/schedule`
- **Scope:** `Client` | **Status:** `200 OK`
- Computes an exact declining-balance amortization schedule using 256-bit integer math and Banker's Rounding (zero floating-point drift; final `closing_principal` is always `"0"`).
- **Required:** `principal` (`u128`), `annual_rate_ppm` (`u32`, `120000` = 12.00% p.a.), `term_months` (`u32`, `1..=600`).

Request:

```json
{
  "principal": "1000000000",
  "annual_rate_ppm": 120000,
  "term_months": 12
}
```

Response (`200 OK`):

```json
{
  "principal": "1000000000",
  "annual_rate_ppm": 120000,
  "term_months": 12,
  "total_payment": "1066185468",
  "total_interest": "66185468",
  "installments": [
    {
      "installment_no": 1,
      "opening_principal": "1000000000",
      "payment_amount": "88848789",
      "principal_component": "78848789",
      "interest_component": "10000000",
      "closing_principal": "921151211"
    },
    {
      "installment_no": 12,
      "opening_principal": "87969099",
      "payment_amount": "88848790",
      "principal_component": "87969099",
      "interest_component": "879691",
      "closing_principal": "0"
    }
  ]
}
```

---

### Accounting, EOD, Snapshots & Integrity

#### `GET /v1/trial-balance`
- **Scope:** `Client` | **Status:** `200 OK`
- Verifies $\sum \text{Debits} = \sum \text{Credits}$ and $\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$ per currency ledger.

Response (`200 OK`):

```json
{
  "as_of_lsn": 128,
  "generated_at_ns": 1766707200000000000,
  "all_balanced": true,
  "ledgers": [
    {
      "ledger_id": 1,
      "currency": "IDR",
      "account_count": 250,
      "total_debits_posted": "50000000000",
      "total_credits_posted": "50000000000",
      "total_debits_pending": "10000000",
      "total_credits_pending": "10000000",
      "assets_net": "42500000000",
      "expenses_net": "150000000",
      "liabilities_net": "41000000000",
      "equity_net": "1000000000",
      "revenue_net": "650000000",
      "balanced": true
    }
  ]
}
```

---

#### `POST /v1/eod`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Runs End-of-Day batch processing. All request fields are optional (an empty body or `{}` runs with defaults).
- **Optional:** `business_day` (`u32` UTC days since `1970-01-01`, default today UTC), `expire_pending_holds` (`true`), `accrue_interest` (`true`), `capitalize_interest` (`false`), `collect_maintenance_fees` (`false`), `create_snapshot` (`true`), `as_of_ts_ns` (`0` = current wall clock).

Request:

```json
{
  "business_day": 20813,
  "expire_pending_holds": true,
  "accrue_interest": true,
  "capitalize_interest": true,
  "collect_maintenance_fees": true,
  "create_snapshot": true,
  "as_of_ts_ns": 0
}
```

Response (`200 OK`, `snapshot_lsn` is omitted if `create_snapshot` is `false` or in-memory):

```json
{
  "business_day": 20813,
  "expired_pending_count": 2,
  "accrued_accounts_count": 1240,
  "total_accrued_nano": "95890410958904",
  "capitalized_transfers_count": 1240,
  "total_capitalized_amount": "95890",
  "maintenance_fees_count": 1240,
  "total_maintenance_fees": "1860000000",
  "snapshot_lsn": 18940,
  "trial_balance": {
    "as_of_lsn": 18940,
    "generated_at_ns": 1766793599000000000,
    "all_balanced": true,
    "ledgers": [
      {
        "ledger_id": 1,
        "currency": "IDR",
        "account_count": 250,
        "total_debits_posted": "51860095890",
        "total_credits_posted": "51860095890",
        "total_debits_pending": "0",
        "total_credits_pending": "0",
        "assets_net": "42500000000",
        "expenses_net": "150095890",
        "liabilities_net": "39140095890",
        "equity_net": "1000000000",
        "revenue_net": "2510000000",
        "balanced": true
      }
    ]
  }
}
```

---

#### `POST /v1/snapshots`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `201 Created`
- Persists an atomic, CRC32C + SHA-256 verified **Snapshot v6** to `data_dir`. Body may be empty or `{}`.

Response (`201 Created`):

```json
{
  "snapshot_path": "/var/lib/anvil/data/snapshot-0000000000018940.bin"
}
```

---

#### `GET /v1/integrity`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Performs a full journal, pending-hold, and GAAP trial-balance reconciliation across all accounts and transfers.

Response (`200 OK`):

```json
{
  "ok": true,
  "journal_reconciled": true,
  "pending_reconciled": true,
  "total_accounts_checked": 250,
  "total_transfers_checked": 18940,
  "trial_balance": {
    "as_of_lsn": 18940,
    "generated_at_ns": 1766793600000000000,
    "all_balanced": true,
    "ledgers": [
      {
        "ledger_id": 1,
        "currency": "IDR",
        "account_count": 250,
        "total_debits_posted": "51860095890",
        "total_credits_posted": "51860095890",
        "total_debits_pending": "0",
        "total_credits_pending": "0",
        "assets_net": "42500000000",
        "expenses_net": "150095890",
        "liabilities_net": "39140095890",
        "equity_net": "1000000000",
        "revenue_net": "2510000000",
        "balanced": true
      }
    ]
  }
}
```

---

### Storage, CDC & Replication Admin

#### `POST /v1/admin/spill`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Manually spills settled hot transfers into an immutable Cold SSTable (`cold-sstable` mode) or evicts CDC-acknowledged transfers (`hybrid-cdc` mode). `retain_recent` defaults to `0`.

Request:

```json
{
  "retain_recent": 10000
}
```

Response (`200 OK`):

```json
{
  "spilled_transfers": 45000
}
```

---

#### `POST /v1/admin/compact`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Triggers two-phase streaming k-way compaction across Cold SSTables. `new_table_id` is omitted when `compacted` is `false`.

Response (`200 OK`):

```json
{
  "compacted": true,
  "new_table_id": 9
}
```

---

#### `POST /v1/admin/prune-wal`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Deletes closed, SHA-256-verified WAL segments strictly at or below `min(snapshot_lsn, cdc_acked_lsn)`.

Response (`200 OK`):

```json
{
  "pruned_segments": 4
}
```

---

#### `POST /v1/admin/cdc-ack`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Advances `cdc_acked_lsn` watermark (normally called automatically by `anvil-cdc` over Binary TCP after PostgreSQL `COMMIT`) and triggers eligible hot-RAM eviction.

Request:

```json
{
  "lsn": 18940
}
```

Response (`200 OK`):

```json
{
  "cdc_acked_lsn": 18940,
  "evicted_hot_transfers": 12500
}
```

---

#### `POST /v1/admin/promote`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Promotes a standby Follower to Primary under a strictly higher fencing `term` (`term < u64::MAX`).

Request:

```json
{
  "term": 2
}
```

Response (`200 OK`):

```json
{
  "role": "PRIMARY",
  "term": 2
}
```

---

#### `GET /v1/cluster/replicas`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Reports live replication progress and LSN lag for every connected Follower replica.

Response (`200 OK`):

```json
{
  "role": "PRIMARY",
  "term": 2,
  "last_lsn": 18940,
  "replicas": [
    {
      "replica_id": 2,
      "acked_lsn": 18940,
      "lag_lsn": 0
    },
    {
      "replica_id": 3,
      "acked_lsn": 18938,
      "lag_lsn": 2
    }
  ]
}
```

---

## 2. Cluster Gateway API (`anvil-router`, 26 Endpoints)

`anvil-router` fronts $N$ HA shard groups as the unified client & operator HTTP/1.1 gateway with online Virtual-Bucket sharding (or static `hash`/`modulo` 1-fsync mode), crash-safe cross-shard ACID 2PC, automatic Primary→Follower SyncQuorum failover, optional 1-RTT prepared PostgreSQL RYOW statements (`--pg-dsn` / `ANVIL_PG_DSN` / `[router.postgres].dsn_file`), and consolidated cluster trial balance.

### Router Health & Cluster Metrics

#### `GET /health`
- **Scope:** `Public` | **Status:** `200 OK`

Response (`200 OK`):

```json
{
  "status": "ok",
  "service": "anvil-router",
  "epoch": 3,
  "shard_count": 2,
  "strategy": "virtual_buckets"
}
```

---

#### `GET /metrics`
- **Scope:** `Client` | **Status:** `200 OK`
- Aggregates cluster-wide counts and returns per-shard live metrics.

Response (`200 OK`):

```json
{
  "service": "anvil-router",
  "epoch": 3,
  "shard_count": 2,
  "strategy": "virtual_buckets",
  "ledger_count": 1,
  "customer_count": 5000,
  "product_count": 3,
  "total_accounts": 10020,
  "total_transfers": 250000,
  "total_hot_transfers": 50000,
  "total_cold_transfers": 0,
  "total_evicted_transfers": 200000,
  "total_open_pending": 14,
  "shards": [
    {
      "shard_id": 0,
      "last_lsn": 126400,
      "head_hash": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
      "role": "PRIMARY",
      "term": 1,
      "account_count": 5012,
      "transfer_count": 126100,
      "hot_transfer_count": 25000,
      "cold_transfer_count": 0,
      "evicted_transfer_count": 101100,
      "open_pending_count": 6
    },
    {
      "shard_id": 1,
      "last_lsn": 124200,
      "head_hash": "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211",
      "role": "PRIMARY",
      "term": 1,
      "account_count": 5008,
      "transfer_count": 123900,
      "hot_transfer_count": 25000,
      "cold_transfer_count": 0,
      "evicted_transfer_count": 98900,
      "open_pending_count": 8
    }
  ]
}
```

---

### Cluster Ledgers, Customers & Products

#### `POST /v1/ledgers`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `201 Created`
- Registers the currency ledger and automatically provisions `SYSTEM_TRANSIT` GLs across all shards.

Request:

```json
{
  "ledger_id": 1,
  "currency": "IDR"
}
```

Response (`201 Created`):

```json
{
  "ledger_id": 1,
  "currency": "IDR",
  "shards_provisioned": 2
}
```

---

#### `GET /v1/ledgers`
- **Scope:** `Client` | **Status:** `200 OK`

Response (`200 OK`):

```json
{
  "ledgers": [
    {
      "ledger_id": 1,
      "currency": "IDR",
      "numeric": 360,
      "decimals": 2
    }
  ]
}
```

---

#### `POST /v1/customers`
- **Scope:** `Client` | **Status:** `201 Created`
- Broadcasts the CIF record across all shards. Defaults `kyc_tier` to `"FULL"` on `anvil-router`.

Request:

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "FULL",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "5000000000"
}
```

Response (`201 Created`):

```json
{
  "id": "1001",
  "name": "Budi Santoso",
  "status": "ACTIVE",
  "daily_debit_limit": "5000000000"
}
```

---

#### `GET /v1/customers/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 CustomerNotFound` if absent)
- Returns the full `Customer` object (identical schema to `anvil-server` `GET /v1/customers/{id}`).

---

#### `PATCH /v1/customers/{id}`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Broadcasts customer updates (`status`, `kyc_tier`, `daily_debit_limit`) across all shards and returns the updated full `Customer` object.

Request:

```json
{
  "status": "FROZEN",
  "daily_debit_limit": "0"
}
```

Response (`200 OK`):

```json
{
  "id": "1001",
  "customer_type": "INDIVIDUAL",
  "kyc_tier": "FULL",
  "status": "FROZEN",
  "name": "Budi Santoso",
  "external_ref": "NIK-3201011234560001",
  "daily_debit_limit": "0",
  "created_at_ns": 1766700000000000000,
  "updated_at_ns": 1766709000000000000
}
```

---

#### `POST /v1/products`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `201 Created`
- Broadcasts the product definition across all shards (referenced GL accounts must exist on every shard). Accepts the exact same request fields as `anvil-server` `POST /v1/products`.

Request:

```json
{
  "id": 10,
  "code": "SAV-GOLD",
  "name": "Gold Retail Savings",
  "category": "SAVINGS",
  "ledger_id": 1,
  "annual_interest_rate_ppm": 35000,
  "transfer_fee_flat": "250000",
  "min_balance": "5000000",
  "interest_gl_account_id": "100",
  "fee_income_gl_account_id": "101"
}
```

Response (`201 Created`):

```json
{
  "id": 10,
  "code": "SAV-GOLD",
  "name": "Gold Retail Savings",
  "ledger_id": 1
}
```

---

#### `GET /v1/products` and `GET /v1/products/{id}`
- **Scope:** `Client` | **Status:** `200 OK`
- Identical full `Product` JSON responses to `anvil-server` `GET /v1/products` and `GET /v1/products/{id}`.

---

### Cluster Accounts & Hybrid RYOW Statements

#### `POST /v1/accounts`
- **Scope:** `Client` (or `Admin` for GL / non-Liability types or explicit `shard_id` placement) | **Status:** `201 Created`
- Automatically routes account creation to the owning shard (based on `virtual-buckets`, `hash`, or `modulo`). Optional `shard_id` override is restricted to `Admin` callers on `--admin-http-addr` (returns `403 Forbidden` for `Client` callers).

Request:

```json
{
  "id": "2001",
  "customer_id": "1001",
  "ledger_id": 1,
  "product_id": 10,
  "name": "SAVINGS-2001"
}
```

Response (`201 Created`, `bucket` is included when `strategy = "virtual_buckets"`):

```json
{
  "id": "2001",
  "shard_id": 0,
  "bucket": 417,
  "ledger_id": 1,
  "account_type": "LIABILITY",
  "flags": 1,
  "posted_balance": "0",
  "available_balance": "0",
  "name": "SAVINGS-2001"
}
```

---

#### `GET /v1/accounts/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 AccountNotFound` if absent)
- Routes transparently to the current owning shard (even after online bucket migration) and returns `RouterAccount`.

Response (`200 OK`):

```json
{
  "id": "2001",
  "shard_id": 0,
  "bucket": 417,
  "ledger_id": 1,
  "account_type": "LIABILITY",
  "flags": 1,
  "posted_balance": "100000000",
  "available_balance": "100000000",
  "name": "SAVINGS-2001"
}
```

---

#### `PATCH /v1/accounts/{id}`
- **Scope:** `Admin` (`--admin-http-addr`) | **Status:** `200 OK`
- Updates `flags` (forbids setting internal `SYSTEM_TRANSIT` or `MIGRATED`), `overdraft_limit`, `min_balance`, or `max_single_debit` on the owning shard.

Request:

```json
{
  "flags": 5,
  "min_balance": "10000000"
}
```

Response (`200 OK`):

```json
{
  "id": "2001",
  "shard_id": 0,
  "bucket": 417,
  "ledger_id": 1,
  "account_type": "LIABILITY",
  "flags": 5,
  "posted_balance": "100000000",
  "available_balance": "100000000",
  "name": "SAVINGS-2001"
}
```

---

#### `GET /v1/accounts/{id}/statement?from={ns}&to={ns}`
- **Scope:** `Client` | **Status:** `200 OK`
- **Cold SSTable mode (no PostgreSQL DSN):** queries the owning shard's Hot RAM + Cold SSTables.
- **Hybrid CDC mode (`--pg-dsn` / `ANVIL_PG_DSN` / `[router.postgres].dsn_file`):** automatically runs a **1-RTT prepared PostgreSQL MVCC RYOW statement** stitching archived PostgreSQL history (`lsn <= checkpoint`) across all historical shards + owning shard Hot Core (`lsn > checkpoint`) with zero gap or overlap.
- Returns the exact same `AccountStatement` JSON schema as `anvil-server` `GET /v1/accounts/{id}/statement`.

---

### Cluster Transfers (Intra-Shard, 2PC, Fee & Batch)

#### `POST /v1/transfers`
- **Scope:** `Client` | **Status:** `200 OK`
- Accepts the exact same three request shapes as `anvil-server` `POST /v1/transfers`:
  1. **Single transfer** — automatically chooses **1-hop local fast path** (when debit & credit reside on the same shard) or **crash-safe cross-shard ACID 2PC** via `SYSTEM_TRANSIT` GLs (when debit & credit span different shards).
  2. **Single transfer with `apply_product_fee: true` + `fee_transfer_id`** — executes atomically on same-shard transfers and returns `computed_fee` + `results[]`.
  3. **Batch `transfers` array** (up to `8,192` legs) — groups intra-shard legs for high-TPS batching and executes cross-shard legs via 2PC; `LINKED` chains must remain within a single shard (`400 InvalidInput` if a `LINKED` chain spans shards).

Request (Single Transfer):

```json
{
  "id": "95001",
  "debit_account_id": "2001",
  "credit_account_id": "2099",
  "ledger_id": 1,
  "amount": "25000000",
  "memo": "Cross-shard P2P transfer"
}
```

Response (`200 OK`, Single Transfer — **Intra-Shard Committed**):

```json
{
  "mode": "local",
  "outcome": "committed",
  "id": "95001",
  "lsn": 126401,
  "amount": "25000000",
  "status": "POSTED"
}
```

Response (`200 OK`, Single Transfer — **Intra-Shard Idempotent Replay**):

```json
{
  "mode": "local",
  "outcome": "idempotent_exists",
  "id": "95001",
  "lsn": 126401,
  "amount": "25000000",
  "status": "POSTED"
}
```

Response (`200 OK`, Single Transfer — **Intra-Shard Rejected**):

```json
{
  "mode": "local",
  "outcome": "rejected",
  "id": "95001",
  "error_code": 1405,
  "message": "insufficient available funds on debit account 2001"
}
```

Response (`200 OK`, Single Transfer — **Cross-Shard 2PC Committed**):

```json
{
  "mode": "cross_shard_committed",
  "id": "95001",
  "debit_shard": 0,
  "credit_shard": 1,
  "amount": "25000000"
}
```

Response (`200 OK`, Single Transfer — **Cross-Shard 2PC Aborted** with durable abort tombstones & zero partial debit/credit):

```json
{
  "mode": "cross_shard_aborted",
  "id": "95001",
  "debit_shard": 0,
  "credit_shard": 1,
  "reason": "debit shard prepare failed: InsufficientFunds"
}
```

Request (Batch / `LINKED` Transfer on Router):

```json
{
  "transfers": [
    {
      "id": "95101",
      "debit_account_id": "2001",
      "credit_account_id": "2002",
      "ledger_id": 1,
      "amount": "5000000",
      "memo": "Intra-shard leg"
    },
    {
      "id": "95102",
      "debit_account_id": "2001",
      "credit_account_id": "2099",
      "ledger_id": 1,
      "amount": "7500000",
      "memo": "Cross-shard 2PC leg"
    }
  ]
}
```

Response (`200 OK`, Batch Transfer on Router):

```json
{
  "results": [
    {
      "outcome": "COMMITTED",
      "id": "95101",
      "lsn": 126402,
      "amount": "5000000",
      "status": "POSTED"
    },
    {
      "outcome": "COMMITTED",
      "id": "95102",
      "lsn": 0,
      "amount": "7500000",
      "status": "POSTED"
    }
  ]
}
```

---

#### `GET /v1/transfers/{id}`
- **Scope:** `Client` | **Status:** `200 OK` (`404 TransferNotFound` if absent)
- Checks `CoordinatorLog` 2PC & local route metadata, owning shard Hot RAM + Cold SSTables, and optional PostgreSQL `anvil_transfers` (`PgPool`). Returns the exact same `Transfer` JSON schema as `anvil-server` `GET /v1/transfers/{id}`.

---

### Cluster Loans & Consolidated Trial Balance

#### `POST /v1/loans/disburse` (`Admin`) / `POST /v1/loans/repay` (`Client`) / `POST /v1/loans/schedule` (`Client`)
- **Status:** `200 OK`
- Identical request and response JSON schemas to `anvil-server` (`loan_account_id` and `target_account_id` / `source_account_id` must reside on the same shard for `disburse` and `repay`).

---

#### `GET /v1/trial-balance`
- **Scope:** `Client` | **Status:** `200 OK`
- Queries all shards and verifies both local double-entry balance on every shard and global conservation ($\sum_s \text{SYSTEM\_TRANSIT}_s \equiv 0$).

Response (`200 OK`):

```json
{
  "shard_count": 2,
  "all_shards_locally_balanced": true,
  "all_globally_balanced": true,
  "ledgers": [
    {
      "ledger_id": 1,
      "currency": "IDR",
      "total_accounts": 10020,
      "total_debits_posted": "850000000000",
      "total_credits_posted": "850000000000",
      "transit_gl_posted_net": "0",
      "transit_gl_pending_net": "0",
      "balanced": true
    }
  ]
}
```

---

### Cluster Topology & Operations Admin

All endpoints below require `Admin` scope on `--admin-http-addr`.

#### `GET /v1/cluster/topology`
- **Scope:** `Admin` | **Status:** `200 OK`

Response (`200 OK`):

```json
{
  "epoch": 3,
  "strategy": "virtual_buckets",
  "num_buckets": 1024,
  "shard_count": 2,
  "bucket_counts": [
    512,
    512
  ],
  "shards": [
    {
      "shard_id": 0,
      "term": 1,
      "active_primary_idx": 0,
      "active_addr": "anvil-shard0-0.anvil-headless:7000",
      "replicas": [
        "anvil-shard0-0.anvil-headless:7000",
        "anvil-shard0-1.anvil-headless:7000",
        "anvil-shard0-2.anvil-headless:7000"
      ]
    },
    {
      "shard_id": 1,
      "term": 1,
      "active_primary_idx": 0,
      "active_addr": "anvil-shard1-0.anvil-headless:7000",
      "replicas": [
        "anvil-shard1-0.anvil-headless:7000",
        "anvil-shard1-1.anvil-headless:7000",
        "anvil-shard1-2.anvil-headless:7000"
      ]
    }
  ]
}
```

---

#### `POST /v1/admin/shards`
- **Scope:** `Admin` | **Status:** `201 Created`
- Adds a new shard (or HA replica group) online and bootstraps all Ledgers, `SYSTEM_TRANSIT` GLs, Customers, and Products. Requires `strategy = "virtual-buckets"`. Subject to `--allowed-shard-ips` anti-SSRF pinning; request-supplied `tls_server_name` is forbidden (`400 InvalidInput`).

Request (HA replica group):

```json
{
  "replicas": [
    "anvil-shard2-0.anvil-headless:7000",
    "anvil-shard2-1.anvil-headless:7000",
    "anvil-shard2-2.anvil-headless:7000"
  ]
}
```

Request (single-replica shard):

```json
{
  "addr": "10.0.2.10:7000"
}
```

Response (`201 Created`):

```json
{
  "shard_id": 2,
  "shard_count": 3,
  "epoch": 4
}
```

---

#### `POST /v1/admin/rebalance`
- **Scope:** `Admin` | **Status:** `200 OK`
- Performs zero-downtime, crash-safe double-entry virtual-bucket rebalancing evenly across all shards. Request body: `{}`.

Response (`200 OK`):

```json
{
  "moved_buckets": 341,
  "migrated_accounts": 3340,
  "total_balance_moved": "284500000000",
  "epoch": 345,
  "per_shard_bucket_counts": [
    342,
    341,
    341
  ]
}
```

---

#### `POST /v1/admin/migrate-bucket`
- **Scope:** `Admin` | **Status:** `200 OK`
- Migrates a single virtual bucket (`0..num_buckets`) to `target_shard` online under per-bucket `BucketGate` fencing.

Request:

```json
{
  "bucket": 417,
  "target_shard": 2
}
```

Response (`200 OK`):

```json
{
  "bucket": 417,
  "source_shard": 0,
  "target_shard": 2,
  "migrated_accounts": 12,
  "total_balance_moved": "940000000",
  "epoch": 346
}
```

---

#### `POST /v1/admin/failover`
- **Scope:** `Admin` | **Status:** `200 OK`
- Checks shard Primary health and promotes the highest-LSN healthy Follower (`force: false`, default), or triggers a planned leadership transfer (`force: true`), fencing the old Primary and retargeting surviving replicas via `FollowLeader`.

Request:

```json
{
  "shard_id": 0,
  "force": false
}
```

Response (`200 OK`, failover performed):

```json
{
  "changed": true,
  "shard_id": 0,
  "old_primary_idx": 0,
  "new_primary_idx": 1,
  "new_term": 2,
  "promoted_lsn": 126401,
  "epoch": 347
}
```

Response (`200 OK`, current Primary is already healthy and `force` was `false`):

```json
{
  "changed": false,
  "shard_id": 0
}
```

---

#### `POST /v1/admin/recover-2pc`
- **Scope:** `Admin` | **Status:** `200 OK`
- Triggers an immediate forward-recovery sweep over `coord-2pc.log` (`A2PC` cross-shard transactions, `ALOC` local intents, and interrupted bucket migrations). Request body: `{}`.

Response (`200 OK`):

```json
{
  "committed_recovered": 0,
  "aborted_recovered": 1,
  "migration_recovered": false
}
```

---

## 3. Error Codes (`ErrorCode` → HTTP Status)

| HTTP | Code | Name | Meaning / Typical Trigger |
|---:|---:|---|---|
| **400** | `1000` | `InvalidInput` | Malformed JSON, duplicate key, invalid `u128`/field format, invalid path |
| **400** | `1002` | `InvalidCurrency` | Unknown or malformed ISO-4217 currency code / decimals out of `0..=8` |
| **400** | `1003` | `InvalidTimestamp` | Invalid `from`/`to` UNIX nanosecond timestamp |
| **400** | `1004` | `BatchEmpty` | Empty `transfers: []` batch |
| **400** | `1005` | `BatchTooLarge` | Batch exceeds `8,192` legs or HTTP body exceeds `4 MiB` (`413` on HTTP body cap) |
| **400** | `1302` | `ProductMismatch` | Account type/ledger/flags incompatible with `product_id` |
| **400** | `1403` | `SameAccountTransfer` | `debit_account_id == credit_account_id` |
| **400** | `1404` | `LedgerMismatch` | Debit and credit accounts belong to different `ledger_id`s |
| **400** | `1501` | `ZeroAmountTransfer` | Transfer amount is `0` where non-zero is required |
| **400** | `1505` | `PostAmountExceedsPending` | `POST_PENDING` settlement amount exceeds original pending hold |
| **400** | `1507` | `InvalidTransferFlags` | Mutually exclusive or invalid `TransferFlags` combination |
| **400** | `1509` | `UnclosedLinkedChain` | Final leg of a batch still has `LINKED` flag set |
| **400** | `1800` | `ProtocolError` | Malformed HTTP/Binary framing or wire protocol violation |
| **401** | `1808` | `Unauthorized` | Missing authentication token on protected endpoint |
| **403** | `1412` | `ReservedSystemAccount` | Client attempted to touch `SYSTEM_TRANSIT` / `IS_SYSTEM_GL` / loan debit |
| **403** | `1511` | `ReservedSystemCode` | Client attempted to spoof system-only `transfer_code` (`5, 6, 7, 8, 13, 15`) |
| **403** | `1809` | `Forbidden` | Token lacks required scope, admin route called on public listener, or IP blocked |
| **404** | `1200` | `CustomerNotFound` | Customer ID does not exist |
| **404** | `1300` | `ProductNotFound` | Product ID does not exist |
| **404** | `1400` | `AccountNotFound` | Account ID does not exist |
| **404** | `1500` | `TransferNotFound` | Transfer ID not found in Hot RAM, Cold SSTables, or PostgreSQL |
| **404** | `1802` | `NotFound` | Unknown HTTP route |
| **409** | `1100` | `AlreadyExists` | Ledger, customer, product, or account ID already registered |
| **409** | `1101` | `IdempotencyConflict` | Transfer ID reused with different debit/credit/amount/flags/ledger |
| **409** | `1102` | `IdempotencyWindowExpired` | Transfer ID fell outside retained idempotency index |
| **409** | `1410` | `AccountHasNonZeroBalance` | Attempted to close account with non-zero balance |
| **409** | `1411` | `AccountHasPendingTransfers` | Attempted to close account with open pending holds |
| **409** | `1413` | `AccountMigrated` | Account was migrated to another shard; retry via router |
| **409** | `1503` | `TransferAlreadySettled` | Pending transfer already posted or voided |
| **409** | `1506` | `TransferAlreadyReversed` | Transfer was already reversed once |
| **409** | `1600` | `InterestAlreadyAccrued` | EOD interest already accrued for that `business_day` |
| **409** | `1804` | `FencedTerm` | Stale replication term rejected by newer Primary/Follower |
| **409** | `1807` | `CrossShardAborted` | Cross-shard 2PC aborted cleanly (zero partial debit/credit) |
| **410** | `1707` | `EvictedDataUnavailable` | Historical data evicted in `hybrid-cdc` mode; query PostgreSQL RYOW |
| **422** | `1201` | `CustomerInactive` | Customer status is `FROZEN` or `CLOSED` |
| **422** | `1202` | `KycLimitExceeded` | Transfer exceeds customer's daily KYC debit limit |
| **422** | `1301` | `ProductInactive` | Product status is `DEPRECATED` or `CLOSED` |
| **422** | `1401` | `AccountFrozen` | Account has `FROZEN`, `DEBIT_FROZEN`, or `CREDIT_FROZEN` set |
| **422** | `1402` | `AccountClosed` | Account has `CLOSED` flag set |
| **422** | `1405` | `InsufficientFunds` | Available balance + overdraft insufficient for debit |
| **422** | `1406` | `ExceedsCredits` | Violates `DEBITS_MUST_NOT_EXCEED_CREDITS` |
| **422** | `1407` | `ExceedsDebits` | Violates `CREDITS_MUST_NOT_EXCEED_DEBITS` (loan overpayment) |
| **422** | `1408` | `MinimumBalanceViolation` | Debit would breach account `min_balance` |
| **422** | `1409` | `SingleDebitLimitExceeded` | Debit exceeds account `max_single_debit` |
| **422** | `1502` | `TransferNotPending` | `POST_PENDING` / `VOID_PENDING` targeted a non-pending transfer |
| **422** | `1504` | `TransferExpired` | Pending hold expired before settlement |
| **422** | `1508` | `LinkedTransferFailed` | Sibling leg in `LINKED` chain failed; entire chain rolled back |
| **422** | `1510` | `ReversalNotAllowed` | Cannot reverse standalone `LINKED` leg, system transfer, or non-posted leg |
| **422** | `1601` | `FeeCalculationFailed` | Product fee config invalid or missing `fee_income_gl_account_id` |
| **429** | `1810` | `TooManyRequests` | Group-commit queue or connection concurrency cap reached |
| **500** | `1001` | `ArithmeticOverflow` | Checked 128/256-bit arithmetic overflow prevented |
| **500** | `1602` | `TrialBalanceImbalance` | Accounting invariant check failed |
| **500** | `1700`–`1706` | `StorageIo`, `ChecksumMismatch`, `HashChainBroken`, `CorruptRecord`, `CorruptSnapshot`, `LockContention`, `IntegrityViolation` | Disk I/O, lockfile, CRC32C/SHA-256 tamper detection, or internal invariant failure |
| **503** | `1801` | `EngineShuttingDown` | Graceful shutdown in progress |
| **503** | `1803` | `NotLeader` | Write sent to a read-only Follower |
| **503** | `1805` | `QuorumTimeout` | `SyncQuorum` did not receive `min_sync_replicas` Follower ACKs in time |
| **503** | `1806` | `ShardUnavailable` | Backend shard unreachable or all replicas down |

---

## 4. Binary TCP Wire Protocol (`:7000`)

Low-latency framed binary RPC used between `anvil-router`, `anvil-cdc`, `anvil-cli`, `anvil-cluster`, Follower replicas, and `anvil-server` (supports native Post-Quantum TLS 1.3 `X25519MLKEM768` / mTLS; implementation in [src/protocol/binary.rs](src/protocol/binary.rs)).

### Frame Layout (24-Byte Little-Endian Header + Payload)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0..4` | 4 B | `[u8; 4]` | `magic` | ASCII `"ANVL"` |
| `4` | 1 B | `u8` | `version` | Wire version (`1`) |
| `5` | 1 B | `u8` | `opcode` | `WireOpcode` (`1..=40`) |
| `6..8` | 2 B | `u16` LE | `status` | `0` = OK, or `ErrorCode` numeric value on response |
| `8..16` | 8 B | `u64` LE | `req_id` | Client-chosen correlation ID echoed in response |
| `16..20` | 4 B | `u32` LE | `payload_len` | Payload byte length (max `16 MiB` authenticated; `4 KiB` unauthenticated) |
| `20..24` | 4 B | `u32` LE | `crc32c` | CRC32C checksum over `header[0..20] \|\| payload` |

### Opcodes (`1..=40`)

| Group | Scope | Opcodes |
|---|---|---|
| **Session** | `Public` | `1 Ping`, `23 Authenticate` |
| **Client Core & Banking** | `Client` | `3 CreateCustomer`, `4 GetCustomer`, `6 GetProduct`, `7 CreateAccount`, `8 GetAccount`, `9 SubmitTransfers`, `10 GetTransfer`, `11 TrialBalance`, `14 Metrics`, `22 GetHotTransfersAfterLsn`, `27 ListLedgers`, `29 ListProducts`, `37 GetAccountStatement`, `39 RepayLoan`, `40 SubmitTransferWithFee` |
| **Replication & CDC** | `Replication` | `16 FetchWalFrames`, `21 AckCdcLsn` |
| **Admin, Migration & 2PC** | `Admin` | `2 RegisterLedger`, `5 CreateProduct`, `12 RunEod`, `13 VerifyIntegrity`, `15 CreateSnapshot`, `17 PromoteToPrimary`, `18 SpillColdStorage`, `19 CompactColdStorage`, `20 PruneWal`, `24 SubmitSystemTransfers`, `25 UpdateAccount`, `26 ListAccounts`, `28 ListCustomers`, `30 DemoteToFollower`, `31 SubmitCrossShardTransfers`, `32 UpsertMigratedAccount`, `33 ListAccountsPage`, `34 ListCustomersPage`, `35 UpdateCustomer`, `36 FollowLeader`, `38 DisburseLoan` |
