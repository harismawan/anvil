//! PostgreSQL CDC Schema, Cryptographically Verified WAL-to-SQL Atomic Projector,
//! RYOW Hybrid Statement Merger, Cross-System Reconciler, and Continuous `CdcWorker`.
//!
//! # Hardened Guarantees (D-08, D-09, D-11)
//! - **Unsigned-Safe DDL**: `u64` columns use `NUMERIC(20,0)`, `u32` columns use
//!   `BIGINT`, and `u16` columns use `INTEGER` — eliminating `SQLSTATE 22003` poisoning.
//! - **Zero-Duplicate Idempotent Projection**: Every WAL batch acquires
//!   `pg_advisory_xact_lock(728391042, shard_id)` and couples every balance `UPDATE`
//!   to a `WITH ins AS (INSERT INTO anvil_transfers ... ON CONFLICT DO NOTHING RETURNING ...)`
//!   CTE so replaying any batch or running overlapping `anvil-cdc` instances NEVER
//!   double-applies balances or drives pending balances negative!
//! - **Automatic Reconnect & Checkpoint Reload**: `CdcSink::reconnect` recovers
//!   automatically from PostgreSQL disconnects without permanently wedging `CdcWorker`.
//! - **Empty-Ledger Safe Reconciliation**: Ledgers with 0 accounts reconcile cleanly.

use crate::cdc::pg_wire::{PgConfig, PgConnection, sql_quote_str};
use crate::domain::account::{Account, AccountFlags};
use crate::domain::customer::{CustomerStatus, KycTier};
use crate::domain::statement::{AccountStatement, build_account_statement};
use crate::domain::transfer::{Transfer, TransferFlags, TransferStatus};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::{Sha256, crc32c, crc32c_update, hex_encode};
use crate::protocol::binary::BinaryClient;
use crate::storage::codec::BinReader;
use crate::storage::wal::{
    GENESIS_HASH, WAL_HEADER_SIZE, WAL_MAGIC, WAL_VERSION, WalRecord, WalRecordType,
};
use crate::types::{AccountId, Amount, Currency, FixedStr, LedgerId, Lsn, TimestampNs};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const PG_ADVISORY_LOCK_NS: i32 = 728_391_042;

/// Production PostgreSQL DDL for Anvil Hybrid Core Banking Read/History Store.
/// Uses overflow-proof unsigned-safe column widths:
/// - `u128` -> `NUMERIC(39, 0)`
/// - `u64`  -> `NUMERIC(20, 0)` (handles full `0..=u64::MAX` without `22003`!)
/// - `u32`  -> `BIGINT` (handles full `0..=u32::MAX`)
/// - `u16`  -> `INTEGER` (handles full `0..=u16::MAX`)
pub const PG_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS anvil_cdc_checkpoints (
    shard_id        BIGINT PRIMARY KEY,
    last_lsn        NUMERIC(20, 0) NOT NULL,
    head_hash       TEXT NOT NULL,
    updated_at_ns   NUMERIC(20, 0) NOT NULL
);

CREATE TABLE IF NOT EXISTS anvil_ledgers (
    shard_id        BIGINT NOT NULL,
    ledger_id       BIGINT NOT NULL,
    currency_code   CHAR(3) NOT NULL,
    numeric_code    INTEGER NOT NULL,
    decimals        SMALLINT NOT NULL,
    PRIMARY KEY (shard_id, ledger_id)
);

CREATE TABLE IF NOT EXISTS anvil_customers (
    shard_id            BIGINT NOT NULL,
    customer_id         NUMERIC(39, 0) NOT NULL,
    customer_type       TEXT NOT NULL,
    kyc_tier            TEXT NOT NULL,
    status              TEXT NOT NULL,
    name                TEXT NOT NULL,
    external_ref        TEXT NOT NULL,
    daily_debit_limit   NUMERIC(39, 0) NOT NULL,
    created_at_ns       NUMERIC(20, 0) NOT NULL,
    updated_at_ns       NUMERIC(20, 0) NOT NULL,
    PRIMARY KEY (shard_id, customer_id)
);

CREATE TABLE IF NOT EXISTS anvil_products (
    shard_id                    BIGINT NOT NULL,
    product_id                  BIGINT NOT NULL,
    code                        TEXT NOT NULL,
    name                        TEXT NOT NULL,
    category                    TEXT NOT NULL,
    ledger_id                   BIGINT NOT NULL,
    status                      TEXT NOT NULL,
    annual_interest_rate_ppm    BIGINT NOT NULL,
    day_count                   TEXT NOT NULL,
    min_balance_for_interest    NUMERIC(39, 0) NOT NULL,
    monthly_maintenance_fee     NUMERIC(39, 0) NOT NULL,
    transfer_fee_flat           NUMERIC(39, 0) NOT NULL,
    transfer_fee_bps            BIGINT NOT NULL,
    transfer_fee_min            NUMERIC(39, 0) NOT NULL,
    transfer_fee_max            NUMERIC(39, 0) NOT NULL,
    default_overdraft_limit     NUMERIC(39, 0) NOT NULL,
    min_balance                 NUMERIC(39, 0) NOT NULL,
    max_single_debit            NUMERIC(39, 0) NOT NULL,
    interest_gl_account_id      NUMERIC(39, 0) NOT NULL,
    fee_income_gl_account_id    NUMERIC(39, 0) NOT NULL,
    created_at_ns               NUMERIC(20, 0) NOT NULL,
    PRIMARY KEY (shard_id, product_id)
);

CREATE TABLE IF NOT EXISTS anvil_accounts (
    shard_id                BIGINT NOT NULL,
    account_id              NUMERIC(39, 0) NOT NULL,
    customer_id             NUMERIC(39, 0) NOT NULL,
    ledger_id               BIGINT NOT NULL,
    product_id              BIGINT NOT NULL,
    account_type            TEXT NOT NULL,
    flags                   BIGINT NOT NULL,
    debits_posted           NUMERIC(39, 0) NOT NULL DEFAULT 0,
    credits_posted          NUMERIC(39, 0) NOT NULL DEFAULT 0,
    debits_pending          NUMERIC(39, 0) NOT NULL DEFAULT 0,
    credits_pending         NUMERIC(39, 0) NOT NULL DEFAULT 0,
    overdraft_limit         NUMERIC(39, 0) NOT NULL DEFAULT 0,
    min_balance             NUMERIC(39, 0) NOT NULL DEFAULT 0,
    max_single_debit        NUMERIC(39, 0) NOT NULL DEFAULT 0,
    accrued_interest_nano   NUMERIC(39, 0) NOT NULL DEFAULT 0,
    last_accrual_day        BIGINT NOT NULL DEFAULT 0,
    last_fee_day            BIGINT NOT NULL DEFAULT 0,
    code                    INTEGER NOT NULL DEFAULT 0,
    name                    TEXT NOT NULL,
    created_at_ns           NUMERIC(20, 0) NOT NULL,
    updated_at_ns           NUMERIC(20, 0) NOT NULL,
    PRIMARY KEY (shard_id, account_id)
);

CREATE TABLE IF NOT EXISTS anvil_transfers (
    shard_id            BIGINT NOT NULL,
    transfer_id         NUMERIC(39, 0) NOT NULL,
    debit_account_id    NUMERIC(39, 0) NOT NULL,
    credit_account_id   NUMERIC(39, 0) NOT NULL,
    ledger_id           BIGINT NOT NULL,
    requested_amount    NUMERIC(39, 0) NOT NULL,
    amount              NUMERIC(39, 0) NOT NULL,
    pending_id          NUMERIC(39, 0) NOT NULL,
    timeout_secs        BIGINT NOT NULL,
    code                INTEGER NOT NULL,
    flags               BIGINT NOT NULL,
    status              TEXT NOT NULL,
    lsn                 NUMERIC(20, 0) NOT NULL,
    timestamp_ns        NUMERIC(20, 0) NOT NULL,
    memo                TEXT NOT NULL,
    PRIMARY KEY (shard_id, transfer_id)
);

CREATE INDEX IF NOT EXISTS idx_anvil_transfers_debit_time
    ON anvil_transfers (shard_id, debit_account_id, timestamp_ns, lsn);

CREATE INDEX IF NOT EXISTS idx_anvil_transfers_credit_time
    ON anvil_transfers (shard_id, credit_account_id, timestamp_ns, lsn);

CREATE INDEX IF NOT EXISTS idx_anvil_transfers_lsn
    ON anvil_transfers (shard_id, lsn);
"#;

// ============================================================================
// Cryptographic Raw WAL Frame Verifier (Independent of Core Engine)
// ============================================================================

/// Verify a raw WAL frame's magic, version, hardware CRC32C, LSN continuity,
/// `prev_hash`, and SHA-256 record digest before projecting it into PostgreSQL.
pub fn verify_and_decode_raw_wal_frame(
    frame: &[u8],
    expected_lsn: Option<Lsn>,
    expected_prev_hash: Option<[u8; 32]>,
) -> BankResult<WalRecord> {
    if frame.len() < WAL_HEADER_SIZE {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            "CDC WAL frame shorter than 96-byte header",
        ));
    }
    let hdr = &frame[0..WAL_HEADER_SIZE];
    if hdr[0..4] != WAL_MAGIC || hdr[4] != WAL_VERSION {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            "CDC WAL frame has invalid magic/version",
        ));
    }
    let record_type = WalRecordType::from_u8(hdr[5])?;
    let lsn = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let timestamp_ns = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let payload_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
    let stored_crc = u32::from_le_bytes(hdr[28..32].try_into().unwrap());

    if frame.len() != WAL_HEADER_SIZE + payload_len {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            format!(
                "CDC WAL frame length mismatch at LSN {lsn}: got {}, expected {}",
                frame.len(),
                WAL_HEADER_SIZE + payload_len
            ),
        ));
    }
    if let Some(exp) = expected_lsn
        && lsn != exp
    {
        return Err(BankError::new(
            ErrorCode::HashChainBroken,
            format!("CDC WAL LSN discontinuity: expected {exp}, got {lsn}"),
        ));
    }

    let payload = &frame[WAL_HEADER_SIZE..];
    if crc32c_update(crc32c(&hdr[0..28]), payload) != stored_crc {
        return Err(BankError::new(
            ErrorCode::ChecksumMismatch,
            format!("CDC WAL CRC32C mismatch at LSN {lsn}"),
        ));
    }

    let mut prev_hash = [0u8; 32];
    prev_hash.copy_from_slice(&hdr[32..64]);
    let mut record_hash = [0u8; 32];
    record_hash.copy_from_slice(&hdr[64..96]);

    if let Some(exp_prev) = expected_prev_hash
        && prev_hash != exp_prev
    {
        return Err(BankError::new(
            ErrorCode::HashChainBroken,
            format!("CDC WAL prev_hash mismatch at LSN {lsn}"),
        ));
    }

    let mut h = Sha256::new();
    h.update(&prev_hash);
    h.update(&hdr[0..32]);
    h.update(payload);
    if h.finalize() != record_hash {
        return Err(BankError::new(
            ErrorCode::HashChainBroken,
            format!("CDC WAL SHA-256 digest mismatch at LSN {lsn}"),
        ));
    }

    Ok(WalRecord {
        lsn,
        timestamp_ns,
        record_type,
        prev_hash,
        record_hash,
        payload: payload.to_vec(),
    })
}

// ============================================================================
// Deterministic WAL-to-PostgreSQL Atomic Idempotent Batch SQL Compiler
// ============================================================================

/// Compile a verified contiguous batch of [`WalRecord`]s into ONE atomic,
/// advisory-locked, strictly idempotent PostgreSQL transaction
/// (`BEGIN; SELECT pg_advisory_xact_lock(...); ... UPDATE anvil_cdc_checkpoints; COMMIT;`).
pub fn compile_wal_batch_to_pg_sql(shard_id: u32, records: &[WalRecord]) -> BankResult<String> {
    if records.is_empty() {
        return Ok(String::new());
    }
    let mut sql = String::with_capacity(records.len() * 768 + 256);
    sql.push_str("BEGIN;\n");
    let _ = writeln!(
        sql,
        "SELECT pg_advisory_xact_lock({PG_ADVISORY_LOCK_NS}, {});",
        shard_id as i32
    );

    let mut max_lsn = 0u64;
    let mut max_ts = 0u64;
    let mut head_hash = GENESIS_HASH;

    for rec in records {
        max_lsn = rec.lsn;
        max_ts = rec.timestamp_ns;
        head_hash = rec.record_hash;
        emit_wal_record_sql(shard_id, rec, &mut sql)?;
    }

    // Monotonic checkpoint upsert: a stale replaying worker can never regress last_lsn.
    let _ = writeln!(
        sql,
        "INSERT INTO anvil_cdc_checkpoints (shard_id, last_lsn, head_hash, updated_at_ns) \
         VALUES ({shard_id}, {max_lsn}, '{}', {max_ts}) \
         ON CONFLICT (shard_id) DO UPDATE SET \
           last_lsn = EXCLUDED.last_lsn, \
           head_hash = EXCLUDED.head_hash, \
           updated_at_ns = EXCLUDED.updated_at_ns \
         WHERE anvil_cdc_checkpoints.last_lsn < EXCLUDED.last_lsn;",
        hex_encode(&head_hash)
    );
    sql.push_str("COMMIT;\n");
    Ok(sql)
}

fn emit_wal_record_sql(shard_id: u32, rec: &WalRecord, sql: &mut String) -> BankResult<()> {
    let mut r = BinReader::new(&rec.payload);
    match rec.record_type {
        WalRecordType::RegisterLedger => {
            let lid = r.read_u32()?;
            let cur = r.read_currency()?;
            let _ = writeln!(
                sql,
                "INSERT INTO anvil_ledgers (shard_id, ledger_id, currency_code, numeric_code, decimals) \
                 VALUES ({shard_id}, {lid}, {}, {}, {}) ON CONFLICT DO NOTHING;",
                sql_quote_str(cur.code_str()),
                cur.numeric,
                cur.decimals
            );
        }
        WalRecordType::CreateCustomer => {
            let c = r.read_customer()?;
            let _ = writeln!(
                sql,
                "INSERT INTO anvil_customers \
                 (shard_id, customer_id, customer_type, kyc_tier, status, name, external_ref, daily_debit_limit, created_at_ns, updated_at_ns) \
                 VALUES ({shard_id}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
                 ON CONFLICT (shard_id, customer_id) DO NOTHING;",
                c.id,
                sql_quote_str(c.customer_type.as_str()),
                sql_quote_str(c.kyc_tier.as_str()),
                sql_quote_str(c.status.as_str()),
                sql_quote_str(c.name.as_str()),
                sql_quote_str(c.external_ref.as_str()),
                c.daily_debit_limit,
                c.created_at_ns,
                c.updated_at_ns
            );
        }
        WalRecordType::UpdateCustomer => {
            let id = r.read_u128()?;
            let status = CustomerStatus::from_u8(r.read_u8()?)?;
            let kyc = KycTier::from_u8(r.read_u8()?)?;
            let limit = r.read_u128()?;
            let ts = r.read_u64()?;
            // Gate on monotonic checkpoint LSN instead of wall-clock timestamp (R2-P1-13).
            let _ = writeln!(
                sql,
                "UPDATE anvil_customers SET status = {}, kyc_tier = {}, daily_debit_limit = {limit}, updated_at_ns = {ts} \
                 WHERE shard_id = {shard_id} AND customer_id = {id} \
                   AND COALESCE((SELECT last_lsn FROM anvil_cdc_checkpoints WHERE shard_id = {shard_id}), 0) < {};",
                sql_quote_str(status.as_str()),
                sql_quote_str(kyc.as_str()),
                rec.lsn
            );
        }
        WalRecordType::CreateProduct => {
            let p = r.read_product()?;
            let _ = writeln!(
                sql,
                "INSERT INTO anvil_products \
                 (shard_id, product_id, code, name, category, ledger_id, status, annual_interest_rate_ppm, day_count, \
                  min_balance_for_interest, monthly_maintenance_fee, transfer_fee_flat, transfer_fee_bps, \
                  transfer_fee_min, transfer_fee_max, default_overdraft_limit, min_balance, max_single_debit, \
                  interest_gl_account_id, fee_income_gl_account_id, created_at_ns) \
                 VALUES ({shard_id}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
                 ON CONFLICT (shard_id, product_id) DO NOTHING;",
                p.id,
                sql_quote_str(p.code.as_str()),
                sql_quote_str(p.name.as_str()),
                sql_quote_str(p.category.as_str()),
                p.ledger_id,
                sql_quote_str(p.status.as_str()),
                p.annual_interest_rate_ppm,
                sql_quote_str(p.day_count.as_str()),
                p.min_balance_for_interest,
                p.monthly_maintenance_fee,
                p.transfer_fee_flat,
                p.transfer_fee_bps,
                p.transfer_fee_min,
                p.transfer_fee_max,
                p.default_overdraft_limit,
                p.min_balance,
                p.max_single_debit,
                p.interest_gl_account_id,
                p.fee_income_gl_account_id,
                p.created_at_ns
            );
        }
        WalRecordType::CreateAccount => {
            let a = r.read_account()?;
            let _ = writeln!(
                sql,
                "INSERT INTO anvil_accounts \
                 (shard_id, account_id, customer_id, ledger_id, product_id, account_type, flags, \
                  debits_posted, credits_posted, debits_pending, credits_pending, \
                  overdraft_limit, min_balance, max_single_debit, accrued_interest_nano, \
                  last_accrual_day, last_fee_day, code, name, created_at_ns, updated_at_ns) \
                 VALUES ({shard_id}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
                 ON CONFLICT (shard_id, account_id) DO NOTHING;",
                a.id,
                a.customer_id,
                a.ledger_id,
                a.product_id,
                sql_quote_str(a.account_type.as_str()),
                a.flags.bits(),
                a.balances.debits_posted,
                a.balances.credits_posted,
                a.balances.debits_pending,
                a.balances.credits_pending,
                a.overdraft_limit,
                a.min_balance,
                a.max_single_debit,
                a.accrued_interest_nano,
                a.last_accrual_day,
                a.last_fee_day,
                a.code,
                sql_quote_str(a.name.as_str()),
                a.created_at_ns,
                a.updated_at_ns
            );
        }
        WalRecordType::UpdateAccount => {
            let id = r.read_u128()?;
            let flags = AccountFlags::from_bits(r.read_u32()?);
            let overdraft = r.read_u128()?;
            let min_bal = r.read_u128()?;
            let max_debit = r.read_u128()?;
            let ts = r.read_u64()?;
            let nano_reset = if flags.contains(AccountFlags::CLOSED)
                || flags.contains(AccountFlags::MIGRATED)
            {
                "accrued_interest_nano = 0, "
            } else {
                ""
            };
            // Gate on monotonic checkpoint LSN instead of wall-clock timestamp (R2-P1-13).
            let _ = writeln!(
                sql,
                "UPDATE anvil_accounts SET flags = {}, overdraft_limit = {overdraft}, min_balance = {min_bal}, \
                 max_single_debit = {max_debit}, {nano_reset}updated_at_ns = {ts} \
                 WHERE shard_id = {shard_id} AND account_id = {id} \
                   AND COALESCE((SELECT last_lsn FROM anvil_cdc_checkpoints WHERE shard_id = {shard_id}), 0) < {};",
                flags.bits(),
                rec.lsn
            );
        }
        WalRecordType::UpsertMigratedAccount => {
            let a = r.read_account()?;
            // Preserve existing posted/pending cumulative counters and created_at_ns if re-activating a stub!
            let _ = writeln!(
                sql,
                "INSERT INTO anvil_accounts \
                 (shard_id, account_id, customer_id, ledger_id, product_id, account_type, flags, \
                  debits_posted, credits_posted, debits_pending, credits_pending, \
                  overdraft_limit, min_balance, max_single_debit, accrued_interest_nano, \
                  last_accrual_day, last_fee_day, code, name, created_at_ns, updated_at_ns) \
                 VALUES ({shard_id}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
                 ON CONFLICT (shard_id, account_id) DO UPDATE SET \
                   customer_id = EXCLUDED.customer_id, \
                   product_id = EXCLUDED.product_id, \
                   flags = EXCLUDED.flags, \
                   overdraft_limit = EXCLUDED.overdraft_limit, \
                   min_balance = EXCLUDED.min_balance, \
                   max_single_debit = EXCLUDED.max_single_debit, \
                   accrued_interest_nano = EXCLUDED.accrued_interest_nano, \
                   last_accrual_day = EXCLUDED.last_accrual_day, \
                   last_fee_day = EXCLUDED.last_fee_day, \
                   code = EXCLUDED.code, \
                   name = EXCLUDED.name, \
                   updated_at_ns = EXCLUDED.updated_at_ns \
                 WHERE COALESCE((SELECT last_lsn FROM anvil_cdc_checkpoints WHERE shard_id = {shard_id}), 0) < {};",
                a.id,
                a.customer_id,
                a.ledger_id,
                a.product_id,
                sql_quote_str(a.account_type.as_str()),
                a.flags.bits(),
                a.balances.debits_posted,
                a.balances.credits_posted,
                a.balances.debits_pending,
                a.balances.credits_pending,
                a.overdraft_limit,
                a.min_balance,
                a.max_single_debit,
                a.accrued_interest_nano,
                a.last_accrual_day,
                a.last_fee_day,
                a.code,
                sql_quote_str(a.name.as_str()),
                a.created_at_ns,
                a.updated_at_ns,
                rec.lsn
            );
        }
        WalRecordType::CommitTransferBatch => {
            let count = r.read_u32_count(100)?;
            for _ in 0..count {
                let tx = r.read_transfer()?;
                emit_transfer_projection_sql(shard_id, &tx, sql);
            }
        }
        WalRecordType::AccrueInterestBatch => {
            let day = r.read_u32()?;
            let count = r.read_u32_count(32)?;
            for _ in 0..count {
                let acct_id = r.read_u128()?;
                let delta_nano = r.read_u128()?;
                // Strictly idempotent per `(account_id, business_day)` via `last_accrual_day < day`!
                let _ = writeln!(
                    sql,
                    "UPDATE anvil_accounts SET accrued_interest_nano = accrued_interest_nano + {delta_nano}, \
                     last_accrual_day = {day}, updated_at_ns = {} \
                     WHERE shard_id = {shard_id} AND account_id = {acct_id} AND last_accrual_day < {day};",
                    rec.timestamp_ns
                );
            }
        }
        WalRecordType::CapitalizeInterestBatch => {
            let count = r.read_u32_count(132)?;
            for _ in 0..count {
                let acct_id = r.read_u128()?;
                let rem_nano = r.read_u128()?;
                let tx = r.read_transfer()?;
                // CRITICAL (R2-P0-12): Fold `accrued_interest_nano` into `upd_d` or `upd_c`
                // so PostgreSQL NEVER updates the same `anvil_accounts` row twice in one CTE!
                let extra_set = format!("accrued_interest_nano = {rem_nano}");
                emit_transfer_projection_sql_with_extra(
                    shard_id,
                    &tx,
                    Some((acct_id, extra_set.as_str())),
                    sql,
                );
            }
        }
        WalRecordType::ExpirePendingBatch => {
            let ts = r.read_u64()?;
            let count = r.read_u32_count(16)?;
            for _ in 0..count {
                let pid = r.read_u128()?;
                // Atomic CTE: transitions PENDING -> PENDING_VOIDED once and decrements pending balances ONLY if transitioned!
                let _ = writeln!(
                    sql,
                    "WITH voided AS (\
                       UPDATE anvil_transfers SET status = 'PENDING_VOIDED' \
                       WHERE shard_id = {shard_id} AND transfer_id = {pid} AND status = 'PENDING' \
                       RETURNING debit_account_id, credit_account_id, amount\
                     ), upd_d AS (\
                       UPDATE anvil_accounts a SET debits_pending = a.debits_pending - v.amount, updated_at_ns = {ts} \
                       FROM voided v WHERE a.shard_id = {shard_id} AND a.account_id = v.debit_account_id\
                     ), upd_c AS (\
                       UPDATE anvil_accounts a SET credits_pending = a.credits_pending - v.amount, updated_at_ns = {ts} \
                       FROM voided v WHERE a.shard_id = {shard_id} AND a.account_id = v.credit_account_id\
                     ) SELECT COUNT(*) FROM voided;"
                );
            }
        }
        WalRecordType::CollectMaintenanceFeeBatch => {
            let day = r.read_u32()?;
            let count = r.read_u32_count(116)?;
            for _ in 0..count {
                let acct_id = r.read_u128()?;
                let tx = r.read_transfer()?;
                // CRITICAL (R2-P0-12): Fold `last_fee_day` directly into `upd_d`/`upd_c`
                // to eliminate PostgreSQL `TM_SelfModified` same-row CTE update collisions!
                let extra_set = format!("last_fee_day = {day}");
                emit_transfer_projection_sql_with_extra(
                    shard_id,
                    &tx,
                    Some((acct_id, extra_set.as_str())),
                    sql,
                );
            }
        }
        WalRecordType::RecordAbortPendingTombstone => {
            // Internal 2PC anti-zombie-prepare tombstone; no PostgreSQL projection needed.
            let _pending_id = r.read_u128()?;
        }
    }
    Ok(())
}

fn emit_transfer_projection_sql(shard_id: u32, tx: &Transfer, sql: &mut String) {
    emit_transfer_projection_sql_with_extra(shard_id, tx, None, sql);
}

/// Emit a SINGLE strictly idempotent multi-CTE SQL statement per transfer (D-08, R2-P0-12):
/// `INSERT INTO anvil_transfers ... ON CONFLICT DO NOTHING RETURNING ...` drives
/// ALL account balance & parent-status updates, so replaying a batch is a 100%
/// mathematical no-op (zero 2x balance corruption, zero negative pending!).
///
/// Any extra per-account column assignment (`accrued_interest_nano`, `last_fee_day`)
/// targeting either `tx.debit_account_id` or `tx.credit_account_id` is folded
/// directly into `upd_d` or `upd_c` so every `anvil_accounts` row is updated at
/// most ONCE per SQL statement (preventing PostgreSQL `TM_SelfModified` silent skips).
fn emit_transfer_projection_sql_with_extra(
    shard_id: u32,
    tx: &Transfer,
    extra_account_set: Option<(AccountId, &str)>,
    sql: &mut String,
) {
    let mut debit_extra = String::new();
    let mut credit_extra = String::new();
    let mut extra_part = String::new();
    if let Some((target_id, set_clause)) = extra_account_set {
        if target_id == tx.debit_account_id {
            debit_extra = format!(", {set_clause}");
        } else if target_id == tx.credit_account_id {
            credit_extra = format!(", {set_clause}");
        } else {
            // Disjoint third account: safe to update in a separate CTE without row collision.
            extra_part = format!(
                ", upd_extra AS (UPDATE anvil_accounts SET {set_clause}, updated_at_ns = {} \
                 FROM ins WHERE anvil_accounts.shard_id = {shard_id} AND anvil_accounts.account_id = {target_id})",
                tx.timestamp_ns
            );
        }
    }

    let insert_cte = format!(
        "WITH ins AS (\
           INSERT INTO anvil_transfers \
           (shard_id, transfer_id, debit_account_id, credit_account_id, ledger_id, requested_amount, amount, \
            pending_id, timeout_secs, code, flags, status, lsn, timestamp_ns, memo) \
           VALUES ({shard_id}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
           ON CONFLICT (shard_id, transfer_id) DO NOTHING \
           RETURNING debit_account_id, credit_account_id, amount, pending_id\
         )",
        tx.id,
        tx.debit_account_id,
        tx.credit_account_id,
        tx.ledger_id,
        tx.requested_amount,
        tx.amount,
        tx.pending_id,
        tx.timeout_secs,
        tx.code,
        tx.flags.bits(),
        sql_quote_str(tx.status.as_str()),
        tx.lsn,
        tx.timestamp_ns,
        sql_quote_str(tx.memo.as_str())
    );

    if tx.flags.contains(TransferFlags::POST_PENDING) {
        let _ = writeln!(
            sql,
            "{insert_cte}, orig AS (\
               UPDATE anvil_transfers SET status = 'PENDING_POSTED' \
               FROM ins WHERE anvil_transfers.shard_id = {shard_id} \
                 AND anvil_transfers.transfer_id = ins.pending_id \
                 AND anvil_transfers.status = 'PENDING' \
               RETURNING anvil_transfers.amount AS orig_amount\
             ), upd_d AS (\
               UPDATE anvil_accounts a SET \
                 debits_pending = a.debits_pending - orig.orig_amount, \
                 debits_posted = a.debits_posted + ins.amount{debit_extra}, \
                 updated_at_ns = {} \
               FROM ins, orig WHERE a.shard_id = {shard_id} AND a.account_id = ins.debit_account_id\
             ), upd_c AS (\
               UPDATE anvil_accounts a SET \
                 credits_pending = a.credits_pending - orig.orig_amount, \
                 credits_posted = a.credits_posted + ins.amount{credit_extra}, \
                 updated_at_ns = {} \
               FROM ins, orig WHERE a.shard_id = {shard_id} AND a.account_id = ins.credit_account_id\
             ){extra_part} SELECT COUNT(*) FROM ins;",
            tx.timestamp_ns, tx.timestamp_ns
        );
    } else if tx.flags.contains(TransferFlags::VOID_PENDING) {
        let _ = writeln!(
            sql,
            "{insert_cte}, orig AS (\
               UPDATE anvil_transfers SET status = 'PENDING_VOIDED' \
               FROM ins WHERE anvil_transfers.shard_id = {shard_id} \
                 AND anvil_transfers.transfer_id = ins.pending_id \
                 AND anvil_transfers.status = 'PENDING' \
               RETURNING anvil_transfers.amount AS orig_amount\
             ), upd_d AS (\
               UPDATE anvil_accounts a SET \
                 debits_pending = a.debits_pending - orig.orig_amount{debit_extra}, \
                 updated_at_ns = {} \
               FROM ins, orig WHERE a.shard_id = {shard_id} AND a.account_id = ins.debit_account_id\
             ), upd_c AS (\
               UPDATE anvil_accounts a SET \
                 credits_pending = a.credits_pending - orig.orig_amount{credit_extra}, \
                 updated_at_ns = {} \
               FROM ins, orig WHERE a.shard_id = {shard_id} AND a.account_id = ins.credit_account_id\
             ){extra_part} SELECT COUNT(*) FROM ins;",
            tx.timestamp_ns, tx.timestamp_ns
        );
    } else if tx.flags.contains(TransferFlags::PENDING) {
        let _ = writeln!(
            sql,
            "{insert_cte}, upd_d AS (\
               UPDATE anvil_accounts a SET debits_pending = a.debits_pending + ins.amount{debit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.debit_account_id\
             ), upd_c AS (\
               UPDATE anvil_accounts a SET credits_pending = a.credits_pending + ins.amount{credit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.credit_account_id\
             ){extra_part} SELECT COUNT(*) FROM ins;",
            tx.timestamp_ns, tx.timestamp_ns
        );
    } else if tx.flags.contains(TransferFlags::REVERSAL) && tx.pending_id != 0 {
        let _ = writeln!(
            sql,
            "{insert_cte}, upd_orig AS (\
               UPDATE anvil_transfers SET status = 'REVERSED' \
               FROM ins WHERE anvil_transfers.shard_id = {shard_id} AND anvil_transfers.transfer_id = ins.pending_id\
             ), upd_d AS (\
               UPDATE anvil_accounts a SET debits_posted = a.debits_posted + ins.amount{debit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.debit_account_id\
             ), upd_c AS (\
               UPDATE anvil_accounts a SET credits_posted = a.credits_posted + ins.amount{credit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.credit_account_id\
             ){extra_part} SELECT COUNT(*) FROM ins;",
            tx.timestamp_ns, tx.timestamp_ns
        );
    } else {
        let _ = writeln!(
            sql,
            "{insert_cte}, upd_d AS (\
               UPDATE anvil_accounts a SET debits_posted = a.debits_posted + ins.amount{debit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.debit_account_id\
             ), upd_c AS (\
               UPDATE anvil_accounts a SET credits_posted = a.credits_posted + ins.amount{credit_extra}, updated_at_ns = {} \
               FROM ins WHERE a.shard_id = {shard_id} AND a.account_id = ins.credit_account_id\
             ){extra_part} SELECT COUNT(*) FROM ins;",
            tx.timestamp_ns, tx.timestamp_ns
        );
    }
}

// ============================================================================
// Pluggable `CdcSink` Trait & Production `PostgresSink`
// ============================================================================

/// Pluggable downstream CDC projection sink (PostgreSQL today; extensible to ClickHouse, etc.).
pub trait CdcSink: Send {
    fn init_schema(&mut self) -> BankResult<()>;
    fn load_checkpoint(&mut self, shard_id: u32) -> BankResult<(Lsn, [u8; 32])>;
    fn apply_batch(&mut self, shard_id: u32, records: &[WalRecord]) -> BankResult<Lsn>;
    /// Re-establish downstream connection after a transient disconnect or error (D-08).
    fn reconnect(&mut self) -> BankResult<()> {
        Ok(())
    }
}

/// PostgreSQL aggregate reconciliation snapshot queried from `anvil_accounts` + `anvil_cdc_checkpoints`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgLedgerReconcileRow {
    pub ledger_id: LedgerId,
    pub total_debits_posted: Amount,
    pub total_credits_posted: Amount,
    pub total_debits_pending: Amount,
    pub total_credits_pending: Amount,
    pub account_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossSystemReconcileReport {
    pub shard_id: u32,
    pub pg_checkpoint_lsn: Lsn,
    pub pg_head_hash: String,
    pub anvil_lsn: Lsn,
    pub anvil_head_hash: String,
    pub pg_ledgers: Vec<PgLedgerReconcileRow>,
    pub pg_double_entry_balanced: bool,
    pub caught_up_and_hash_matched: bool,
    pub balances_matched: bool,
    pub ok: bool,
}

/// Live PostgreSQL CDC Sink built on Anvil's pure-Rust PG Wire v3 client.
pub struct PostgresSink {
    cfg: PgConfig,
    conn: PgConnection,
}

impl PostgresSink {
    pub fn connect(cfg: PgConfig) -> BankResult<Self> {
        let conn = PgConnection::connect(&cfg)?;
        Ok(Self { cfg, conn })
    }

    pub fn reconnect(&mut self) -> BankResult<()> {
        self.conn = PgConnection::connect(&self.cfg)?;
        Ok(())
    }

    /// Query historical transfers for `account_id` up to `up_to_lsn` from PostgreSQL
    /// for Read-Your-Own-Writes (RYOW) Hybrid Statement Merging!
    pub fn query_account_transfers_up_to_lsn(
        &mut self,
        shard_id: u32,
        account_id: AccountId,
        up_to_lsn: Lsn,
        to_ts_ns: TimestampNs,
    ) -> BankResult<Vec<Transfer>> {
        let sql = format!(
            "SELECT transfer_id, debit_account_id, credit_account_id, ledger_id, requested_amount, \
                    amount, pending_id, timeout_secs, code, flags, status, lsn, timestamp_ns, memo \
             FROM anvil_transfers \
             WHERE shard_id = {shard_id} \
               AND (debit_account_id = {account_id} OR credit_account_id = {account_id}) \
               AND lsn <= {up_to_lsn} AND timestamp_ns <= {to_ts_ns} \
             ORDER BY timestamp_ns ASC, lsn ASC, transfer_id ASC;"
        );
        let rows = self.conn.query_rows(&sql)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if row.len() < 14 {
                return Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "unexpected column count from PostgreSQL anvil_transfers query",
                ));
            }
            out.push(Transfer {
                id: parse_col_u128(&row[0])?,
                debit_account_id: parse_col_u128(&row[1])?,
                credit_account_id: parse_col_u128(&row[2])?,
                ledger_id: parse_col_u64(&row[3])? as u32,
                requested_amount: parse_col_u128(&row[4])?,
                amount: parse_col_u128(&row[5])?,
                pending_id: parse_col_u128(&row[6])?,
                timeout_secs: parse_col_u64(&row[7])? as u32,
                code: parse_col_u64(&row[8])? as u16,
                flags: TransferFlags::from_bits(parse_col_u64(&row[9])? as u32),
                status: parse_transfer_status(row[10].as_deref().unwrap_or(""))?,
                lsn: parse_col_u64(&row[11])?,
                timestamp_ns: parse_col_u64(&row[12])?,
                memo: FixedStr::from_str_trunc(row[13].as_deref().unwrap_or("")),
            });
        }
        Ok(out)
    }

    /// Query PostgreSQL per-ledger aggregate sums for Cross-System EOD Reconciliation.
    pub fn query_reconcile_rows(&mut self, shard_id: u32) -> BankResult<Vec<PgLedgerReconcileRow>> {
        let sql = format!(
            "SELECT ledger_id, COALESCE(SUM(debits_posted), 0), COALESCE(SUM(credits_posted), 0), \
                    COALESCE(SUM(debits_pending), 0), COALESCE(SUM(credits_pending), 0), COUNT(*) \
             FROM anvil_accounts \
             WHERE shard_id = {shard_id} \
             GROUP BY ledger_id ORDER BY ledger_id ASC;"
        );
        let rows = self.conn.query_rows(&sql)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if row.len() < 6 {
                return Err(BankError::new(
                    ErrorCode::ProtocolError,
                    "unexpected column count from PostgreSQL reconcile query",
                ));
            }
            out.push(PgLedgerReconcileRow {
                ledger_id: parse_col_u64(&row[0])? as u32,
                total_debits_posted: parse_col_u128(&row[1])?,
                total_credits_posted: parse_col_u128(&row[2])?,
                total_debits_pending: parse_col_u128(&row[3])?,
                total_credits_pending: parse_col_u128(&row[4])?,
                account_count: parse_col_u64(&row[5])?,
            });
        }
        Ok(out)
    }
}

impl CdcSink for PostgresSink {
    fn init_schema(&mut self) -> BankResult<()> {
        self.conn.execute(PG_SCHEMA_SQL)
    }

    fn load_checkpoint(&mut self, shard_id: u32) -> BankResult<(Lsn, [u8; 32])> {
        let sql = format!(
            "SELECT last_lsn, head_hash FROM anvil_cdc_checkpoints WHERE shard_id = {shard_id};"
        );
        let rows = self.conn.query_rows(&sql)?;
        let Some(row) = rows.first() else {
            return Ok((0, GENESIS_HASH));
        };
        let lsn = parse_col_u64(&row[0])?;
        let hash_hex = row[1].as_deref().unwrap_or("");
        let hash = decode_hex_32(hash_hex)?;
        Ok((lsn, hash))
    }

    fn apply_batch(&mut self, shard_id: u32, records: &[WalRecord]) -> BankResult<Lsn> {
        if records.is_empty() {
            return Ok(0);
        }
        let sql = compile_wal_batch_to_pg_sql(shard_id, records)?;
        self.conn.execute(&sql)?;
        Ok(records.last().unwrap().lsn)
    }

    fn reconnect(&mut self) -> BankResult<()> {
        PostgresSink::reconnect(self)
    }
}

// ============================================================================
// RYOW Hybrid Statement Merger & Cross-System EOD Reconciler
// ============================================================================

/// Build a Read-Your-Own-Writes (RYOW) [`AccountStatement`] by stitching
/// PostgreSQL history (`lsn <= pg_checkpoint_lsn`) with Anvil Hot Core transfers
/// (`lsn > pg_checkpoint_lsn`) at the exact LSN cutover boundary — zero gap, zero duplicate!
pub fn build_hybrid_ryow_statement(
    account: &Account,
    currency: Currency,
    pg_transfers: Vec<Transfer>,
    hot_transfers_after_pg: Vec<Transfer>,
    from_ts_ns: TimestampNs,
    to_ts_ns: TimestampNs,
) -> BankResult<AccountStatement> {
    let mut merged = Vec::with_capacity(pg_transfers.len() + hot_transfers_after_pg.len());
    merged.extend(pg_transfers);
    merged.extend(hot_transfers_after_pg);
    merged.sort_unstable_by_key(|t| (t.timestamp_ns, t.lsn, t.id));
    merged.dedup_by_key(|t| t.id);
    let refs: Vec<&Transfer> = merged.iter().collect();
    build_account_statement(account, currency, &refs, from_ts_ns, to_ts_ns)
}

/// Cross-system EOD reconciliation comparing Anvil Hot Core against PostgreSQL
/// (double-entry sums, LSN progress, and cryptographic SHA-256 `head_hash`).
/// Correctly handles empty registered ledgers (0 accounts) and uses a single
/// `REPEATABLE READ READ ONLY` transaction snapshot in PostgreSQL (D-11).
pub fn reconcile_anvil_with_postgres(
    shard_id: u32,
    anvil: &mut BinaryClient,
    pg: &mut PostgresSink,
) -> BankResult<CrossSystemReconcileReport> {
    // Wrap PG reads in one consistent MVCC snapshot transaction (D-11, R2-P2-07).
    pg.conn
        .execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;")?;
    let pg_res = (|| -> BankResult<(Lsn, [u8; 32], Vec<PgLedgerReconcileRow>)> {
        let (lsn, hash) = pg.load_checkpoint(shard_id)?;
        let rows = pg.query_reconcile_rows(shard_id)?;
        Ok((lsn, hash, rows))
    })();
    let (pg_lsn, pg_hash_bytes, pg_ledgers) = match pg_res {
        Ok(vals) => {
            pg.conn.execute("COMMIT;")?;
            vals
        }
        Err(err) => {
            let _ = pg.conn.execute("ROLLBACK;");
            return Err(err);
        }
    };

    let pg_head_hash = hex_encode(&pg_hash_bytes);
    let m = anvil.metrics()?;
    let anvil_head_hash = hex_encode(&m.head_hash);
    let tb = anvil.trial_balance()?;

    let pg_double_entry_balanced = pg_ledgers.iter().all(|r| {
        r.total_debits_posted == r.total_credits_posted
            && r.total_debits_pending == r.total_credits_pending
    });
    let caught_up_and_hash_matched =
        tb.as_of_lsn == m.last_lsn && pg_lsn == m.last_lsn && pg_head_hash == anvil_head_hash;

    // Compare every Anvil ledger (treating empty 0-account ledgers as matching absent GROUP BY rows)
    // AND ensure PG has no extra unexpected ledgers!
    let mut balances_matched = caught_up_and_hash_matched;
    if balances_matched {
        for al in &tb.ledgers {
            match pg_ledgers.iter().find(|r| r.ledger_id == al.ledger_id) {
                Some(pl) => {
                    if pl.total_debits_posted != al.total_debits_posted
                        || pl.total_credits_posted != al.total_credits_posted
                        || pl.total_debits_pending != al.total_debits_pending
                        || pl.total_credits_pending != al.total_credits_pending
                        || pl.account_count != al.account_count
                    {
                        balances_matched = false;
                        break;
                    }
                }
                None => {
                    // Empty ledger in Anvil legitimately produces no GROUP BY row in PG (D-11)
                    if al.account_count != 0
                        || al.total_debits_posted != 0
                        || al.total_credits_posted != 0
                        || al.total_debits_pending != 0
                        || al.total_credits_pending != 0
                    {
                        balances_matched = false;
                        break;
                    }
                }
            }
        }
        // Reject stray PG ledgers absent from Anvil
        if balances_matched
            && pg_ledgers
                .iter()
                .any(|pl| !tb.ledgers.iter().any(|al| al.ledger_id == pl.ledger_id))
        {
            balances_matched = false;
        }
    }

    let ok = tb.all_balanced && pg_double_entry_balanced && balances_matched;
    Ok(CrossSystemReconcileReport {
        shard_id,
        pg_checkpoint_lsn: pg_lsn,
        pg_head_hash,
        anvil_lsn: m.last_lsn,
        anvil_head_hash,
        pg_ledgers,
        pg_double_entry_balanced,
        caught_up_and_hash_matched,
        balances_matched,
        ok,
    })
}

// ============================================================================
// Continuous Background CDC Worker (`CdcWorker`)
// ============================================================================

/// Continuous WAL-to-PostgreSQL streaming projection worker with CRC32C + SHA-256
/// verification, atomic checkpointing, automatic PostgreSQL reconnection (D-08),
/// and `AckCdcLsn` feedback to Anvil Hot Core.
pub struct CdcWorker {
    stop: Arc<AtomicBool>,
    last_projected_lsn: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl CdcWorker {
    pub fn start<S: CdcSink + 'static>(
        shard_id: u32,
        consumer_id: u64,
        anvil_addr: SocketAddr,
        sink: S,
        init_schema: bool,
        batch_frames: u32,
        stop: Arc<AtomicBool>,
    ) -> BankResult<Self> {
        Self::start_with_auth(
            shard_id,
            consumer_id,
            anvil_addr,
            sink,
            init_schema,
            batch_frames,
            stop,
            None,
            None,
            None,
        )
    }

    /// Start a hardened background CDC worker supporting TLS 1.3/mTLS and RBAC
    /// `ANVIL_REPLICATION_TOKEN` authentication against Anvil Hot Core (R2-P0-14).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_auth<S: CdcSink + 'static>(
        shard_id: u32,
        consumer_id: u64,
        anvil_addr: SocketAddr,
        mut sink: S,
        init_schema: bool,
        batch_frames: u32,
        stop: Arc<AtomicBool>,
        tls: Option<Arc<rustls::ClientConfig>>,
        server_name: Option<String>,
        auth_token: Option<String>,
    ) -> BankResult<Self> {
        if init_schema {
            sink.init_schema()?;
        }
        let (mut cursor_lsn, mut cursor_hash) = sink.load_checkpoint(shard_id)?;
        let last_projected_lsn = Arc::new(AtomicU64::new(cursor_lsn));
        let lsn_gauge = Arc::clone(&last_projected_lsn);
        let worker_stop = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name(format!("anvil-cdc-s{shard_id}"))
            .spawn(move || {
                let mut client: Option<BinaryClient> = None;
                let mut last_err_log = std::time::Instant::now() - Duration::from_secs(60);
                let mut log_err = |msg: &str| {
                    let now = std::time::Instant::now();
                    if now.duration_since(last_err_log) >= Duration::from_secs(5) {
                        eprintln!("[anvil-cdc shard={shard_id}] {msg}");
                        last_err_log = now;
                    }
                };

                while !worker_stop.load(Ordering::Relaxed) {
                    if client.is_none() {
                        let connect_res = match &tls {
                            Some(tls_cfg) => {
                                let sni = server_name
                                    .clone()
                                    .unwrap_or_else(|| anvil_addr.ip().to_string());
                                BinaryClient::connect_tls_with_timeout(
                                    anvil_addr,
                                    &sni,
                                    Arc::clone(tls_cfg),
                                    Duration::from_secs(5),
                                    Duration::from_secs(30),
                                )
                            }
                            None => BinaryClient::connect_with_timeout(
                                anvil_addr,
                                Duration::from_secs(5),
                                Duration::from_secs(30),
                            ),
                        };
                        match connect_res {
                            Ok(mut c) => {
                                if let Some(ref tok) = auth_token
                                    && let Err(e) = c.authenticate(tok)
                                {
                                    log_err(&format!("authentication failed against {anvil_addr}: {e}"));
                                    thread::sleep(Duration::from_millis(500));
                                    continue;
                                }
                                if cursor_lsn > 0 {
                                    let _ = c.ack_cdc_lsn(cursor_lsn);
                                }
                                client = Some(c);
                            }
                            Err(e) => {
                                log_err(&format!("connect to {anvil_addr} failed: {e}"));
                                thread::sleep(Duration::from_millis(100));
                                continue;
                            }
                        }
                    }

                    let c = client.as_mut().unwrap();
                    match c.fetch_wal_frames(consumer_id, 0, cursor_lsn, batch_frames, 50) {
                        Ok((_term, raw_frames)) => {
                            if raw_frames.is_empty() {
                                continue;
                            }
                            let mut decoded = Vec::with_capacity(raw_frames.len());
                            let mut expected_lsn = cursor_lsn + 1;
                            let mut expected_prev = cursor_hash;
                            let mut decode_ok = true;

                            for raw in &raw_frames {
                                match verify_and_decode_raw_wal_frame(
                                    raw,
                                    Some(expected_lsn),
                                    Some(expected_prev),
                                ) {
                                    Ok(rec) => {
                                        expected_lsn = rec.lsn + 1;
                                        expected_prev = rec.record_hash;
                                        decoded.push(rec);
                                    }
                                    Err(e) => {
                                        log_err(&format!("WAL frame verification failed: {e}"));
                                        decode_ok = false;
                                        break;
                                    }
                                }
                            }
                            if !decode_ok || decoded.is_empty() {
                                thread::sleep(Duration::from_millis(100));
                                continue;
                            }

                            match sink.apply_batch(shard_id, &decoded) {
                                Ok(committed_lsn) => {
                                    cursor_lsn = committed_lsn;
                                    cursor_hash = decoded.last().unwrap().record_hash;
                                    lsn_gauge.store(cursor_lsn, Ordering::SeqCst);
                                    if let Err(e) = c.ack_cdc_lsn(cursor_lsn) {
                                        log_err(&format!("AckCdcLsn({cursor_lsn}) failed: {e}"));
                                        client = None;
                                    }
                                }
                                Err(e) => {
                                    log_err(&format!("PostgreSQL apply_batch failed: {e}"));
                                    // CRITICAL (D-08): Reconnect to PostgreSQL & reload durable
                                    // checkpoint so transient drops never permanently stall CDC!
                                    if sink.reconnect().is_ok()
                                        && let Ok((ck_lsn, ck_hash)) =
                                            sink.load_checkpoint(shard_id)
                                    {
                                        cursor_lsn = ck_lsn;
                                        cursor_hash = ck_hash;
                                        lsn_gauge.store(cursor_lsn, Ordering::SeqCst);
                                    }
                                    thread::sleep(Duration::from_millis(100));
                                }
                            }
                        }
                        Err(e) => {
                            log_err(&format!("fetch_wal_frames failed: {e}"));
                            client = None;
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            })?;

        Ok(Self {
            stop,
            last_projected_lsn,
            handle: Some(handle),
        })
    }

    pub fn last_projected_lsn(&self) -> Lsn {
        self.last_projected_lsn.load(Ordering::SeqCst)
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CdcWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ============================================================================
// Parsing Helpers
// ============================================================================

fn parse_col_u128(col: &Option<String>) -> BankResult<u128> {
    col.as_deref()
        .unwrap_or("0")
        .trim()
        .parse::<u128>()
        .map_err(|_| BankError::new(ErrorCode::ProtocolError, "invalid u128 from PostgreSQL"))
}

fn parse_col_u64(col: &Option<String>) -> BankResult<u64> {
    col.as_deref()
        .unwrap_or("0")
        .trim()
        .parse::<u64>()
        .map_err(|_| BankError::new(ErrorCode::ProtocolError, "invalid u64 from PostgreSQL"))
}

fn parse_transfer_status(s: &str) -> BankResult<TransferStatus> {
    match s {
        "POSTED" => Ok(TransferStatus::Posted),
        "PENDING" => Ok(TransferStatus::Pending),
        "PENDING_POSTED" => Ok(TransferStatus::PendingPosted),
        "PENDING_VOIDED" => Ok(TransferStatus::PendingVoided),
        "REVERSED" => Ok(TransferStatus::Reversed),
        "VOID_RECORD" => Ok(TransferStatus::VoidRecord),
        other => Err(BankError::new(
            ErrorCode::ProtocolError,
            format!("unknown transfer status '{other}' from PostgreSQL"),
        )),
    }
}

fn decode_hex_32(s: &str) -> BankResult<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(BankError::new(
            ErrorCode::CorruptRecord,
            format!("expected 64-char hex SHA-256 hash, got len {}", s.len()),
        ));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| {
            BankError::new(ErrorCode::CorruptRecord, "invalid hex character in hash")
        })?;
    }
    Ok(out)
}
