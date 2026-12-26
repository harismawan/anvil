#![allow(clippy::field_reassign_with_default)]

//! Sharding 2PC, Virtual-Bucket Migration Fencing & PostgreSQL CDC Hardening Tests.

mod common;

use anvil::cdc::pg_wire::ScramClientState;
use anvil::storage::wal::{GENESIS_HASH, WalConfig, WalRecordType};
use anvil::{
    AccountFlags, AccountType, AuthConfig, BankService, BinaryClient, BinaryServer,
    BinaryServerConfig, CdcSink, CdcWorker, CoreBankEngine, CreateAccountInput,
    CreateCustomerInput, CreateProductInput, Currency, CustomerStatus, CustomerType,
    DayCountConvention, EngineConfig, EodOptions, ErrorCode, ExecutionOrigin, FixedStr,
    FollowerReplicator, InFlightBucketMigration, KycTier, MigratingAccountPlan, NetEndpoint,
    NodeRole, PG_SCHEMA_SQL, PgConfig, PgConnection, PgSslMode, ProductCategory, ShardEndpoint,
    ShardStrategy, ShardedCluster, ShardedTransferResult, SyncPolicy, TransferFlags, TransferInput,
    TransferOutcome, Wal, bucket_of_account, build_client_tls_config, build_init_schema_sql,
    build_server_tls_config, compile_wal_batch_to_pg_sql, transfer_code, transit_gl_account_id,
};
use common::{generate_test_tls_certs, tmp_dir};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn test_2pc_aborted_retry_no_mint_and_transit_gl_theft_blocked() {
    let dir0 = tmp_dir("2pc_s0");
    let dir1 = tmp_dir("2pc_s1");
    let coord_dir = tmp_dir("2pc_coord");

    let mut c0 = EngineConfig::durable(&dir0);
    c0.sync_policy = SyncPolicy::None;
    let mut c1 = EngineConfig::durable(&dir1);
    c1.sync_policy = SyncPolicy::None;

    let svc0 = BankService::start(CoreBankEngine::open(c0).unwrap(), 1024, 32).unwrap();
    let svc1 = BankService::start(CoreBankEngine::open(c1).unwrap(), 1024, 32).unwrap();

    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::local(svc0.client()),
            ShardEndpoint::local(svc1.client()),
        ],
        ShardStrategy::Modulo,
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // Shard 0: Vault 1000, Alice 2000; Shard 1: Frozen Bob 2001
    cluster
        .create_account_on_shard(
            0,
            &CreateAccountInput {
                id: 1000,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 1000,
                name: FixedStr::from_str_trunc("VAULT"),
            },
        )
        .unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 2000, // shard 0
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2000,
            name: FixedStr::from_str_trunc("ALICE"),
        })
        .unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 2001, // shard 1 (FROZEN initially!)
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN),
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("BOB"),
        })
        .unwrap();

    // Seed Alice with 10_000
    assert!(
        cluster
            .submit_transfer(TransferInput {
                id: 1,
                debit_account_id: 1000,
                credit_account_id: 2000,
                ledger_id: 1,
                amount: 10_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            })
            .unwrap()
            .is_committed()
    );

    // D-07: Direct client theft from TRANSIT_GL MUST be blocked on BOTH cluster & direct shard!
    let transit = transit_gl_account_id(1);
    let steal_cluster = cluster.submit_transfer(TransferInput {
        id: 50,
        debit_account_id: transit,
        credit_account_id: 2000,
        ledger_id: 1,
        amount: 999_999,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::STANDARD,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    });
    assert_eq!(
        steal_cluster.unwrap_err().code,
        ErrorCode::ReservedSystemAccount
    );

    let steal_direct = svc0
        .client()
        .submit_transfers(vec![TransferInput {
            id: 51,
            debit_account_id: transit,
            credit_account_id: 2000,
            ledger_id: 1,
            amount: 999_999,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        steal_direct[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReservedSystemAccount,
            ..
        }
    ));

    // D-05: Attempt cross-shard transfer id=777 to Frozen Bob -> ABORTS cleanly!
    let xfer_777 = TransferInput {
        id: 777,
        debit_account_id: 2000,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 3_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc("abort-then-retry"),
    };
    let r1 = cluster.submit_transfer(xfer_777.clone()).unwrap();
    assert!(matches!(
        r1,
        ShardedTransferResult::CrossShardAborted { .. }
    ));

    // Now unfreeze Bob and RETRY the exact same aborted `tx_id = 777`!
    // Before D-05 fix, this printed 3,000 out of thin air on Shard 1!
    svc1.client()
        .update_account(
            2001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
            None,
            None,
            None,
        )
        .unwrap();
    let r2 = cluster.submit_transfer(xfer_777).unwrap();
    assert!(matches!(
        r2,
        ShardedTransferResult::CrossShardAborted { .. }
    ));

    // Verify ZERO money minted: Alice == 10_000, Bob == 0, global trial balance exact!
    assert_eq!(
        cluster.get_account(2000).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert_eq!(
        cluster.get_account(2001).unwrap().posted_balance().unwrap(),
        0
    );
    let ctb = cluster.consolidated_trial_balance().unwrap();
    assert!(ctb.all_globally_balanced);
    assert_eq!(ctb.ledgers[0].transit_gl_posted_net, 0);

    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir0);
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&coord_dir);
}

// ============================================================================
// Surface 3b: PostgreSQL CDC Schema, Idempotent CTEs, SQLi & SCRAM Attacks
// ============================================================================

#[test]
fn test_pg_cdc_schema_cte_scram_and_sqli_guards() {
    // D-08: DDL widens u64 -> NUMERIC(20,0) and u32 -> BIGINT (no signed overflow!)
    assert!(PG_SCHEMA_SQL.contains("last_lsn        NUMERIC(20, 0)"));
    assert!(PG_SCHEMA_SQL.contains("timeout_secs        BIGINT"));
    assert!(PG_SCHEMA_SQL.contains("numeric_code    INTEGER"));

    // D-08: Compiled batch SQL uses pg_advisory_xact_lock + idempotent CTE `WITH ins AS (...)`!
    let mut enc = anvil::storage::codec::BinWriter::with_capacity(256);
    enc.write_u32(1);
    enc.write_transfer(&anvil::Transfer {
        id: 42,
        debit_account_id: 1001,
        credit_account_id: 2001,
        ledger_id: 1,
        requested_amount: 500,
        amount: 500,
        pending_id: 0,
        timeout_secs: u32::MAX, // Previously overflowed PG INTEGER (SQLSTATE 22003)!
        code: u16::MAX,
        flags: TransferFlags::NONE,
        status: anvil::TransferStatus::Posted,
        lsn: 1,
        timestamp_ns: u64::MAX, // Previously overflowed PG BIGINT (SQLSTATE 22003)!
        memo: FixedStr::from_str_trunc("test\\' ; DROP TABLE anvil_accounts; --"),
    });
    let sql = compile_wal_batch_to_pg_sql(
        0,
        &[anvil::storage::wal::WalRecord {
            lsn: 1,
            timestamp_ns: u64::MAX,
            record_type: WalRecordType::CommitTransferBatch,
            prev_hash: [0u8; 32],
            record_hash: [1u8; 32],
            payload: enc.into_vec(),
        }],
    )
    .unwrap();
    assert!(sql.contains("pg_advisory_xact_lock"));
    assert!(sql.contains("WITH ins AS (INSERT INTO anvil_transfers"));
    assert!(sql.contains("GROUP BY account_id"));
    assert!(sql.contains("WHERE anvil_cdc_checkpoints.last_lsn < EXCLUDED.last_lsn"));

    // Verify Set-Based Batch CTE merges multiple consecutive standard POSTED transfers into ONE
    // multi-row INSERT + pre-aggregated `GROUP BY account_id` UPDATE, while flushing strictly
    // before non-standard (PENDING/REVERSAL) transfers!
    let mut enc2 = anvil::storage::codec::BinWriter::with_capacity(512);
    enc2.write_u32(3);
    for (tid, flags) in [
        (101u128, TransferFlags::NONE),
        (102u128, TransferFlags::NONE),
        (103u128, TransferFlags::PENDING),
    ] {
        enc2.write_transfer(&anvil::Transfer {
            id: tid,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            requested_amount: 250,
            amount: 250,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags,
            status: if flags.contains(TransferFlags::PENDING) {
                anvil::TransferStatus::Pending
            } else {
                anvil::TransferStatus::Posted
            },
            lsn: 2,
            timestamp_ns: 999,
            memo: FixedStr::empty(),
        });
    }
    let batch_sql = compile_wal_batch_to_pg_sql(
        0,
        &[anvil::storage::wal::WalRecord {
            lsn: 2,
            timestamp_ns: 999,
            record_type: WalRecordType::CommitTransferBatch,
            prev_hash: [1u8; 32],
            record_hash: [2u8; 32],
            payload: enc2.into_vec(),
        }],
    )
    .unwrap();
    // 2 INSERT statements total: 1 batched (101 + 102) + 1 single PENDING (103)
    assert_eq!(
        batch_sql.matches("INSERT INTO anvil_transfers").count(),
        2,
        "expected 101+102 merged into 1 multi-row CTE and 103 flushed separately:\n{batch_sql}"
    );
    assert!(batch_sql.contains("VALUES (0, 101,") && batch_sql.contains(", (0, 102,"));
    assert!(batch_sql.contains("VALUES (0, 103,"));

    // S-08: Unbounded PBKDF2 iterations (`u32::MAX`) and empty server nonce MUST be rejected!
    let mut scram = ScramClientState::new("clientnonce123");
    assert!(
        scram
            .process_server_first("r=clientnonce123srv,s=c2FsdA==,i=4294967295", "pw")
            .is_err()
    );
    assert!(
        scram
            .process_server_first("r=clientnonce123,s=c2FsdA==,i=4096", "pw")
            .is_err()
    );

    // S-08: Malicious PG server skipping SCRAM AuthenticationSASLFinal -> MUST be rejected!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).unwrap();
        let len = i32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len - 4];
        s.read_exact(&mut body).unwrap();
        // Send AuthenticationSASL (10) advertising SCRAM-SHA-256
        let mut sasl = 10i32.to_be_bytes().to_vec();
        sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
        let l = (sasl.len() + 4) as i32;
        s.write_all(b"R").unwrap();
        s.write_all(&l.to_be_bytes()).unwrap();
        s.write_all(&sasl).unwrap();
        // Read client-first
        let mut ch = [0u8; 5];
        s.read_exact(&mut ch).unwrap();
        let cl = i32::from_be_bytes([ch[1], ch[2], ch[3], ch[4]]) as usize;
        let mut cb = vec![0u8; cl - 4];
        s.read_exact(&mut cb).unwrap();
        // ATTACK: Skip SASLContinue & SASLFinal and send AuthenticationOk (0) directly!
        s.write_all(b"R").unwrap();
        s.write_all(&8i32.to_be_bytes()).unwrap();
        s.write_all(&0i32.to_be_bytes()).unwrap();
        s.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    });
    let cfg = PgConfig::parse_dsn(&format!(
        "postgres://u:p@127.0.0.1:{}/db?sslmode=disable",
        addr.port()
    ))
    .unwrap();
    assert!(PgConnection::connect(&cfg).is_err());
    h.join().unwrap();

    // D-09: Malicious PG server reporting `standard_conforming_strings = off` MUST be rejected!
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = listener2.accept().unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).unwrap();
        let len = i32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len - 4];
        s.read_exact(&mut body).unwrap();
        // AuthenticationOk
        s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
        // ParameterStatus: standard_conforming_strings = off
        let ps = b"standard_conforming_strings\0off\0";
        let pl = (ps.len() + 4) as i32;
        s.write_all(b"S").unwrap();
        s.write_all(&pl.to_be_bytes()).unwrap();
        s.write_all(ps).unwrap();
        s.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    });
    let cfg2 = PgConfig::parse_dsn(&format!(
        "postgres://u:p@127.0.0.1:{}/db?sslmode=disable",
        addr2.port()
    ))
    .unwrap();
    assert!(PgConnection::connect(&cfg2).is_err());
    h2.join().unwrap();
}

// ============================================================================
// Surface 4: Network Security, Auth/RBAC, Smuggling, OOM & Hash-Flooding
// ============================================================================

#[test]
fn test_migration_bucket_fence_nano_dust_and_cross_migration_idempotency() {
    let dir0 = tmp_dir("mig_s0");
    let dir1 = tmp_dir("mig_s1");
    let coord_dir = tmp_dir("mig_coord");

    let mut cfg0 = EngineConfig::durable(&dir0);
    cfg0.sync_policy = SyncPolicy::None;
    let mut cfg1 = EngineConfig::durable(&dir1);
    cfg1.sync_policy = SyncPolicy::None;

    let svc0 = BankService::start(CoreBankEngine::open(cfg0).unwrap(), 1024, 32).unwrap();
    let svc1 = BankService::start(CoreBankEngine::open(cfg1).unwrap(), 1024, 32).unwrap();

    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::local(svc0.client()),
            ShardEndpoint::local(svc1.client()),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        false,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // Create Interest Expense GL (101) & Vault GL (100) on BOTH shards + Savings Product
    for cli in [svc0.client(), svc1.client()] {
        for (id, ty, name) in [
            (100, AccountType::Asset, "VAULT"),
            (101, AccountType::Expense, "INT_EXP"),
        ] {
            cli.create_account_with_origin(
                CreateAccountInput {
                    id,
                    customer_id: 0,
                    ledger_id: 1,
                    product_id: 0,
                    account_type: ty,
                    flags: AccountFlags::IS_SYSTEM_GL,
                    overdraft_limit: None,
                    min_balance: None,
                    max_single_debit: None,
                    code: id as u16,
                    name: FixedStr::from_str_trunc(name),
                },
                ExecutionOrigin::System,
            )
            .unwrap();
        }
    }
    cluster
        .create_product(&CreateProductInput {
            id: 10,
            code: FixedStr::from_str_trunc("SAV5"),
            name: FixedStr::from_str_trunc("Savings 5%"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            annual_interest_rate_ppm: 50_000,
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 0,
            monthly_maintenance_fee: 0,
            transfer_fee_flat: 0,
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            default_overdraft_limit: 0,
            min_balance: 0,
            max_single_debit: 0,
            interest_gl_account_id: 101,
            fee_income_gl_account_id: 0,
        })
        .unwrap();

    // Find accounts: Alice & Charlie in bucket B (on shard 0), Dave in ANOTHER bucket B2 (on shard 0), Bob on shard 1!
    let mut bucket_b = None;
    let mut alice = 0u128;
    let mut charlie = 0u128;
    let mut dave = 0u128;
    let mut bob = 0u128;
    for cand in 5_000u128..6_000 {
        let s = cluster.shard_of(cand);
        let b = bucket_of_account(cand, 16);
        if s == 0 {
            if bucket_b.is_none() {
                bucket_b = Some(b);
                alice = cand;
            } else if bucket_b == Some(b) && charlie == 0 {
                charlie = cand;
            } else if bucket_b != Some(b) && dave == 0 {
                dave = cand;
            }
        } else if s == 1 && bob == 0 {
            bob = cand;
        }
        if alice != 0 && charlie != 0 && dave != 0 && bob != 0 {
            break;
        }
    }
    let target_bucket = bucket_b.unwrap();

    for (id, prod, name) in [
        (alice, 10, "ALICE"),
        (charlie, 0, "CHARLIE_CLOSED"),
        (dave, 0, "DAVE"),
        (bob, 0, "BOB"),
    ] {
        cluster
            .create_account(&CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: prod,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: (id & 0xFFFF) as u16,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }
    // Permanently CLOSE Charlie on Shard 0 (tombstone MUST survive migration without error!)
    svc0.client()
        .update_account(
            charlie,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::CLOSED)),
            None,
            None,
            None,
        )
        .unwrap();

    // Seed Alice with 1_000_000 on Shard 0
    svc0.client()
        .submit_system_transfers(vec![TransferInput {
            id: 1,
            debit_account_id: 100,
            credit_account_id: alice,
            ledger_id: 1,
            amount: 1_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();

    // Run 1 day of EOD accrual on Shard 0 so Alice accumulates non-zero `accrued_interest_nano`!
    let mut eod_opts = EodOptions::standard_daily(20260101);
    eod_opts.create_snapshot = false;
    svc0.client().run_eod(eod_opts).unwrap();
    let alice_pre = cluster.get_account(alice).unwrap();
    assert!(
        alice_pre.accrued_interest_nano > 0,
        "expected non-zero accrued_interest_nano on Alice"
    );
    assert_eq!(alice_pre.last_accrual_day, 20260101);

    // Execute:
    // (1) Cross-shard 2PC transfer `tx_2pc = 500` (Alice [shard 0] -> Bob [shard 1], 10_000)
    // (2) Local transfer `tx_local = 501` (Alice [shard 0] -> Dave [shard 0], 5_000)
    let r2pc = cluster
        .submit_transfer(TransferInput {
            id: 500,
            debit_account_id: alice,
            credit_account_id: bob,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("2PC before mig"),
        })
        .unwrap();
    assert!(matches!(
        r2pc,
        ShardedTransferResult::CrossShardCommitted { .. }
    ));

    let rloc = cluster
        .submit_transfer(TransferInput {
            id: 501,
            debit_account_id: alice,
            credit_account_id: dave,
            ledger_id: 1,
            amount: 5_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Local before mig"),
        })
        .unwrap();
    assert!(matches!(
        rloc,
        ShardedTransferResult::Local(TransferOutcome::Committed { .. })
    ));

    // --- R2-P0-07 & R2-P1-07: Migrate bucket `target_bucket` (Alice + CLOSED Charlie) Shard 0 -> Shard 1! ---
    let mig_rep = cluster.migrate_bucket(target_bucket, 1).unwrap();
    assert_eq!(mig_rep.target_shard, 1);

    // Verify lossless preservation of Alice's balance, `accrued_interest_nano`, `last_accrual_day`, and Charlie's CLOSED tombstone!
    let alice_post = cluster.get_account(alice).unwrap();
    assert_eq!(alice_post.posted_balance().unwrap(), 985_000);
    assert_eq!(
        alice_post.accrued_interest_nano,
        alice_pre.accrued_interest_nano
    );
    assert_eq!(alice_post.last_accrual_day, 20260101);
    let charlie_post = cluster.get_account(charlie).unwrap();
    assert!(charlie_post.flags.contains(AccountFlags::CLOSED));

    // --- R2-P0-08: Retry BOTH prior transfers after migration -> ZERO DOUBLE-SPEND! ---
    // (a) Retry `tx = 500` (Alice & Bob are NOW BOTH on Shard 1 — previously bypassed coord_log!)
    let retry_2pc = cluster
        .submit_transfer(TransferInput {
            id: 500,
            debit_account_id: alice,
            credit_account_id: bob,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("2PC before mig"),
        })
        .unwrap();
    assert!(
        matches!(retry_2pc, ShardedTransferResult::CrossShardCommitted { .. }),
        "expected idempotent CrossShardCommitted, got: {retry_2pc:?}"
    );

    // (b) Retry `tx = 501` (Alice is now Shard 1, Dave is still Shard 0 — previously started fresh 2PC!)
    let retry_local = cluster
        .submit_transfer(TransferInput {
            id: 501,
            debit_account_id: alice,
            credit_account_id: dave,
            ledger_id: 1,
            amount: 5_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Local before mig"),
        })
        .unwrap();
    assert!(
        matches!(
            retry_local,
            ShardedTransferResult::Local(TransferOutcome::IdempotentExists { .. })
        ),
        "expected Local(IdempotentExists), got: {retry_local:?}"
    );

    // Verify ZERO double-spend across Alice (985_000), Bob (10_000), Dave (5_000)!
    assert_eq!(
        cluster
            .get_account(alice)
            .unwrap()
            .posted_balance()
            .unwrap(),
        985_000
    );
    assert_eq!(
        cluster.get_account(bob).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert_eq!(
        cluster.get_account(dave).unwrap().posted_balance().unwrap(),
        5_000
    );
    let tb = cluster.consolidated_trial_balance().unwrap();
    assert!(tb.all_globally_balanced);

    // --- R2-P0-06: Durable `BucketGate` Fence on unresolved `active_migration` across restart! ---
    let mut topo = cluster.topology_snapshot();
    topo.active_migration = Some(InFlightBucketMigration {
        migration_epoch: topo.epoch + 1,
        bucket: target_bucket,
        source_shard: 1,
        target_shard: 0,
        started_at_ns: 1,
        plans: vec![MigratingAccountPlan {
            account_id: alice,
            ledger_id: 1,
            posted_balance: 985_000,
            orig_flags: alice_post.flags.bits(),
            accrued_interest_nano: alice_post.accrued_interest_nano,
            last_accrual_day: alice_post.last_accrual_day,
            last_fee_day: alice_post.last_fee_day,
            daily_debit_day: alice_post.daily_debit_day,
            daily_debit_used: alice_post.daily_debit_used,
        }],
    });
    topo.save(&coord_dir).unwrap();
    drop(cluster);

    // Reopen WITHOUT calling `recover_all()` -> bucket `target_bucket` MUST be fenced!
    let fenced_cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::local(svc0.client()),
            ShardEndpoint::local(svc1.client()),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        false,
    )
    .unwrap();
    let blocked = fenced_cluster.submit_transfer(TransferInput {
        id: 600,
        debit_account_id: alice,
        credit_account_id: bob,
        ledger_id: 1,
        amount: 1_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    });
    assert_eq!(blocked.unwrap_err().code, ErrorCode::LockContention);

    // Running `recover_all()` finishes migration cleanly and lifts the fence!
    let (_tx_commit, _tx_abort, mig_rec) = fenced_cluster.recover_all().unwrap();
    assert!(mig_rec.is_some());
    assert_eq!(fenced_cluster.shard_of(alice), 0);
    let post_rec = fenced_cluster
        .submit_transfer(TransferInput {
            id: 601,
            debit_account_id: alice,
            credit_account_id: bob,
            ledger_id: 1,
            amount: 1_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(post_rec.is_committed());
    assert!(
        fenced_cluster
            .consolidated_trial_balance()
            .unwrap()
            .all_globally_balanced
    );

    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir0);
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&coord_dir);
}

// ============================================================================
// 5. R2-P0-09, R2-P0-10, R2-P0-11:
//    Non-Destructive Topology Reload, Auto-Reconstruct Added Shards,
//    Monotonic Term Failover & DemoteToFollower Split-Brain Prevention
// ============================================================================

struct MemCdcSink {
    lsn: Arc<Mutex<(u64, [u8; 32])>>,
}

impl CdcSink for MemCdcSink {
    fn init_schema(&mut self) -> anvil::BankResult<()> {
        Ok(())
    }
    fn load_checkpoint(&mut self, _shard_id: u32) -> anvil::BankResult<(u64, [u8; 32])> {
        Ok(*self.lsn.lock().unwrap())
    }
    fn apply_batch(
        &mut self,
        _shard_id: u32,
        records: &[anvil::storage::wal::WalRecord],
    ) -> anvil::BankResult<u64> {
        let last = records.last().unwrap();
        *self.lsn.lock().unwrap() = (last.lsn, last.record_hash);
        Ok(last.lsn)
    }
}

#[test]
fn test_pg_cdc_cte_cross_shard_kyc_compliance_and_cdc_tls_auth() {
    // --- (A) R2-P0-12 & R2-P1-13: PG CDC SQL Compiler (NO upd_extra double-UPDATE, LSN guard, UpsertMigratedAccount) ---
    let cdc_dir = tmp_dir("pg_sql");
    let mut cfg = EngineConfig::durable(&cdc_dir);
    cfg.sync_policy = SyncPolicy::None;
    let mut eng = CoreBankEngine::open(cfg).unwrap();
    eng.register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, name) in [
        (100, AccountType::Asset, "VAULT"),
        (101, AccountType::Expense, "INT_EXP"),
        (102, AccountType::Revenue, "FEE_REV"),
    ] {
        eng.create_account_with_origin(
            CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: ty,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: id as u16,
                name: FixedStr::from_str_trunc(name),
            },
            ExecutionOrigin::System,
        )
        .unwrap();
    }
    eng.create_customer(CreateCustomerInput {
        id: 1,
        customer_type: CustomerType::Individual,
        kyc_tier: KycTier::Full,
        name: FixedStr::from_str_trunc("Alice"),
        external_ref: FixedStr::empty(),
        daily_debit_limit: 500_000,
    })
    .unwrap();
    eng.update_customer(1, Some(CustomerStatus::Active), None, Some(600_000))
        .unwrap();
    eng.create_product(CreateProductInput {
        id: 1,
        code: FixedStr::from_str_trunc("SAV"),
        name: FixedStr::from_str_trunc("Savings"),
        category: ProductCategory::Savings,
        ledger_id: 1,
        annual_interest_rate_ppm: 100_000, // 10%
        day_count: DayCountConvention::Act365Fixed,
        min_balance_for_interest: 0,
        monthly_maintenance_fee: 500,
        transfer_fee_flat: 0,
        transfer_fee_bps: 0,
        transfer_fee_min: 0,
        transfer_fee_max: 0,
        default_overdraft_limit: 0,
        min_balance: 0,
        max_single_debit: 0,
        interest_gl_account_id: 101,
        fee_income_gl_account_id: 102,
    })
    .unwrap();
    eng.create_account(CreateAccountInput {
        id: 2001,
        customer_id: 1,
        ledger_id: 1,
        product_id: 1,
        account_type: AccountType::Liability,
        flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
        overdraft_limit: None,
        min_balance: None,
        max_single_debit: None,
        code: 2001,
        name: FixedStr::from_str_trunc("ALICE"),
    })
    .unwrap();
    eng.submit_system_transfers(&[TransferInput {
        id: 1,
        debit_account_id: 100,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 100_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::CASH_DEPOSIT,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    }])
    .unwrap();
    // Run EOD: Accrue + Capitalize + Monthly Maintenance Fee!
    eng.run_eod(EodOptions {
        business_day: 20260131,
        expire_pending_holds: false,
        accrue_interest: true,
        capitalize_interest: true,
        collect_maintenance_fees: true,
        create_snapshot: false,
        as_of_ts_ns: 0,
    })
    .unwrap();
    eng.update_account(
        2001,
        Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
        None,
        None,
        Some(50_000),
    )
    .unwrap();
    let migrated_clone = eng.get_account(2001).unwrap().clone();
    eng.upsert_migrated_account(migrated_clone).unwrap();
    drop(eng);

    // Open WAL directly and verify full CRC32C + SHA-256 chain & compile all records to PG SQL!
    let (_wal, records, _audit) = Wal::open(WalConfig::new(&cdc_dir), 0, GENESIS_HASH).unwrap();
    let sql = compile_wal_batch_to_pg_sql(0, &records).unwrap();
    // R2-P0-12: NEVER emit colliding `upd_extra` CTE; columns folded directly into `upd_c` / `upd_d`!
    assert!(
        !sql.contains("upd_extra"),
        "found colliding upd_extra CTE in SQL:\n{sql}"
    );
    assert!(
        sql.contains("accrued_interest_nano ="),
        "missing folded accrued_interest_nano"
    );
    assert!(
        sql.contains("last_fee_day = 20260131"),
        "missing folded last_fee_day"
    );
    // R2-P1-13: UpdateAccount & UpdateCustomer MUST use checkpoint LSN guard, NOT `updated_at_ns <=`!
    assert!(
        !sql.contains("updated_at_ns <="),
        "found wall-clock guard in SQL:\n{sql}"
    );
    assert!(sql.contains("SELECT last_lsn FROM anvil_cdc_checkpoints"));
    assert!(sql.contains("ON CONFLICT (shard_id, account_id) DO UPDATE SET"));
    let _ = fs::remove_dir_all(&cdc_dir);

    // --- (B) R2-P1-13 & R2-P2-07: IPv6 DSN parsing, default Prefer, require_scram rejects trust, require scs=on ---
    let ipv6_cfg =
        PgConfig::parse_dsn("postgres://user:pass@[::1]:5433/core_db?require_scram=true").unwrap();
    assert_eq!(ipv6_cfg.host, "::1");
    assert_eq!(ipv6_cfg.port, 5433);
    assert_eq!(ipv6_cfg.ssl_mode, PgSslMode::Prefer);
    assert!(ipv6_cfg.require_scram);

    // Malicious server sends AuthenticationOk(0) (`trust`) to a `require_scram=true` client -> Unauthorized!
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).unwrap();
        let len = i32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len - 4];
        s.read_exact(&mut body).unwrap();
        s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
        s.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    });
    let cfg_scram = PgConfig::parse_dsn(&format!(
        "postgres://u:p@127.0.0.1:{}/db?sslmode=disable&require_scram=true",
        a1.port()
    ))
    .unwrap();
    assert_eq!(
        PgConnection::connect(&cfg_scram).err().unwrap().code,
        ErrorCode::Unauthorized
    );
    h1.join().unwrap();

    // Server omits ParameterStatus("standard_conforming_strings", "on") -> ProtocolError!
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).unwrap();
        let len = i32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len - 4];
        s.read_exact(&mut body).unwrap();
        s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
        s.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    });
    let cfg_scs = PgConfig::parse_dsn(&format!(
        "postgres://u:p@127.0.0.1:{}/db?sslmode=disable",
        a2.port()
    ))
    .unwrap();
    assert_eq!(
        PgConnection::connect(&cfg_scs).err().unwrap().code,
        ErrorCode::ProtocolError
    );
    h2.join().unwrap();

    // --- (C) R2-P0-13: Cross-Shard 2PC Compliance & Zero Daily-Debit Limit Reset on Abort ---
    let svc0 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        1024,
        32,
    )
    .unwrap();
    let svc1 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        1024,
        32,
    )
    .unwrap();
    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::local(svc0.client()),
            ShardEndpoint::local(svc1.client()),
        ],
        ShardStrategy::Modulo,
        None,
        false,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();
    svc0.client()
        .create_account_with_origin(
            CreateAccountInput {
                id: 100,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 100,
                name: FixedStr::from_str_trunc("VAULT"),
            },
            ExecutionOrigin::System,
        )
        .unwrap();
    cluster
        .create_customer(&CreateCustomerInput {
            id: 1,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Alice"),
            external_ref: FixedStr::empty(),
            daily_debit_limit: 50_000,
        })
        .unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 200, // shard 0
            customer_id: 1,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: Some(40_000),
            code: 200,
            name: FixedStr::from_str_trunc("ALICE"),
        })
        .unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 202, // shard 0
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 202,
            name: FixedStr::from_str_trunc("CHARLIE_LOCAL"),
        })
        .unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 201, // shard 1
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 201,
            name: FixedStr::from_str_trunc("BOB"),
        })
        .unwrap();
    svc0.client()
        .submit_system_transfers(vec![TransferInput {
            id: 1,
            debit_account_id: 100,
            credit_account_id: 200,
            ledger_id: 1,
            amount: 200_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();

    // Cross-shard 45_000 exceeds Alice's `max_single_debit` (40_000) -> MUST ABORT!
    let r_over = cluster
        .submit_transfer(TransferInput {
            id: 10,
            debit_account_id: 200,
            credit_account_id: 201,
            ledger_id: 1,
            amount: 45_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(matches!(
        r_over,
        ShardedTransferResult::CrossShardAborted { .. }
    ));

    // Cross-shard 30_000 succeeds and charges Alice's `daily_debit_used` = 30_000!
    let r_ok = cluster
        .submit_transfer(TransferInput {
            id: 11,
            debit_account_id: 200,
            credit_account_id: 201,
            ledger_id: 1,
            amount: 30_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(matches!(
        r_ok,
        ShardedTransferResult::CrossShardCommitted { .. }
    ));
    assert_eq!(cluster.get_account(200).unwrap().daily_debit_used, 30_000);

    // Freeze Bob on Shard 1 so cross-shard 15_000 prepares on Shard 0 (+15_000) then ABORTS & VOIDS (-15_000)!
    svc1.client()
        .update_account(
            201,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN)),
            None,
            None,
            None,
        )
        .unwrap();
    let r_abort = cluster
        .submit_transfer(TransferInput {
            id: 12,
            debit_account_id: 200,
            credit_account_id: 201,
            ledger_id: 1,
            amount: 15_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(matches!(
        r_abort,
        ShardedTransferResult::CrossShardAborted { .. }
    ));
    // Alice's `daily_debit_used` MUST remain EXACTLY 30_000 (NOT reset to 0!)
    assert_eq!(cluster.get_account(200).unwrap().daily_debit_used, 30_000);

    // Local 25_000 transfer (30_000 + 25_000 = 55_000 > 50_000 limit) MUST be rejected!
    let r_lim = cluster
        .submit_transfer(TransferInput {
            id: 13,
            debit_account_id: 200,
            credit_account_id: 202,
            ledger_id: 1,
            amount: 25_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(matches!(
        r_lim,
        ShardedTransferResult::Local(TransferOutcome::Rejected {
            code: ErrorCode::KycLimitExceeded,
            ..
        })
    ));

    // Freeze Customer 1 -> cross-shard 1_000 MUST abort!
    svc1.client()
        .update_account(
            201,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
            None,
            None,
            None,
        )
        .unwrap();
    svc0.client()
        .update_customer(1, Some(CustomerStatus::Frozen), None, None)
        .unwrap();
    let r_susp = cluster
        .submit_transfer(TransferInput {
            id: 14,
            debit_account_id: 200,
            credit_account_id: 201,
            ledger_id: 1,
            amount: 1_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    assert!(matches!(
        r_susp,
        ShardedTransferResult::CrossShardAborted { .. }
    ));
    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();

    // --- (D) R2-P0-14: `CdcWorker::start_with_auth` succeeds over TLS 1.3 + Replication Token! ---
    let tls_dir = tmp_dir("cdc_tls");
    let (ca_pem, srv_pem, srv_key) = generate_test_tls_certs(&tls_dir);
    let srv_tls = build_server_tls_config(&srv_pem, &srv_key, None).unwrap();
    let cli_tls = build_client_tls_config(Some(&ca_pem), None).unwrap();

    let mut cdc_cfg = EngineConfig::durable(tls_dir.join("cdc_data"));
    cdc_cfg.sync_policy = SyncPolicy::None;
    let cdc_eng = CoreBankEngine::open(cdc_cfg).unwrap();
    let cdc_svc = BankService::start(cdc_eng, 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut bcfg = BinaryServerConfig::default();
    bcfg.tls = Some(srv_tls);
    bcfg.auth = AuthConfig {
        api_token: Some("api-tok".to_string()),
        admin_token: Some("adm-tok".to_string()),
        replication_token: Some("repl-cdc-tok".to_string()),
    };
    let bsrv =
        BinaryServer::start_with_config("127.0.0.1:0", cdc_svc.client(), Arc::clone(&stop), bcfg)
            .unwrap();

    let mut adm =
        BinaryClient::connect_tls(bsrv.local_addr(), "localhost", Arc::clone(&cli_tls)).unwrap();
    adm.authenticate("adm-tok").unwrap();
    adm.register_ledger(1, Currency::IDR).unwrap();
    let target_lsn = adm.metrics().unwrap().last_lsn;

    let sink_state = Arc::new(Mutex::new((0u64, GENESIS_HASH)));
    let cdc_stop = Arc::new(AtomicBool::new(false));
    let worker = CdcWorker::start_with_auth(
        0,
        777,
        bsrv.local_addr(),
        MemCdcSink {
            lsn: Arc::clone(&sink_state),
        },
        true,
        32,
        Arc::clone(&cdc_stop),
        Some(cli_tls),
        Some("localhost".to_string()),
        Some("repl-cdc-tok".to_string()),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if adm.metrics().unwrap().cdc_acked_lsn >= target_lsn {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(adm.metrics().unwrap().cdc_acked_lsn, target_lsn);
    assert_eq!(worker.last_projected_lsn(), target_lsn);

    worker.stop();
    bsrv.stop();
    cdc_svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&tls_dir);
}

#[test]
fn test_cdc_ha_failover_discovery_and_advisory_locked_init_schema() {
    // 1. Advisory-locked schema DDL serialization prevents concurrent multi-shard 23505 races
    let init_sql = build_init_schema_sql();
    assert!(init_sql.starts_with("BEGIN;\nSELECT pg_advisory_xact_lock(728391042, -1);"));
    assert!(init_sql.contains("CREATE TABLE IF NOT EXISTS anvil_cdc_checkpoints"));
    assert!(init_sql.trim_end().ends_with("COMMIT;"));

    // 2. HA CDC worker using ONLY ANVIL_REPLICATION_TOKEN automatically fails over from
    //    demoted Primary (n0) to newly promoted Primary (n1) without halting WAL projection!
    struct MemHaSink {
        state: Arc<Mutex<(u64, [u8; 32])>>,
    }
    impl CdcSink for MemHaSink {
        fn init_schema(&mut self) -> anvil::BankResult<()> {
            Ok(())
        }
        fn load_checkpoint(&mut self, _shard_id: u32) -> anvil::BankResult<(u64, [u8; 32])> {
            Ok(*self.state.lock().unwrap())
        }
        fn apply_batch(
            &mut self,
            _shard_id: u32,
            records: &[anvil::storage::wal::WalRecord],
        ) -> anvil::BankResult<u64> {
            let last = records.last().unwrap();
            *self.state.lock().unwrap() = (last.lsn, last.record_hash);
            Ok(last.lsn)
        }
    }

    let dir0 = tmp_dir("cdc_ha_n0");
    let dir1 = tmp_dir("cdc_ha_n1");
    let mut cfg0 = EngineConfig::durable(&dir0);
    cfg0.sync_policy = SyncPolicy::None;
    let svc0 = BankService::start(CoreBankEngine::open(cfg0).unwrap(), 256, 16).unwrap();

    let mut cfg1 = EngineConfig::durable(&dir1);
    cfg1.sync_policy = SyncPolicy::None;
    cfg1.role = NodeRole::Follower { term: 1 };
    let svc1 = BankService::start(CoreBankEngine::open(cfg1).unwrap(), 256, 16).unwrap();

    // Distinct RBAC tokens: CDC only holds ANVIL_REPLICATION_TOKEN (never Admin or API!)
    let auth = AuthConfig {
        api_token: Some("client-only-secret".to_string()),
        admin_token: Some("admin-only-secret".to_string()),
        replication_token: Some("repl-only-secret".to_string()),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let mut bcfg0 = BinaryServerConfig::default();
    bcfg0.auth = auth.clone();
    let srv0 =
        BinaryServer::start_with_config("127.0.0.1:0", svc0.client(), Arc::clone(&stop), bcfg0)
            .unwrap();
    let mut bcfg1 = BinaryServerConfig::default();
    bcfg1.auth = auth;
    let srv1 =
        BinaryServer::start_with_config("127.0.0.1:0", svc1.client(), Arc::clone(&stop), bcfg1)
            .unwrap();

    let repl_stop = Arc::new(AtomicBool::new(false));
    let repl = FollowerReplicator::start_with_auth(
        101,
        srv0.local_addr(),
        svc1.client(),
        repl_stop,
        None,
        None,
        Some("repl-only-secret".to_string()),
    )
    .unwrap();

    let ep0 = NetEndpoint::parse(&format!("localhost:{}", srv0.local_addr().port())).unwrap();
    let ep1 = NetEndpoint::parse(&format!("localhost:{}", srv1.local_addr().port())).unwrap();

    let sink_state = Arc::new(Mutex::new((0u64, GENESIS_HASH)));
    let cdc_stop = Arc::new(AtomicBool::new(false));
    let worker = CdcWorker::start_ha_with_auth(
        0,
        9001,
        vec![ep0, ep1],
        MemHaSink {
            state: Arc::clone(&sink_state),
        },
        true,
        32,
        Arc::clone(&cdc_stop),
        None,
        None,
        Some("repl-only-secret".to_string()),
    )
    .unwrap();

    // Commit on Primary n0 -> CDC projects and ACKs n0
    svc0.client().register_ledger(1, Currency::IDR).unwrap();
    let lsn1 = svc0.client().metrics().unwrap().last_lsn;
    let dl1 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl1
        && (worker.last_projected_lsn() < lsn1
            || svc1.client().metrics().unwrap().last_lsn < lsn1
            || svc0.client().metrics().unwrap().cdc_acked_lsn < lsn1)
    {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(worker.last_projected_lsn(), lsn1);
    assert_eq!(svc0.client().metrics().unwrap().cdc_acked_lsn, lsn1);
    assert_eq!(svc1.client().metrics().unwrap().last_lsn, lsn1);

    // Failover: demote n0 (term 2) and promote n1 to Primary (term 2)
    svc0.client().demote_to_follower(2).unwrap();
    svc1.client().promote_to_primary(2).unwrap();

    // Commit new ledger on newly promoted Primary n1 -> CDC MUST automatically switch to n1!
    svc1.client().register_ledger(2, Currency::USD).unwrap();
    let lsn2 = svc1.client().metrics().unwrap().last_lsn;
    assert!(lsn2 > lsn1);

    let dl2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl2
        && (worker.last_projected_lsn() < lsn2
            || svc1.client().metrics().unwrap().cdc_acked_lsn < lsn2)
    {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        worker.last_projected_lsn(),
        lsn2,
        "CdcWorker must automatically discover and stream from newly promoted Primary n1"
    );
    assert_eq!(
        svc1.client().metrics().unwrap().cdc_acked_lsn,
        lsn2,
        "CdcWorker must send AckCdcLsn to newly promoted Primary n1"
    );
    assert_eq!(
        sink_state.lock().unwrap().1,
        svc1.client().metrics().unwrap().head_hash,
        "continuous SHA-256 hash chain must match across Primary failover"
    );

    // Undemotable zombie Primary scenario: keep n1 STILL claiming Primary at term 2 (never demoted
    // and never disconnected!), sync n0 to lsn2, then externally promote n0 to Primary at term 3
    // and write ledger 3 on n0 -> idle periodic higher-term probe MUST switch CdcWorker from n1 -> n0!
    repl.stop();
    let repl_back_stop = Arc::new(AtomicBool::new(false));
    let repl_back = FollowerReplicator::start_with_auth(
        100,
        srv1.local_addr(),
        svc0.client(),
        repl_back_stop,
        None,
        None,
        Some("repl-only-secret".to_string()),
    )
    .unwrap();
    let dl_sync0 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl_sync0 && svc0.client().metrics().unwrap().last_lsn < lsn2 {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(svc0.client().metrics().unwrap().last_lsn, lsn2);
    repl_back.stop();

    // Promote n0 to Primary (term 3) WITHOUT demoting n1 (n1 stays zombie Primary at term 2!)
    svc0.client().promote_to_primary(3).unwrap();
    svc0.client().register_ledger(3, Currency::EUR).unwrap();
    let lsn3 = svc0.client().metrics().unwrap().last_lsn;
    assert!(lsn3 > lsn2);

    let dl3 = Instant::now() + Duration::from_secs(6);
    while Instant::now() < dl3
        && (worker.last_projected_lsn() < lsn3
            || svc0.client().metrics().unwrap().cdc_acked_lsn < lsn3)
    {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        worker.last_projected_lsn(),
        lsn3,
        "CdcWorker must escape undemotable zombie Primary n1 (term 2) and switch to n0 (term 3)"
    );
    assert_eq!(svc0.client().metrics().unwrap().cdc_acked_lsn, lsn3);
    assert_eq!(
        sink_state.lock().unwrap().1,
        svc0.client().metrics().unwrap().head_hash
    );

    worker.stop();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    srv0.stop();
    srv1.stop();
    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir0);
    let _ = fs::remove_dir_all(&dir1);
}

// ============================================================================
// 7. R2-P1-01, R2-P1-02, R2-P1-05, R2-P1-10:
//    Short-Name Remote `list_customers` (53B), Paginated Listing,
//    `ColdStore::rollback_flushed_table`, and Hybrid CDC Evicted `POST_PENDING`
//    Retry With Omitted Zeros + Exact Settled Amount (Snapshot v5)
// ============================================================================
