//! Core Accounting, Ledger Invariants, Holds, Linked Chains & Privilege Security Tests.

#![allow(clippy::field_reassign_with_default)]

mod common;

use anvil::storage::wal::{GENESIS_HASH, WalConfig};
use anvil::{
    AccountFlags, AccountType, AuthConfig, BankService, BinaryClient, BinaryServer,
    BinaryServerConfig, CoreBankEngine, CreateAccountInput, CreateCustomerInput,
    CreateProductInput, Currency, CustomerStatus, CustomerType, DayCountConvention,
    EOD_WAL_CHUNK_SIZE, EngineConfig, EodOptions, ErrorCode, ExecutionOrigin, FixedStr,
    FollowerReplicator, HttpServer, HttpServerConfig, KycTier, MAX_SAFE_ACCOUNT_BALANCE, NodeRole,
    ProductCategory, RemoteShardConfig, ReplicationPolicy, RouterServer, RouterServerConfig,
    ShardEndpoint, ShardStrategy, ShardedCluster, SyncPolicy, TransferFlags, TransferInput,
    TransferOutcome, Wal, compile_wal_batch_to_pg_sql, transfer_code,
};
use common::{send_http, setup_basic_bank, tmp_dir};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[test]
fn test_accounting_privilege_and_kyc_limit_guards() {
    let mut engine = setup_basic_bank();

    // F-01: Client spoofing reserved system code (FEE=5) to bypass KYC limit / freeze MUST fail!
    let spoof_code = engine
        .submit_transfers(&[TransferInput {
            id: 100,
            debit_account_id: 2001,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 49_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::FEE,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        spoof_code[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReservedSystemCode,
            ..
        }
    ));

    // F-01: Client spoofing BYPASS_MIN_BALANCE MUST fail!
    let spoof_bypass = engine
        .submit_transfers(&[TransferInput {
            id: 101,
            debit_account_id: 2001,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 1_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::BYPASS_MIN_BALANCE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        spoof_bypass[0],
        TransferOutcome::Rejected {
            code: ErrorCode::InvalidTransferFlags,
            ..
        }
    ));

    // F-10: CIF-wide KYC daily limit (5_000) cannot be bypassed across Alice_1 + Alice_2!
    let leg1 = engine
        .submit_transfers(&[TransferInput {
            id: 102,
            debit_account_id: 2001,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 3_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(leg1[0].is_ok());

    let leg2_exceeds_cif = engine
        .submit_transfers(&[TransferInput {
            id: 103,
            debit_account_id: 2002, // Second account of Customer 1!
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 2_000, // 3_500 + 2_000 = 5_500 > 5_000 CIF limit!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        leg2_exceeds_cif[0],
        TransferOutcome::Rejected {
            code: ErrorCode::KycLimitExceeded,
            ..
        }
    ));

    // F-10: Pending hold voided MUST refund daily debit allowance!
    let hold = engine
        .submit_transfers(&[TransferInput {
            id: 104,
            debit_account_id: 2002,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 1_500, // uses remaining 1_500 of 5_000 limit
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(hold[0].is_ok());

    let void_hold = engine
        .submit_transfers(&[TransferInput {
            id: 105,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 104,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(void_hold[0].is_ok());

    // After void, 1_500 daily quota is restored!
    let reused = engine
        .submit_transfers(&[TransferInput {
            id: 106,
            debit_account_id: 2002,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 1_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(reused[0].is_ok());

    // F-05 & F-08: Reverse tx 102, retry reversal idempotently (MUST succeed!),
    // then attempt reversal-of-reversal (MUST be rejected with ReversalNotAllowed!).
    let rev1_input = TransferInput {
        id: 200,
        debit_account_id: 0,
        credit_account_id: 0,
        ledger_id: 0,
        amount: 0,
        pending_id: 102,
        timeout_secs: 0,
        code: 0,
        flags: TransferFlags::REVERSAL,
        memo: FixedStr::empty(),
    };
    let rev1 = engine
        .submit_transfers(std::slice::from_ref(&rev1_input))
        .unwrap();
    assert!(rev1[0].is_ok());
    // F-08: Idempotent retry of canonical REVERSAL succeeds!
    let rev1_retry = engine.submit_transfers(&[rev1_input]).unwrap();
    assert!(matches!(
        rev1_retry[0],
        TransferOutcome::IdempotentExists { id: 200, .. }
    ));

    // F-05: Reversal-of-reversal blocked!
    let rev_of_rev = engine
        .submit_transfers(&[TransferInput {
            id: 201,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 200,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_of_rev[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReversalNotAllowed,
            ..
        }
    ));

    // F-06: POST_PENDING on a FROZEN account MUST be rejected!
    let hold2 = engine
        .submit_transfers(&[TransferInput {
            id: 300,
            debit_account_id: 3001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(hold2[0].is_ok());

    engine
        .update_account(
            3001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN)),
            None,
            None,
            None,
        )
        .unwrap();
    let post_frozen = engine
        .submit_transfers(&[TransferInput {
            id: 301,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 500,
            pending_id: 300,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        post_frozen[0],
        TransferOutcome::Rejected {
            code: ErrorCode::AccountFrozen,
            ..
        }
    ));

    // F-09: Frozen credit customer cannot receive client transfers!
    engine
        .update_customer(2, Some(CustomerStatus::Frozen), None, None)
        .unwrap();
    let to_frozen_cust = engine
        .submit_transfers(&[TransferInput {
            id: 302,
            debit_account_id: 1001,
            credit_account_id: 3001,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        to_frozen_cust[0],
        TransferOutcome::Rejected {
            code: ErrorCode::CustomerInactive,
            ..
        }
    ));

    // F-03: Transfer exceeding MAX_SAFE_ACCOUNT_BALANCE rejected safely (never bricks trial_balance!)
    let overflow_tx = engine
        .submit_transfers(&[TransferInput {
            id: 400,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: MAX_SAFE_ACCOUNT_BALANCE + 1,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        overflow_tx[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ArithmeticOverflow,
            ..
        }
    ));
    assert!(engine.verify_integrity().unwrap().ok);
}

#[test]
fn test_xor_colliding_account_ids_and_chunked_eod_over_4096_accounts() {
    let dir = tmp_dir("f04_a01_eod");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();

    for (id, ty) in [
        (1001, AccountType::Asset),
        (4001, AccountType::Revenue),
        (5001, AccountType::Expense),
    ] {
        engine
            .create_account(CreateAccountInput {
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
                name: FixedStr::from_str_trunc("GL"),
            })
            .unwrap();
    }

    engine
        .create_product(CreateProductInput {
            id: 1,
            code: FixedStr::from_str_trunc("SAV"),
            name: FixedStr::from_str_trunc("Savings"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            annual_interest_rate_ppm: 365_000, // 36.5% -> 0.1% daily exact!
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 0,
            monthly_maintenance_fee: 10,
            transfer_fee_flat: 0,
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            default_overdraft_limit: 0,
            min_balance: 0,
            max_single_debit: 0,
            interest_gl_account_id: 5001,
            fee_income_gl_account_id: 4001,
        })
        .unwrap();

    // F-04: Pair of 128-bit AccountIds with identical 64-bit XOR fold!
    let xor_a: u128 = (1u128 << 64) | 2;
    let xor_b: u128 = (2u128 << 64) | 1;
    assert_eq!(
        (xor_a ^ (xor_a >> 64)) as u64,
        (xor_b ^ (xor_b >> 64)) as u64
    );

    // A-01: Create 4,500 accounts (> EOD_WAL_CHUNK_SIZE = 4,096!) including xor_a and xor_b!
    let total_accts = EOD_WAL_CHUNK_SIZE + 404; // 4,500
    let mut acct_ids = Vec::with_capacity(total_accts);
    acct_ids.push(xor_a);
    acct_ids.push(xor_b);
    for i in 10_000..(10_000 + total_accts - 2) {
        acct_ids.push(i as u128);
    }

    let mut seed_batch = Vec::with_capacity(500);
    for (idx, &aid) in acct_ids.iter().enumerate() {
        engine
            .create_account(CreateAccountInput {
                id: aid,
                customer_id: 0,
                ledger_id: 1,
                product_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::empty(),
            })
            .unwrap();
        seed_batch.push(TransferInput {
            id: 1_000_000 + idx as u128,
            debit_account_id: 1001,
            credit_account_id: aid,
            ledger_id: 1,
            amount: 10_000, // 0.1% daily = 10 minor units/day!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        });
        if seed_batch.len() == 500 {
            engine.submit_transfers(&seed_batch).unwrap();
            seed_batch.clear();
        }
    }
    if !seed_batch.is_empty() {
        engine.submit_transfers(&seed_batch).unwrap();
    }

    let lsn_before = engine.metrics().last_lsn;
    let eod = engine
        .run_eod(EodOptions {
            business_day: 20_500,
            expire_pending_holds: false,
            accrue_interest: true,
            capitalize_interest: true,
            collect_maintenance_fees: true,
            create_snapshot: false, // force full WAL replay on reopen!
            as_of_ts_ns: 0,
        })
        .unwrap();

    assert_eq!(eod.accrued_accounts_count, total_accts as u64);
    assert_eq!(eod.capitalized_transfers_count, total_accts as u64);
    assert_eq!(eod.maintenance_fees_count, total_accts as u64);
    // 4,500 accounts across 3 phases MUST produce >= 6 chunked WAL frames (2 chunks × 3 phases)!
    assert!(
        engine.metrics().last_lsn - lsn_before >= 6,
        "EOD was not chunked into <= 4096 account WAL frames!"
    );
    // Both XOR-colliding accounts MUST balance identically (+10 interest, -10 fee = 10_000)
    assert_eq!(
        engine.get_account(xor_a).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert_eq!(
        engine.get_account(xor_b).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert!(engine.verify_integrity().unwrap().ok);

    // Cold WAL replay of all chunked EOD frames MUST succeed bit-for-bit!
    drop(engine);
    let reopened = CoreBankEngine::open(cfg).unwrap();
    assert!(reopened.verify_integrity().unwrap().ok);
    assert_eq!(
        reopened
            .get_account(xor_a)
            .unwrap()
            .posted_balance()
            .unwrap(),
        10_000
    );
    assert_eq!(
        reopened
            .get_account(xor_b)
            .unwrap()
            .posted_balance()
            .unwrap(),
        10_000
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Surface 2: Storage Lock Ordering, Snapshot Header Integrity & WAL Holes
// ============================================================================

#[test]
fn test_linked_chain_fee_evasion_and_reversal_compliance() {
    let mut eng = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    eng.register_ledger(1, Currency::IDR).unwrap();
    eng.create_customer(CreateCustomerInput {
        id: 1,
        customer_type: CustomerType::Individual,
        kyc_tier: KycTier::Full,
        name: FixedStr::from_str_trunc("Alice"),
        external_ref: FixedStr::empty(),
        daily_debit_limit: 100_000,
    })
    .unwrap();
    eng.create_customer(CreateCustomerInput {
        id: 2,
        customer_type: CustomerType::Individual,
        kyc_tier: KycTier::Full,
        name: FixedStr::from_str_trunc("Bob"),
        external_ref: FixedStr::empty(),
        daily_debit_limit: 100_000,
    })
    .unwrap();

    for (id, cid, ty, flags, max_debit, name) in [
        (
            100,
            0,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL,
            None,
            "VAULT",
        ),
        (
            101,
            0,
            AccountType::Revenue,
            AccountFlags::IS_SYSTEM_GL,
            None,
            "FEE_GL",
        ),
        (
            2001,
            1,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            None,
            "ALICE",
        ),
        (
            2002,
            2,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            Some(20_000),
            "BOB",
        ),
        (
            2003,
            0,
            AccountType::Asset,
            AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
            None,
            "ASSET_CAP",
        ),
    ] {
        eng.create_account_with_origin(
            CreateAccountInput {
                id,
                customer_id: cid,
                ledger_id: 1,
                product_id: 0,
                account_type: ty,
                flags,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: max_debit,
                code: id as u16,
                name: FixedStr::from_str_trunc(name),
            },
            ExecutionOrigin::System,
        )
        .unwrap();
    }

    // Seed Alice with 500_000
    eng.submit_system_transfers(&[TransferInput {
        id: 1,
        debit_account_id: 100,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 500_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::CASH_DEPOSIT,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    }])
    .unwrap();

    // Commit valid 2-leg LINKED chain: principal tx=10 (10_000) + fee tx=11 (500)
    let leg_p = TransferInput {
        id: 10,
        debit_account_id: 2001,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 10_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::LINKED,
        memo: FixedStr::from_str_trunc("P1"),
    };
    let leg_f = TransferInput {
        id: 11,
        debit_account_id: 2001,
        credit_account_id: 101,
        ledger_id: 1,
        amount: 500,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc("F1"),
    };
    let res1 = eng
        .submit_transfers(&[leg_p.clone(), leg_f.clone()])
        .unwrap();
    assert!(matches!(res1[0], TransferOutcome::Committed { .. }));
    assert!(matches!(res1[1], TransferOutcome::Committed { .. }));

    // Identical full-chain retry MUST return IdempotentExists for BOTH legs with same LSN!
    let retry_ok = eng.submit_transfers(&[leg_p, leg_f.clone()]).unwrap();
    assert!(matches!(
        retry_ok[0],
        TransferOutcome::IdempotentExists { .. }
    ));
    assert!(matches!(
        retry_ok[1],
        TransferOutcome::IdempotentExists { .. }
    ));

    // R2-P0-05 ATTACK: Mixed LINKED chain reusing committed fee tx=11 with NEW principal tx=20 (50_000)!
    let attack_p = TransferInput {
        id: 20,
        debit_account_id: 2001,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 50_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::LINKED,
        memo: FixedStr::from_str_trunc("EVADE FEE"),
    };
    let attack_res = eng.submit_transfers(&[attack_p, leg_f]).unwrap();
    assert!(
        matches!(
            attack_res[0],
            TransferOutcome::Rejected {
                code: ErrorCode::LinkedTransferFailed,
                ..
            }
        ) && matches!(
            attack_res[1],
            TransferOutcome::Rejected {
                code: ErrorCode::IdempotencyConflict,
                ..
            }
        ),
        "expected LinkedTransferFailed + IdempotencyConflict rollback, got: {attack_res:?}"
    );
    // Verify tx=20 was completely rolled back (Alice still 489_500, Bob still 10_000, tx=20 absent)!
    assert_eq!(
        eng.get_account(2001).unwrap().posted_balance().unwrap(),
        489_500
    );
    assert_eq!(
        eng.get_account(2002).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert!(eng.get_transfer(20).is_none());

    // R2-P1-14: Client CANNOT reverse a LINKED leg (tx=10) standalone!
    let rev_linked = eng
        .submit_transfers(&[TransferInput {
            id: 30,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 10,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_linked[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReversalNotAllowed,
            ..
        }
    ));

    // Commit standalone transfer 25_000 Alice -> Bob (Bob has max_single_debit = 20_000!)
    let t_stand = eng
        .submit_transfers(&[TransferInput {
            id: 31,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 25_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(t_stand[0], TransferOutcome::Committed { .. }));

    // Client reversal debits Bob by 25_000 (> Bob's max_single_debit 20_000) -> MUST be rejected!
    let rev_limit = eng
        .submit_transfers(&[TransferInput {
            id: 32,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 31,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_limit[0],
        TransferOutcome::Rejected {
            code: ErrorCode::SingleDebitLimitExceeded,
            ..
        }
    ));

    // R2-P1-14: `CREDITS_MUST_NOT_EXCEED_DEBITS` enforced on two-phase!
    eng.submit_system_transfers(&[TransferInput {
        id: 40,
        debit_account_id: 2003,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 5_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::STANDARD,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    }])
    .unwrap();
    let pend = eng
        .submit_transfers(&[TransferInput {
            id: 41,
            debit_account_id: 2001,
            credit_account_id: 2003,
            ledger_id: 1,
            amount: 6_000, // exceeds 2003's 5_000 debits -> ExceedsDebits!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        pend[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ExceedsDebits,
            ..
        }
    ));
    assert!(eng.trial_balance().unwrap().all_balanced);
}

// ============================================================================
// 4. R2-P0-06, R2-P0-07, R2-P0-08, R2-P1-07:
//    Durable Migration Fence, Lossless Nano/EOD/CLOSED Migration,
//    and ZERO Double-Spend on Cross-Migration Retries (2PC->Local & Local->2PC)
// ============================================================================

#[test]
fn test_client_account_minting_blocked_and_admin_plane_isolation() {
    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let svc = BankService::start(engine, 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let auth = AuthConfig {
        api_token: Some("client-tok".to_string()),
        admin_token: Some("admin-tok".to_string()),
        replication_token: None,
    };

    // Setup ledger, GLs, Deposit product (strict guardrails) & Loan product via BankClient
    let bc = svc.client();
    bc.register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, name) in [
        (101, AccountType::Expense, "INT_EXP"),
        (102, AccountType::Revenue, "FEE_REV"),
        (103, AccountType::Revenue, "LOAN_INT_REV"),
    ] {
        bc.create_account_with_origin(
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
    bc.create_product(CreateProductInput {
        id: 10,
        code: FixedStr::from_str_trunc("SAV_STRICT"),
        name: FixedStr::from_str_trunc("Strict Savings"),
        category: ProductCategory::Savings,
        ledger_id: 1,
        annual_interest_rate_ppm: 30_000,
        day_count: DayCountConvention::Act365Fixed,
        min_balance_for_interest: 0,
        monthly_maintenance_fee: 0,
        transfer_fee_flat: 0,
        transfer_fee_bps: 0,
        transfer_fee_min: 0,
        transfer_fee_max: 0,
        default_overdraft_limit: 1_000,
        min_balance: 500,
        max_single_debit: 10_000,
        interest_gl_account_id: 101,
        fee_income_gl_account_id: 0,
    })
    .unwrap();
    bc.create_product(CreateProductInput {
        id: 20,
        code: FixedStr::from_str_trunc("LOAN_STD"),
        name: FixedStr::from_str_trunc("Loan"),
        category: ProductCategory::Loan,
        ledger_id: 1,
        annual_interest_rate_ppm: 100_000,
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
        interest_gl_account_id: 103,
        fee_income_gl_account_id: 102,
    })
    .unwrap();

    // Isolated client-only HTTP listener (`allow_admin_routes = false`!)
    let mut http_cfg = HttpServerConfig::default();
    http_cfg.auth = auth.clone();
    http_cfg.allow_admin_routes = false;
    let http_srv =
        HttpServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), http_cfg)
            .unwrap();
    let haddr = http_srv.local_addr();

    // Isolated client-only Binary listener (`allow_admin_opcodes = false`!)
    let mut bin_cfg = BinaryServerConfig::default();
    bin_cfg.auth = auth.clone();
    bin_cfg.allow_admin_opcodes = false;
    let bin_srv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bin_cfg)
            .unwrap();

    // Vector A: Client CANNOT create Asset/unconstrained account (money printer!)
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/accounts",
        Some("client-tok"),
        Some(r#"{"id":9001,"ledger_id":1,"account_type":"ASSET","flags":0,"name":"MINT"}"#),
    );
    assert_eq!(st, 403);
    // Vector A2: Client CANNOT create Liability with `flags: 0` (missing DEBITS_MUST_NOT_EXCEED_CREDITS)
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/accounts",
        Some("client-tok"),
        Some(r#"{"id":9002,"ledger_id":1,"account_type":"LIABILITY","flags":0,"name":"MINT2"}"#),
    );
    assert_eq!(st, 403);
    // Vector B: Client CANNOT self-grant overdraft without product
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/accounts",
        Some("client-tok"),
        Some(
            r#"{"id":9003,"ledger_id":1,"account_type":"LIABILITY","flags":1,"overdraft_limit":"1000000","name":"OD"}"#,
        ),
    );
    assert_eq!(st, 403);
    // Vector B2: Client CANNOT weaken Deposit product guardrails (overdraft/min_balance/max_single_debit)
    for bad_body in [
        r#"{"id":9004,"ledger_id":1,"product_id":10,"overdraft_limit":"50000","name":"WEAK_OD"}"#,
        r#"{"id":9005,"ledger_id":1,"product_id":10,"min_balance":"0","name":"WEAK_MIN"}"#,
        r#"{"id":9006,"ledger_id":1,"product_id":10,"max_single_debit":"0","name":"WEAK_MAX0"}"#,
        r#"{"id":9007,"ledger_id":1,"product_id":10,"max_single_debit":"99999","name":"WEAK_MAX"}"#,
        r#"{"id":9008,"ledger_id":1,"product_id":20,"account_type":"ASSET","flags":0,"name":"CLIENT_LOAN"}"#,
    ] {
        let (st, body) = send_http(
            haddr,
            "POST",
            "/v1/accounts",
            Some("client-tok"),
            Some(bad_body),
        );
        assert_eq!(st, 403, "expected 403 for {bad_body}, got {st}: {body}");
    }

    // N-P1-05: Even presenting `admin-tok` on client-only listener (`allow_admin_routes=false`)
    // MUST NOT grant ExecutionOrigin::System!
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/accounts",
        Some("admin-tok"),
        Some(r#"{"id":9009,"ledger_id":1,"account_type":"ASSET","flags":0,"name":"ISOLATION"}"#),
    );
    assert_eq!(st, 403);
    let mut bcli = BinaryClient::connect(bin_srv.local_addr()).unwrap();
    bcli.authenticate("admin-tok").unwrap();
    assert_eq!(
        bcli.create_account(&CreateAccountInput {
            id: 9010,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Asset,
            flags: AccountFlags::NONE,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 9010,
            name: FixedStr::from_str_trunc("BIN_ISO"),
        })
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );

    // Legitimate Client deposit account creation (even omitting account_type & flags!) SUCCEEDS safely!
    let (st, ok_body) = send_http(
        haddr,
        "POST",
        "/v1/accounts",
        Some("client-tok"),
        Some(r#"{"id":9011,"ledger_id":1,"name":"SAFE_CLIENT_DEP"}"#),
    );
    assert_eq!(st, 201, "legit client account creation failed: {ok_body}");
    let acct = bc.get_account(9011).unwrap().unwrap();
    assert_eq!(acct.account_type, AccountType::Liability);
    assert!(
        acct.flags
            .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
    );

    // Also verify RouterServer -> Remote Shard (where Router uses admin token!) enforces R3-P0-01!
    let mut shard_bcfg = BinaryServerConfig::default();
    shard_bcfg.auth = AuthConfig {
        api_token: None,
        admin_token: Some("shard-adm".to_string()),
        replication_token: None,
    };
    let shard_bsrv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), shard_bcfg)
            .unwrap();
    let cluster = Arc::new(
        ShardedCluster::new(
            vec![
                ShardEndpoint::remote_with_config(
                    RemoteShardConfig::single(shard_bsrv.local_addr()).with_auth_token("shard-adm"),
                )
                .unwrap(),
            ],
            ShardStrategy::Modulo,
            None,
            false,
        )
        .unwrap(),
    );
    let mut rcfg = RouterServerConfig::default();
    rcfg.auth = auth;
    rcfg.allow_admin_routes = false;
    rcfg.recovery_interval = None;
    rcfg.health_check_interval = None;
    let router = RouterServer::start("127.0.0.1:0", cluster, Arc::clone(&stop), rcfg).unwrap();
    let (st, _) = send_http(
        router.local_addr(),
        "POST",
        "/v1/accounts",
        Some("client-tok"),
        Some(
            r#"{"id":9012,"ledger_id":1,"account_type":"LIABILITY","product_id":10,"overdraft_limit":"999999","name":"ROUTER_MINT"}"#,
        ),
    );
    assert_eq!(st, 403);
    // Plane isolation on RouterServer too: admin token on client-only router cannot mint Asset!
    let (st, _) = send_http(
        router.local_addr(),
        "POST",
        "/v1/accounts",
        Some("admin-tok"),
        Some(r#"{"id":9013,"ledger_id":1,"account_type":"ASSET","flags":0,"name":"ROUTER_ISO"}"#),
    );
    assert_eq!(st, 403);

    router.stop();
    shard_bsrv.stop();
    http_srv.stop();
    bin_srv.stop();
    svc.shutdown(false).unwrap();
}

// ============================================================================
// 2. R3-P0-02: Same-Batch `[PENDING, POST_PENDING/VOID_PENDING]` & `[Posted, REVERSAL]`
//    Serializes Creation-Time Status in WAL (Zero PG CDC Silent Balance Drift!)
// ============================================================================

#[test]
fn test_same_batch_pending_settlement_wal_creation_status_and_cdc_parity() {
    let dir = tmp_dir("same_batch_wal");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    let mut eng = CoreBankEngine::open(cfg.clone()).unwrap();
    eng.register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, flags, name) in [
        (100, AccountType::Asset, AccountFlags::IS_SYSTEM_GL, "VAULT"),
        (
            2001,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "ALICE",
        ),
        (
            2002,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "BOB",
        ),
    ] {
        eng.create_account(CreateAccountInput {
            id,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: ty,
            flags,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: id as u16,
            name: FixedStr::from_str_trunc(name),
        })
        .unwrap();
    }
    eng.submit_system_transfers(&[TransferInput {
        id: 1,
        debit_account_id: 100,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 10_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::CASH_DEPOSIT,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    }])
    .unwrap();

    // Submit [PENDING(10), POST_PENDING(11 -> 10)], [PENDING(12), VOID_PENDING(13 -> 12)],
    // AND [Posted(14), REVERSAL(15 -> 14)] all inside ONE single batch!
    let outs = eng
        .submit_transfers(&[
            TransferInput {
                id: 10,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 500,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 11,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 500,
                pending_id: 10,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::POST_PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 12,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 300,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 13,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 0,
                pending_id: 12,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::VOID_PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 14,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 200,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 15,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 0,
                pending_id: 14,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::REVERSAL,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(outs.iter().all(|o| o.is_ok()), "batch failed: {outs:?}");
    drop(eng);

    // Inspect raw WAL records -> PG CDC SQL MUST insert tx 10 & tx 12 with status 'PENDING'
    // (NOT 'PENDING_POSTED' or 'PENDING_VOIDED'!) and tx 14 with 'POSTED' (NOT 'REVERSED'!)
    let (_wal, records, _) = Wal::open(WalConfig::new(&dir), 0, GENESIS_HASH).unwrap();
    let sql = compile_wal_batch_to_pg_sql(0, &records).unwrap();
    assert!(
        sql.contains("VALUES (0, 10, 2001, 2002, 1, 500, 500, 0, 0, 1, 2, 'PENDING'"),
        "tx 10 must be inserted as PENDING in PG CDC SQL:\n{sql}"
    );
    assert!(
        sql.contains("VALUES (0, 12, 2001, 2002, 1, 300, 300, 0, 0, 1, 2, 'PENDING'"),
        "tx 12 must be inserted as PENDING in PG CDC SQL:\n{sql}"
    );
    assert!(
        sql.contains("VALUES (0, 14, 2001, 2002, 1, 200, 200, 0, 0, 1, 0, 'POSTED'"),
        "tx 14 must be inserted as POSTED in PG CDC SQL:\n{sql}"
    );
    drop(_wal);

    // Cold restart WAL replay reproduces exact balances & integrity!
    let reopened = CoreBankEngine::open(cfg).unwrap();
    assert_eq!(
        reopened
            .get_account(2001)
            .unwrap()
            .posted_balance()
            .unwrap(),
        9_500
    );
    assert_eq!(
        reopened
            .get_account(2002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        500
    );
    assert_eq!(
        reopened.get_account(2001).unwrap().balances.debits_pending,
        0
    );
    assert!(reopened.verify_integrity().unwrap().ok);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. R3-P0-03 & R3-P2-03: LOAN_DISBURSEMENT System-Reserved, Direct Client
//    Loan Debit Blocked, & `disburse_loan` Enforces CustomerStatus::Active
// ============================================================================

#[test]
fn test_loan_disbursement_privilege_and_active_customer_guards() {
    let mut eng = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    eng.register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, name) in [
        (101, AccountType::Revenue, "LOAN_INT"),
        (102, AccountType::Revenue, "FEE_REV"),
    ] {
        eng.create_account(CreateAccountInput {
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
        })
        .unwrap();
    }
    eng.create_customer(CreateCustomerInput {
        id: 1,
        customer_type: CustomerType::Individual,
        kyc_tier: KycTier::Full,
        name: FixedStr::from_str_trunc("Borrower"),
        external_ref: FixedStr::empty(),
        daily_debit_limit: 500_000,
    })
    .unwrap();
    eng.create_product(CreateProductInput {
        id: 50,
        code: FixedStr::from_str_trunc("LOAN"),
        name: FixedStr::from_str_trunc("Loan"),
        category: ProductCategory::Loan,
        ledger_id: 1,
        annual_interest_rate_ppm: 100_000,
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
        fee_income_gl_account_id: 102,
    })
    .unwrap();
    eng.create_account(CreateAccountInput {
        id: 2500,
        customer_id: 1,
        ledger_id: 1,
        product_id: 50,
        account_type: AccountType::Asset,
        flags: AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
        overdraft_limit: None,
        min_balance: None,
        max_single_debit: None,
        code: 2500,
        name: FixedStr::from_str_trunc("LOAN_A"),
    })
    .unwrap();
    eng.create_account(CreateAccountInput {
        id: 2001,
        customer_id: 1,
        ledger_id: 1,
        product_id: 0,
        account_type: AccountType::Liability,
        flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
        overdraft_limit: None,
        min_balance: None,
        max_single_debit: None,
        code: 2001,
        name: FixedStr::from_str_trunc("SAV_A"),
    })
    .unwrap();

    // R3-P0-03: Client CANNOT supply `transfer_code::LOAN_DISBURSEMENT`
    let r_code = eng
        .submit_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 2500,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 50_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::LOAN_DISBURSEMENT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        r_code[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReservedSystemCode,
            ..
        }
    ));

    // R3-P0-03: Client CANNOT directly debit Loan Asset account even with `STANDARD` code!
    let r_direct = eng
        .submit_transfers(&[TransferInput {
            id: 2,
            debit_account_id: 2500,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 50_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        r_direct[0],
        TransferOutcome::Rejected {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // R3-P2-03: `disburse_loan` MUST reject AML-FROZEN customer!
    eng.update_customer(1, Some(CustomerStatus::Frozen), None, None)
        .unwrap();
    assert_eq!(
        eng.disburse_loan(3, 2500, 2001, 50_000, FixedStr::empty())
            .unwrap_err()
            .code,
        ErrorCode::CustomerInactive
    );

    // Re-activate customer -> `disburse_loan` succeeds!
    eng.update_customer(1, Some(CustomerStatus::Active), None, None)
        .unwrap();
    assert!(
        eng.disburse_loan(4, 2500, 2001, 50_000, FixedStr::empty())
            .unwrap()
            .is_ok()
    );
}

// ============================================================================
// 4. R3-P1-01: Durable `aborted_pending_tombstones` Survives Snapshot v6,
//    Crash Restart, and SyncQuorum Follower Failover
// ============================================================================

#[test]
fn test_durable_aborted_pending_tombstones_survive_restart_and_failover() {
    let dir_p = tmp_dir("tomb_p");
    let dir_f = tmp_dir("tomb_f");

    let mut cfg_p = EngineConfig::durable(&dir_p);
    cfg_p.sync_policy = SyncPolicy::None;
    cfg_p.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1,
        quorum_timeout: Duration::from_secs(3),
    };
    let mut cfg_f = EngineConfig::durable(&dir_f);
    cfg_f.sync_policy = SyncPolicy::None;
    cfg_f.role = NodeRole::Follower { term: 1 };

    let svc_p = BankService::start(CoreBankEngine::open(cfg_p.clone()).unwrap(), 1024, 32).unwrap();
    let svc_f = BankService::start(CoreBankEngine::open(cfg_f.clone()).unwrap(), 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let srv_p = BinaryServer::start("127.0.0.1:0", svc_p.client(), Arc::clone(&stop)).unwrap();
    let repl = FollowerReplicator::start(1, srv_p.local_addr(), svc_f.client(), Arc::clone(&stop))
        .unwrap();

    svc_p.client().register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, flags, name) in [
        (100, AccountType::Asset, AccountFlags::IS_SYSTEM_GL, "VAULT"),
        (
            2001,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "ALICE",
        ),
    ] {
        svc_p
            .client()
            .create_account_with_origin(
                CreateAccountInput {
                    id,
                    customer_id: 0,
                    ledger_id: 1,
                    product_id: 0,
                    account_type: ty,
                    flags,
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

    // 2PC Abort arrives BEFORE delayed PENDING(999_001) prepare -> persists durable WAL tombstone & replicates to SyncQuorum!
    let void_out = svc_p
        .client()
        .submit_system_transfers(vec![TransferInput {
            id: 999_002,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 999_001,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        void_out[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferNotFound,
            ..
        }
    ));

    // Snapshot v6 on Primary, then shut down Primary and promote Follower!
    svc_p.client().create_snapshot().unwrap();
    repl.stop();
    srv_p.stop();
    svc_p.shutdown(false).unwrap();

    // (a) Promoted Follower MUST reject delayed PENDING(999_001) with TransferAlreadySettled!
    svc_f.client().promote_to_primary(2).unwrap();
    let late_on_follower = svc_f
        .client()
        .submit_system_transfers(vec![TransferInput {
            id: 999_001,
            debit_account_id: 100,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        late_on_follower[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferAlreadySettled,
            ..
        }
    ));

    // (b) Restarted Primary (from Snapshot v6!) MUST ALSO reject delayed PENDING(999_001)!
    let mut cfg_p_single = cfg_p;
    cfg_p_single.replication_policy.min_sync_replicas = 0;
    let mut reopened_p = CoreBankEngine::open(cfg_p_single).unwrap();
    let late_on_restart = reopened_p
        .submit_system_transfers(&[TransferInput {
            id: 999_001,
            debit_account_id: 100,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        late_on_restart[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferAlreadySettled,
            ..
        }
    ));

    svc_f.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_p);
    let _ = fs::remove_dir_all(&dir_f);
}

// ============================================================================
// 5. R3-P1-02/03/04, R3-P2-01/02, S-P2-05:
//    `upsert_migrated_account` Invariants & CIF Daily Debit Sync,
//    Duplicate ID Inside Rolled-Back LINKED Chain, Tail-Leg Reversal Block,
//    MIGRATED Immutability, & Product GL Validation
// ============================================================================

#[test]
fn test_migrated_account_upsert_linked_tail_duplicate_id_and_product_gl_guards() {
    let dir = tmp_dir("ledger_misc");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    let mut eng = CoreBankEngine::open(cfg.clone()).unwrap();
    eng.register_ledger(1, Currency::IDR).unwrap();
    eng.register_ledger(2, Currency::USD).unwrap();
    eng.create_customer(CreateCustomerInput {
        id: 1,
        customer_type: CustomerType::Individual,
        kyc_tier: KycTier::Full,
        name: FixedStr::from_str_trunc("Alice"),
        external_ref: FixedStr::empty(),
        daily_debit_limit: 1_000,
    })
    .unwrap();
    for (id, cid, ty, flags, name) in [
        (
            100,
            0,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL,
            "VAULT",
        ),
        (
            2001,
            1,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "ALICE_1",
        ),
        (
            2002,
            0,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "BOB",
        ),
    ] {
        eng.create_account(CreateAccountInput {
            id,
            customer_id: cid,
            ledger_id: 1,
            product_id: 0,
            account_type: ty,
            flags,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: id as u16,
            name: FixedStr::from_str_trunc(name),
        })
        .unwrap();
    }
    eng.submit_system_transfers(&[TransferInput {
        id: 1,
        debit_account_id: 100,
        credit_account_id: 2001,
        ledger_id: 1,
        amount: 50_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::CASH_DEPOSIT,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    }])
    .unwrap();

    // R3-P1-02 / S-P2-05: Upsert migrated account `2009` belonging to Customer 1 carrying
    // `daily_debit_used = 700` today -> MUST immediately count against Customer 1's 1_000 CIF limit!
    let mut mig_acct = eng.get_account(2001).unwrap().clone();
    mig_acct.id = 2009;
    mig_acct.daily_debit_day = anvil::timestamp_to_business_day(anvil::now_ns());
    mig_acct.daily_debit_used = 700;
    eng.upsert_migrated_account(mig_acct.clone()).unwrap();
    let over_cif = eng
        .submit_transfers(&[TransferInput {
            id: 2,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 400, // 700 + 400 = 1100 > 1000 CIF daily limit!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        over_cif[0],
        TransferOutcome::Rejected {
            code: ErrorCode::KycLimitExceeded,
            ..
        }
    ));

    // R3-P1-02: `upsert_migrated_account` rejects ledger/type change or IS_SYSTEM_GL overwrite!
    let mut bad_mig = eng.get_account(2001).unwrap().clone();
    bad_mig.ledger_id = 2; // mismatch!
    assert_eq!(
        eng.upsert_migrated_account(bad_mig).unwrap_err().code,
        ErrorCode::LedgerMismatch
    );
    let mut bad_gl = eng.get_account(100).unwrap().clone();
    bad_gl.flags = AccountFlags::NONE;
    assert_eq!(
        eng.upsert_migrated_account(bad_gl).unwrap_err().code,
        ErrorCode::ReservedSystemAccount
    );

    // R3-P1-03: Duplicate `TransferId` inside a failing LINKED chain MUST NOT emit bogus IdempotentExists!
    let lsn_before = eng.metrics().last_lsn;
    let dup_chain = eng
        .submit_transfers(&[
            TransferInput {
                id: 500,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::LINKED,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 500, // duplicate inside same chain!
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::LINKED,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 501,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 999_999,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(
        dup_chain
            .iter()
            .all(|o| matches!(o, TransferOutcome::Rejected { .. })),
        "rolled-back dup LINKED chain must reject all legs, got: {dup_chain:?}"
    );
    assert_eq!(eng.metrics().last_lsn, lsn_before);
    assert!(eng.get_transfer(500).is_none());

    // R3-P1-04: Commit 2-leg LINKED chain [600 (LINKED), 601 (tail, NONE)] -> Client CANNOT reverse tail leg 601!
    let chain_ok = eng
        .submit_transfers(&[
            TransferInput {
                id: 600,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::LINKED,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 601,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 50,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(chain_ok.iter().all(|o| o.is_ok()));
    let rev_tail = eng
        .submit_transfers(&[TransferInput {
            id: 602,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 601, // TAIL leg of LINKED chain!
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_tail[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReversalNotAllowed,
            ..
        }
    ));

    // R3-P2-01: `update_account` refuses clearing `MIGRATED` and rejects `u128::MAX` overdraft!
    eng.update_account(
        2009,
        Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::MIGRATED)),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        eng.update_account(
            2009,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
            None,
            None,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::AccountMigrated
    );
    assert_eq!(
        eng.update_account(2002, None, Some(u128::MAX), None, None)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // R3-P2-02: `create_product` rejects rate > 0 with `interest_gl_account_id == 0`!
    assert_eq!(
        eng.create_product(CreateProductInput {
            id: 77,
            code: FixedStr::from_str_trunc("NO_GL"),
            name: FixedStr::from_str_trunc("No Interest GL"),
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
            interest_gl_account_id: 0,
            fee_income_gl_account_id: 0,
        })
        .unwrap_err()
        .code,
        ErrorCode::InvalidInput
    );

    drop(eng);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. D-P0-01, D-P0-02, D-P1-01, D-P2-03:
//    Unbrickable Forward-Only Phase-1 Migration Recovery, Write-Ahead ALOC
//    Intent Crash Recovery (Zero Double-Spend), and 3-Node SyncQuorum Auto-Retarget
//    via `WireOpcode::FollowLeader`!
// ============================================================================

#[test]
fn test_same_batch_abort_tombstones_system_holds_and_loan_reversal_guards() {
    let mut engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    engine.register_ledger(1, Currency::USD).unwrap();
    engine
        .create_customer(CreateCustomerInput {
            id: 1,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            daily_debit_limit: 0,
            name: FixedStr::from_str_trunc("Alice"),
            external_ref: FixedStr::from_str_trunc("TAX-1"),
        })
        .unwrap();

    // System GLs
    engine
        .create_account(CreateAccountInput {
            id: 100,
            customer_id: 0,
            product_id: 0,
            ledger_id: 1,
            account_type: AccountType::Asset,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Vault Cash GL"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 101,
            customer_id: 0,
            product_id: 0,
            ledger_id: 1,
            account_type: AccountType::Revenue,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Fee Income GL"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 102,
            customer_id: 0,
            product_id: 0,
            ledger_id: 1,
            account_type: AccountType::Revenue,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Interest Income GL"),
        })
        .unwrap();

    // Loan product + Deposit & Loan accounts
    engine
        .create_product(CreateProductInput {
            id: 20,
            ledger_id: 1,
            category: ProductCategory::Loan,
            annual_interest_rate_ppm: 100_000,
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 0,
            min_balance: 0,
            default_overdraft_limit: 0,
            max_single_debit: 0,
            monthly_maintenance_fee: 0,
            transfer_fee_flat: 0,
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            interest_gl_account_id: 102,
            fee_income_gl_account_id: 101,
            code: FixedStr::from_str_trunc("LOAN20"),
            name: FixedStr::from_str_trunc("Personal Loan"),
        })
        .unwrap();

    engine
        .create_account(CreateAccountInput {
            id: 1001,
            customer_id: 1,
            product_id: 0,
            ledger_id: 1,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Alice Checking"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 1002,
            customer_id: 1,
            product_id: 20,
            ledger_id: 1,
            account_type: AccountType::Asset,
            flags: AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Alice Loan"),
        })
        .unwrap();

    // Fund Alice with $500.00
    let fund = engine
        .submit_system_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 100,
            credit_account_id: 1001,
            ledger_id: 1,
            amount: 50_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(fund[0].is_ok());

    // ------------------------------------------------------------------------
    // EN-P1-01: Same-batch [System VOID_PENDING(P), PENDING(P)] MUST NOT
    // resurrect a permanent timeout_secs=0 zombie hold!
    // ------------------------------------------------------------------------
    let same_batch = engine
        .submit_system_transfers(&[
            TransferInput {
                id: 9001,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 1,
                amount: 0,
                pending_id: 9000,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::VOID_PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 9000,
                debit_account_id: 1001,
                credit_account_id: 100,
                ledger_id: 1,
                amount: 10_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(matches!(
        same_batch[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferNotFound,
            ..
        }
    ));
    assert!(matches!(
        same_batch[1],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferAlreadySettled,
            ..
        }
    ));
    assert_eq!(engine.get_account(1001).unwrap().balances.debits_pending, 0);

    // ------------------------------------------------------------------------
    // EN-P1-02: Unprivileged Client MUST NOT settle (POST_PENDING) or cancel
    // (VOID_PENDING) System-originated PENDING holds (LOAN_DISBURSEMENT / FEE)!
    // ------------------------------------------------------------------------
    let staged_sys = engine
        .submit_system_transfers(&[
            TransferInput {
                id: 2000,
                debit_account_id: 1002, // Loan account
                credit_account_id: 1001,
                ledger_id: 1,
                amount: 20_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::LOAN_DISBURSEMENT,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 2001,
                debit_account_id: 1001,
                credit_account_id: 101,
                ledger_id: 1,
                amount: 500,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::FEE,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
            // Non-reserved code but System-originated (`SYSTEM_EXEMPT_LIMITS` stamped!)
            TransferInput {
                id: 2002,
                debit_account_id: 1001,
                credit_account_id: 100,
                ledger_id: 1,
                amount: 1_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::PENDING,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(staged_sys.iter().all(|o| o.is_ok()));

    // Client tries to POST_PENDING staged LOAN_DISBURSEMENT -> REJECTED!
    let cli_post_loan = engine
        .submit_transfers(&[TransferInput {
            id: 2010,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 2000,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        cli_post_loan[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReservedSystemCode | ErrorCode::Forbidden,
            ..
        }
    ));

    // Client tries to VOID_PENDING System FEE hold -> REJECTED!
    let cli_void_fee = engine
        .submit_transfers(&[TransferInput {
            id: 2011,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 2001,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        cli_void_fee[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReservedSystemCode | ErrorCode::Forbidden,
            ..
        }
    ));

    // Client tries to POST_PENDING or VOID_PENDING System-originated STANDARD hold -> REJECTED!
    let cli_void_sys_std = engine
        .submit_transfers(&[TransferInput {
            id: 2012,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 2002,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::VOID_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        cli_void_sys_std[0],
        TransferOutcome::Rejected {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // System CAN settle the loan disbursement and void the holds cleanly!
    let sys_settle = engine
        .submit_system_transfers(&[
            TransferInput {
                id: 2020,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 0,
                pending_id: 2000,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::POST_PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 2021,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 0,
                pending_id: 2001,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::VOID_PENDING,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 2022,
                debit_account_id: 0,
                credit_account_id: 0,
                ledger_id: 0,
                amount: 0,
                pending_id: 2002,
                timeout_secs: 0,
                code: 0,
                flags: TransferFlags::VOID_PENDING,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(sys_settle.iter().all(|o| o.is_ok()));

    // ------------------------------------------------------------------------
    // EN-P1-03: Client REVERSAL MUST NOT debit a Loan account OR reverse a
    // System-originated transfer (`SYSTEM_EXEMPT_LIMITS`)!
    // ------------------------------------------------------------------------
    // 1. Client pays $50 toward loan using `STANDARD` code, then tries REVERSAL
    //    (which swaps accounts so debit_account = Loan 1002!).
    let repay = engine
        .submit_transfers(&[TransferInput {
            id: 3001,
            debit_account_id: 1001,
            credit_account_id: 1002,
            ledger_id: 1,
            amount: 5_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(repay[0].is_ok());
    let rev_loan = engine
        .submit_transfers(&[TransferInput {
            id: 3002,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 3001,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_loan[0],
        TransferOutcome::Rejected {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 2. Bank executes System CASH_WITHDRAWAL (`debit=1001, credit=100`).
    //    Client tries to REVERSAL it to steal cash back from Vault GL -> REJECTED!
    let cash_out = engine
        .submit_system_transfers(&[TransferInput {
            id: 3010,
            debit_account_id: 1001,
            credit_account_id: 100,
            ledger_id: 1,
            amount: 2_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_WITHDRAWAL,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(cash_out[0].is_ok());
    let rev_sys = engine
        .submit_transfers(&[TransferInput {
            id: 3011,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 3010,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev_sys[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ReversalNotAllowed,
            ..
        }
    ));

    // ------------------------------------------------------------------------
    // DS-P1-03 engine invariant: BALANCING_DEBIT on a drained MIGRATED account
    // MUST return `AccountMigrated`, NOT misleading `InsufficientFunds`!
    // ------------------------------------------------------------------------
    engine
        .create_account(CreateAccountInput {
            id: 1099,
            customer_id: 1,
            product_id: 0,
            ledger_id: 1,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 0,
            name: FixedStr::from_str_trunc("Drained Migrated"),
        })
        .unwrap();
    engine
        .update_account(
            1099,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::MIGRATED)),
            None,
            None,
            None,
        )
        .unwrap();
    let bal_mig = engine
        .submit_transfers(&[TransferInput {
            id: 3099,
            debit_account_id: 1099,
            credit_account_id: 1001,
            ledger_id: 1,
            amount: 1_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::BALANCING_DEBIT,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        bal_mig[0],
        TransferOutcome::Rejected {
            code: ErrorCode::AccountMigrated,
            ..
        }
    ));

    assert!(engine.verify_integrity().unwrap().ok);
}
