//! Rigorous financial integrity tests: double-entry zero-sum invariants,
//! multi-currency isolation, two-phase holds, linked atomic rollbacks,
//! reversals, strict idempotency, overflow protection, and concurrent group-commit.

use anvil::{
    AccountFlags, AccountType, BankService, CoreBankEngine, CreateAccountInput,
    CreateCustomerInput, Currency, CustomerType, EngineConfig, ErrorCode, FixedStr, KycTier,
    TransferFlags, TransferInput, TransferOutcome, TransferStatus, transfer_code,
};
use std::thread;

fn setup_basic_engine() -> CoreBankEngine {
    let mut engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();
    engine.register_ledger(2, Currency::USD).unwrap();

    // Cash Vault GLs (Asset, unconstrained)
    for (id, lid, name) in [(1001, 1, "VAULT_IDR"), (1002, 2, "VAULT_USD")] {
        engine
            .create_account(CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: lid,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 1001,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }

    // Two customer deposit accounts in IDR (Liability, DEBITS_MUST_NOT_EXCEED_CREDITS)
    for (id, name, min_bal, overdraft) in [
        (2001, "ALICE_IDR", Some(100), Some(0)),
        (2002, "BOB_IDR", Some(0), Some(500)),
    ] {
        engine
            .create_account(CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: overdraft,
                min_balance: min_bal,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }

    // USD customer account
    engine
        .create_account(CreateAccountInput {
            id: 2003,
            customer_id: 0,
            ledger_id: 2,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("ALICE_USD"),
        })
        .unwrap();

    // Fund Alice IDR with 10_000
    let res = engine
        .submit_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Seed Alice"),
        }])
        .unwrap();
    assert!(res[0].is_ok());
    engine
}

#[test]
fn test_double_entry_invariants_and_cross_currency_isolation() {
    let mut engine = setup_basic_engine();

    // Cross-ledger transfer IDR -> USD MUST be rejected
    let out = engine
        .submit_transfers(&[TransferInput {
            id: 10,
            debit_account_id: 2001,
            credit_account_id: 2003,
            ledger_id: 1,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        out[0],
        TransferOutcome::Rejected {
            code: ErrorCode::LedgerMismatch,
            ..
        }
    ));

    // Alice min_balance is 100; trying to transfer 9_950 leaves 50 < 100 -> rejected
    let out = engine
        .submit_transfers(&[TransferInput {
            id: 11,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 9_950,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        out[0],
        TransferOutcome::Rejected {
            code: ErrorCode::MinimumBalanceViolation,
            ..
        }
    ));

    // Bob has overdraft_limit = 500 and 0 balance -> can spend 500, cannot spend 501
    let out = engine
        .submit_transfers(&[
            TransferInput {
                id: 12,
                debit_account_id: 2002,
                credit_account_id: 2001,
                ledger_id: 1,
                amount: 501,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 13,
                debit_account_id: 2002,
                credit_account_id: 2001,
                ledger_id: 1,
                amount: 500,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(matches!(
        out[0],
        TransferOutcome::Rejected {
            code: ErrorCode::InsufficientFunds,
            ..
        }
    ));
    assert!(out[1].is_ok());
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        -500
    );
    assert_eq!(
        engine.get_account(2001).unwrap().posted_balance().unwrap(),
        10_500
    );

    let integrity = engine.verify_integrity().unwrap();
    assert!(integrity.ok);
    assert!(integrity.trial_balance.all_balanced);
}

#[test]
fn test_two_phase_pending_partial_post_void_and_expiry() {
    let mut engine = setup_basic_engine();

    // 1. Place PENDING hold of 4_000 from Alice -> Bob (with 10s timeout)
    let hold_res = engine
        .submit_transfers(&[TransferInput {
            id: 100,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 4_000,
            pending_id: 0,
            timeout_secs: 10,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::from_str_trunc("Card Pre-Auth"),
        }])
        .unwrap();
    assert!(matches!(
        hold_res[0],
        TransferOutcome::Committed {
            status: TransferStatus::Pending,
            amount: 4_000,
            ..
        }
    ));

    let alice = engine.get_account(2001).unwrap();
    let bob = engine.get_account(2002).unwrap();
    assert_eq!(alice.posted_balance().unwrap(), 10_000);
    assert_eq!(alice.available_balance().unwrap(), 6_000);
    // Uncleared pending credit is NOT spendable by Bob (only his 500 overdraft is available)
    assert_eq!(bob.posted_balance().unwrap(), 0);
    assert_eq!(bob.available_balance().unwrap(), 500);

    // 2. Attempting to spend > 5_900 from Alice fails (min_balance 100 + pending 4_000)
    let over = engine
        .submit_transfers(&[TransferInput {
            id: 101,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 5_950,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(!over[0].is_ok());

    // 3. Partial POST_PENDING of 2_750 settles 2_750 and releases remaining 1_250 hold!
    let post = engine
        .submit_transfers(&[TransferInput {
            id: 102,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 2_750,
            pending_id: 100,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::from_str_trunc("Final Capture"),
        }])
        .unwrap();
    assert!(matches!(
        post[0],
        TransferOutcome::Committed {
            amount: 2_750,
            status: TransferStatus::Posted,
            ..
        }
    ));
    assert_eq!(engine.get_account(2001).unwrap().balances.debits_pending, 0);
    assert_eq!(
        engine.get_account(2001).unwrap().posted_balance().unwrap(),
        7_250
    );
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        2_750
    );

    // 4. Re-posting the same pending transfer MUST fail
    let dup_post = engine
        .submit_transfers(&[TransferInput {
            id: 103,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 100,
            pending_id: 100,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        dup_post[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferAlreadySettled,
            ..
        }
    ));

    // 5. Place another pending hold with timeout = 1s, then expire it with future timestamp
    let hold2 = engine
        .submit_transfers(&[TransferInput {
            id: 104,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 1_000,
            pending_id: 0,
            timeout_secs: 1,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::from_str_trunc("Short Hold"),
        }])
        .unwrap();
    assert!(hold2[0].is_ok());
    let created_ts = engine.get_transfer(104).unwrap().timestamp_ns;
    let expired = engine
        .expire_pending_transfers(created_ts + 2_000_000_000)
        .unwrap();
    assert_eq!(expired, 1);
    assert_eq!(engine.get_account(2001).unwrap().balances.debits_pending, 0);
    assert_eq!(
        engine.get_transfer(104).unwrap().status,
        TransferStatus::PendingVoided
    );

    assert!(engine.verify_integrity().unwrap().ok);
}

#[test]
fn test_linked_atomic_batch_rollback_and_reversal() {
    let mut engine = setup_basic_engine();

    // 3-leg linked chain where leg 3 fails (insufficient funds) -> legs 1 & 2 MUST roll back!
    let chain = vec![
        TransferInput {
            id: 201,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 3_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::LINKED,
            memo: FixedStr::from_str_trunc("Leg 1"),
        },
        TransferInput {
            id: 202,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 2_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::LINKED,
            memo: FixedStr::from_str_trunc("Leg 2"),
        },
        TransferInput {
            id: 203,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 50_000, // exceeds balance!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Leg 3 fails"),
        },
    ];
    let res = engine.submit_transfers(&chain).unwrap();
    assert!(matches!(
        res[0],
        TransferOutcome::Rejected {
            code: ErrorCode::LinkedTransferFailed,
            ..
        }
    ));
    assert!(matches!(
        res[1],
        TransferOutcome::Rejected {
            code: ErrorCode::LinkedTransferFailed,
            ..
        }
    ));
    assert!(matches!(
        res[2],
        TransferOutcome::Rejected {
            code: ErrorCode::InsufficientFunds,
            ..
        }
    ));
    // Zero partial mutations!
    assert_eq!(
        engine.get_account(2001).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        0
    );
    assert!(engine.get_transfer(201).is_none());
    assert!(engine.get_transfer(202).is_none());

    // Now execute a valid transfer and reverse it
    let ok = engine
        .submit_transfers(&[TransferInput {
            id: 300,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 2_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Original"),
        }])
        .unwrap();
    assert!(ok[0].is_ok());
    assert_eq!(
        engine.get_account(2001).unwrap().posted_balance().unwrap(),
        7_500
    );
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        2_500
    );

    // Reverse transfer 300
    let rev = engine
        .submit_transfers(&[TransferInput {
            id: 301,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 300,
            timeout_secs: 0,
            code: transfer_code::REVERSAL,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::from_str_trunc("Dispute reversal"),
        }])
        .unwrap();
    assert!(rev[0].is_ok());
    assert_eq!(
        engine.get_account(2001).unwrap().posted_balance().unwrap(),
        10_000
    );
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        0
    );
    assert_eq!(
        engine.get_transfer(300).unwrap().status,
        TransferStatus::Reversed
    );

    // Double reversal MUST fail
    let rev2 = engine
        .submit_transfers(&[TransferInput {
            id: 302,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 300,
            timeout_secs: 0,
            code: transfer_code::REVERSAL,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        rev2[0],
        TransferOutcome::Rejected {
            code: ErrorCode::TransferAlreadyReversed,
            ..
        }
    ));
    assert!(engine.verify_integrity().unwrap().ok);
}

#[test]
fn test_strict_idempotency_and_kyc_daily_limit_and_overflow() {
    let mut engine = setup_basic_engine();

    // Create KYC-limited customer (daily limit = 3_000)
    engine
        .create_customer(CreateCustomerInput {
            id: 500,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Basic,
            name: FixedStr::from_str_trunc("KYC Limited User"),
            external_ref: FixedStr::from_str_trunc("ID-500"),
            daily_debit_limit: 3_000,
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 2050,
            customer_id: 500,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("KYC Account"),
        })
        .unwrap();

    // Deposit 10_000
    engine
        .submit_transfers(&[TransferInput {
            id: 400,
            debit_account_id: 1001,
            credit_account_id: 2050,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();

    // Spend 2_000 (ok), then retry exact same ID -> IdempotentExists (no double-debit!)
    let tx = TransferInput {
        id: 401,
        debit_account_id: 2050,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 2_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    };
    let r1 = engine.submit_transfers(std::slice::from_ref(&tx)).unwrap();
    assert!(matches!(r1[0], TransferOutcome::Committed { .. }));
    let r2 = engine.submit_transfers(std::slice::from_ref(&tx)).unwrap();
    assert!(matches!(r2[0], TransferOutcome::IdempotentExists { .. }));
    assert_eq!(
        engine.get_account(2050).unwrap().posted_balance().unwrap(),
        8_000
    );

    // Same ID with DIFFERENT amount -> IdempotencyConflict!
    let mut conflict = tx;
    conflict.amount = 2_001;
    let r3 = engine.submit_transfers(&[conflict]).unwrap();
    assert!(matches!(
        r3[0],
        TransferOutcome::Rejected {
            code: ErrorCode::IdempotencyConflict,
            ..
        }
    ));

    // Spending another 1_500 exceeds daily KYC limit (2_000 + 1_500 = 3_500 > 3_000)
    let r4 = engine
        .submit_transfers(&[TransferInput {
            id: 402,
            debit_account_id: 2050,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 1_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        r4[0],
        TransferOutcome::Rejected {
            code: ErrorCode::KycLimitExceeded,
            ..
        }
    ));

    // Overflow guard: attempting u128::MAX deposit onto non-zero account fails cleanly!
    let ov = engine
        .submit_transfers(&[TransferInput {
            id: 403,
            debit_account_id: 1001,
            credit_account_id: 2050,
            ledger_id: 1,
            amount: u128::MAX,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        ov[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ArithmeticOverflow,
            ..
        }
    ));

    assert!(engine.verify_integrity().unwrap().ok);
}

#[test]
fn test_concurrent_group_commit_zero_sum_stress() {
    let mut engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 1,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Asset,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 1001,
            name: FixedStr::from_str_trunc("VAULT"),
        })
        .unwrap();

    const ACCTS: usize = 32;
    let mut seeds = Vec::with_capacity(ACCTS);
    for i in 0..ACCTS {
        let id = (100 + i) as u128;
        engine
            .create_account(CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc("STRESS"),
            })
            .unwrap();
        seeds.push(TransferInput {
            id: (i + 1) as u128,
            debit_account_id: 1,
            credit_account_id: id,
            ledger_id: 1,
            amount: 1_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        });
    }
    engine.submit_transfers(&seeds).unwrap();

    let service = BankService::start(engine, 4096, 64).unwrap();
    let mut handles = Vec::new();
    for t in 0..8usize {
        let cli = service.client();
        handles.push(thread::spawn(move || {
            for k in 0..500usize {
                let src = (100 + (t * 7 + k) % ACCTS) as u128;
                let dst = (100 + (t * 7 + k + 1) % ACCTS) as u128;
                let tx = TransferInput {
                    id: ((t + 1) as u128) * 100_000 + k as u128,
                    debit_account_id: src,
                    credit_account_id: dst,
                    ledger_id: 1,
                    amount: 10,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::INTERNAL_TRANSFER,
                    flags: TransferFlags::NONE,
                    memo: FixedStr::empty(),
                };
                let res = cli.submit_transfers(vec![tx]).unwrap();
                assert!(res[0].is_ok());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let integrity = service.client().verify_integrity().unwrap();
    assert!(integrity.ok);
    assert_eq!(integrity.trial_balance.ledgers[0].assets_net, 32_000_000);
    assert_eq!(
        integrity.trial_balance.ledgers[0].liabilities_net,
        32_000_000
    );
    service.shutdown(false).unwrap();
}

#[test]
fn test_account_freeze_and_closure_invariants() {
    let mut engine = setup_basic_engine();

    // Freeze debits on Alice (2001): outgoing fails, incoming still succeeds!
    engine
        .update_account(
            2001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::DEBIT_FROZEN)),
            None,
            None,
            None,
        )
        .unwrap();

    let out_blocked = engine
        .submit_transfers(&[TransferInput {
            id: 901,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        out_blocked[0],
        TransferOutcome::Rejected {
            code: ErrorCode::AccountFrozen,
            ..
        }
    ));

    let in_allowed = engine
        .submit_transfers(&[TransferInput {
            id: 902,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(in_allowed[0].is_ok());

    // Unfreeze Alice; cannot close while non-zero balance (10_100)
    engine
        .update_account(
            2001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
            None,
            None,
            None,
        )
        .unwrap();
    let close_err = engine
        .update_account(2001, Some(AccountFlags::CLOSED), None, None, None)
        .unwrap_err();
    assert_eq!(close_err.code, ErrorCode::AccountHasNonZeroBalance);

    // Zero out Alice using privileged bank closure payout (BYPASS_MIN_BALANCE) and close cleanly
    let zero_out = engine
        .submit_system_transfers(&[TransferInput {
            id: 903,
            debit_account_id: 2001,
            credit_account_id: 1001,
            ledger_id: 1,
            amount: 10_100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_WITHDRAWAL,
            flags: TransferFlags::BYPASS_MIN_BALANCE,
            memo: FixedStr::from_str_trunc("Account Closure Payout"),
        }])
        .unwrap();
    assert!(zero_out[0].is_ok());

    engine
        .update_account(2001, Some(AccountFlags::CLOSED), None, None, None)
        .unwrap();

    // Closed account rejects all future transfers
    let after_close = engine
        .submit_transfers(&[TransferInput {
            id: 904,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 50,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        after_close[0],
        TransferOutcome::Rejected {
            code: ErrorCode::AccountClosed,
            ..
        }
    ));
    assert!(engine.verify_integrity().unwrap().ok);
}
