//! Integration tests for Beyond-RAM Tiered Cold SSTable Storage:
//! - Automatic hot -> cold spilling with bounded RAM & pending preservation
//! - Bloom-filtered idempotency (IdempotentExists + IdempotencyConflict) on cold IDs
//! - Reversing archived transfers in Cold SSTables (no double-reversal!)
//! - Merged Cold + Hot chronological Account Statements
//! - SSTable compaction + WAL segment pruning + Cold crash recovery
//! - Corrupt Cold SSTable CRC32C bit-flip detection

use anvil::{
    AccountFlags, AccountType, CoreBankEngine, CreateAccountInput, Currency, EngineConfig,
    ErrorCode, FixedStr, SyncPolicy, TransferFlags, TransferInput, TransferOutcome, TransferStatus,
    transfer_code,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_tiered_{tag}_{ts}"));
    let _ = fs::remove_dir_all(&p);
    p
}

#[test]
fn test_beyond_ram_spill_cold_idempotency_reversal_statement_and_recovery() {
    let dir = tmp_dir("full");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None; // fast test I/O
    cfg.segment_max_bytes = 4_096; // force multiple WAL segments so we can test pruning!
    cfg.max_hot_transfers = 200; // automatically spill once > 200 transfers in RAM
    cfg.auto_compact_cold_tables = 3;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();

    for (id, ty, flags, name) in [
        (
            1001,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL,
            "VAULT",
        ),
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
        engine
            .create_account(CreateAccountInput {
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

    // Seed Alice with 1_000_000
    engine
        .submit_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 1_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Seed"),
        }])
        .unwrap();

    // Create an open PENDING hold (id=2) — MUST stay in hot RAM even across spills!
    engine
        .submit_transfers(&[TransferInput {
            id: 2,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 5_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::from_str_trunc("Must Stay Hot"),
        }])
        .unwrap();

    // Submit 800 settled transfers (ids 10..809) — triggers multiple automatic spills + compaction!
    for batch_idx in 0..8u128 {
        let mut batch = Vec::with_capacity(100);
        for j in 0..100u128 {
            let tid = 10 + batch_idx * 100 + j;
            batch.push(TransferInput {
                id: tid,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Stream tx"),
            });
        }
        let out = engine.submit_transfers(&batch).unwrap();
        assert!(out.iter().all(|o| o.is_ok()));
    }

    let m = engine.metrics();
    assert_eq!(m.transfer_count, 802);
    assert!(
        m.cold_transfer_count >= 600,
        "expected >=600 cold transfers, got {}",
        m.cold_transfer_count
    );
    assert!(
        m.hot_transfer_count <= 200,
        "expected hot RAM bounded <=200, got {}",
        m.hot_transfer_count
    );
    // Open PENDING transfer id=2 MUST still be hot!
    assert!(engine.get_transfer(2).is_some());
    // Early settled transfer id=10 MUST have been evicted from hot RAM, yet transparently readable!
    assert!(engine.get_transfer(10).is_none());
    let cold_tx10 = engine.lookup_transfer(10).unwrap().unwrap();
    assert_eq!(cold_tx10.amount, 100);

    // 1. Strict Idempotency on COLD transfer id=10!
    let retry_ok = engine
        .submit_transfers(&[TransferInput {
            id: 10,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Stream tx"),
        }])
        .unwrap();
    assert!(matches!(
        retry_ok[0],
        TransferOutcome::IdempotentExists { id: 10, .. }
    ));

    let retry_conflict = engine
        .submit_transfers(&[TransferInput {
            id: 10,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 999, // DIFFERENT amount!
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        retry_conflict[0],
        TransferOutcome::Rejected {
            code: ErrorCode::IdempotencyConflict,
            ..
        }
    ));

    // 2. Reverse an archived COLD transfer (id=10), then verify double-reversal is blocked!
    let rev1 = engine
        .submit_transfers(&[TransferInput {
            id: 9_001,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 10,
            timeout_secs: 0,
            code: transfer_code::REVERSAL,
            flags: TransferFlags::REVERSAL,
            memo: FixedStr::from_str_trunc("Cold Reversal"),
        }])
        .unwrap();
    assert!(rev1[0].is_ok());
    assert_eq!(
        engine.lookup_transfer(10).unwrap().unwrap().status,
        TransferStatus::Reversed
    );

    let rev2 = engine
        .submit_transfers(&[TransferInput {
            id: 9_002,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 10,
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

    // 3. Post the open PENDING hold (id=2) cleanly after multiple spills!
    let post_pending = engine
        .submit_transfers(&[TransferInput {
            id: 9_003,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 5_000,
            pending_id: 2,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::from_str_trunc("Capture after spill"),
        }])
        .unwrap();
    assert!(post_pending[0].is_ok());

    // 4. Merged Cold + Hot Account Statement for Bob (2002)
    // Bob received 800 * 100 = 80_000, had 100 reversed, + 5_000 from posted pending = 84_900!
    let bob_balance = engine.get_account(2002).unwrap().posted_balance().unwrap();
    assert_eq!(bob_balance, 84_900);
    let stmt = engine.get_statement(2002, 0, u64::MAX).unwrap();
    assert_eq!(stmt.opening_balance, 0);
    assert_eq!(stmt.closing_balance, 84_900);
    assert_eq!(stmt.entries.len(), 802); // 800 incoming + 1 reversal debit + 1 posted pending
    assert_eq!(stmt.entries.last().unwrap().running_balance, 84_900);

    // 5. Compact Cold SSTables, snapshot, and prune old superseded WAL segments!
    let _ = engine.compact_cold_tables().unwrap();
    let _ = engine.create_snapshot().unwrap();
    let pruned = engine.prune_wal().unwrap();
    assert!(
        pruned >= 1,
        "expected at least 1 superseded WAL segment to be pruned"
    );

    let expected_metrics = engine.metrics();
    assert!(engine.verify_integrity().unwrap().ok);
    drop(engine);

    // 6. Cold Restart after WAL pruning & Cold compaction: MUST recover bit-for-bit!
    let reopened = CoreBankEngine::open(cfg.clone()).unwrap();
    assert_eq!(reopened.metrics().last_lsn, expected_metrics.last_lsn);
    assert_eq!(reopened.metrics().head_hash, expected_metrics.head_hash);
    assert_eq!(
        reopened.metrics().transfer_count,
        expected_metrics.transfer_count
    );
    assert_eq!(
        reopened
            .get_account(2002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        84_900
    );
    assert_eq!(
        reopened.lookup_transfer(10).unwrap().unwrap().status,
        TransferStatus::Reversed
    );
    assert!(reopened.verify_integrity().unwrap().ok);
    drop(reopened);

    // 7. Tamper Detection on Cold SSTable: flipping 1 bit MUST fail with ChecksumMismatch!
    let sst_file = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("sst"))
        .unwrap();
    let mut bytes = fs::read(&sst_file).unwrap();
    bytes[16] ^= 0xFF;
    fs::write(&sst_file, &bytes).unwrap();

    let err = CoreBankEngine::open(cfg).err().unwrap();
    assert_eq!(err.code, ErrorCode::ChecksumMismatch);

    let _ = fs::remove_dir_all(&dir);
}
