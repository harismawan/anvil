//! Storage Durability, WAL Hash-Chain, Snapshot Tamper, ColdStore & Hybrid Eviction Tests.

mod common;

use anvil::storage::wal::{WAL_HEADER_SIZE, Wal, WalConfig, WalRecordType};
use anvil::{
    AccountFlags, AccountType, BankService, BinaryClient, BinaryServer, ColdStore, CoreBankEngine,
    CreateAccountInput, CreateCustomerInput, Currency, CustomerType, EngineConfig, ErrorCode,
    ExecutionOrigin, FixedStr, KycTier, RecoveryMode, SyncPolicy, TransferFlags, TransferInput,
    TransferOutcome, transfer_code,
};
use common::tmp_dir;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[test]
fn test_hybrid_cdc_eviction_preserves_idempotency_and_blocks_partial_statement() {
    let dir = tmp_dir("f02_hybrid");
    let mut cfg = EngineConfig::hybrid_cdc(&dir, 50, 10);
    cfg.sync_policy = SyncPolicy::None;
    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();

    for (id, ty, flags) in [
        (1001, AccountType::Asset, AccountFlags::IS_SYSTEM_GL),
        (
            2001,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
        ),
        (
            2002,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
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
                name: FixedStr::from_str_trunc("A"),
            })
            .unwrap();
    }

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
            memo: FixedStr::empty(),
        }])
        .unwrap();

    let tx10 = TransferInput {
        id: 10,
        debit_account_id: 2001,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 500,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc("retry-me"),
    };
    let mut batch = vec![tx10.clone()];
    for i in 11..=90u128 {
        batch.push(TransferInput {
            id: i,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        });
    }
    engine.submit_transfers(&batch).unwrap();
    let head_lsn = engine.metrics().last_lsn;
    let evicted = engine.ack_cdc_lsn(head_lsn).unwrap();
    assert!(evicted > 50);
    assert!(engine.get_transfer(10).is_none()); // Evicted from hot RAM!

    let bob_before = engine.get_account(2002).unwrap().posted_balance().unwrap();

    // F-02 (1): Retrying evicted tx10 MUST return IdempotentExists (ZERO double-spend!)
    let retry_ok = engine
        .submit_transfers(std::slice::from_ref(&tx10))
        .unwrap();
    assert!(matches!(
        retry_ok[0],
        TransferOutcome::IdempotentExists { id: 10, .. }
    ));
    assert_eq!(
        engine.get_account(2002).unwrap().posted_balance().unwrap(),
        bob_before
    );

    // F-02 (1b): Conflicting retry on evicted tx10 MUST return IdempotencyConflict!
    let mut bad_retry = tx10.clone();
    bad_retry.amount = 999;
    let retry_conflict = engine.submit_transfers(&[bad_retry]).unwrap();
    assert!(matches!(
        retry_conflict[0],
        TransferOutcome::Rejected {
            code: ErrorCode::IdempotencyConflict,
            ..
        }
    ));

    // F-02 (2): Local `get_statement()` MUST refuse to emit fabricated partial statement!
    let stmt_err = engine.get_statement(2002, 0, u64::MAX).unwrap_err();
    assert_eq!(stmt_err.code, ErrorCode::EvictedDataUnavailable);

    // F-02 (3): `get_hot_transfers_after_lsn` with stale PG LSN < evicted_through_lsn MUST fail!
    let ryow_err = engine.get_hot_transfers_after_lsn(2002, 0).unwrap_err();
    assert_eq!(ryow_err.code, ErrorCode::EvictedDataUnavailable);

    // Snapshot + cold restart MUST preserve evicted idempotency index too!
    engine.create_snapshot().unwrap();
    drop(engine);

    let mut reopened = CoreBankEngine::open(cfg).unwrap();
    let retry_after_reboot = reopened.submit_transfers(&[tx10]).unwrap();
    assert!(matches!(
        retry_after_reboot[0],
        TransferOutcome::IdempotentExists { id: 10, .. }
    ));
    assert_eq!(
        reopened
            .get_account(2002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        bob_before
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_prelock_sst_protection_snapshot_header_tamper_and_wal_zero_hole() {
    let dir = tmp_dir("s01_s05_s09");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    cfg.snapshot_keep_last = 2;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    engine.register_ledger(1, Currency::USD).unwrap();

    // Create a dummy unanchored `.sst` file simulating an in-flight spill while Instance A holds LOCK
    let live_sst = dir.join("cold-00000099.sst");
    fs::write(&live_sst, b"simulated-live-sstable").unwrap();

    // S-01: Second overlapping instance MUST fail with LockContention BEFORE deleting `live_sst`!
    let err = match CoreBankEngine::open(cfg.clone()) {
        Ok(_) => panic!("overlapping second engine open should have failed with LockContention"),
        Err(e) => e,
    };
    assert_eq!(err.code, ErrorCode::LockContention);
    assert!(
        live_sst.exists(),
        "S-01 REGRESSION: overlapping open deleted live SSTable before acquiring LOCK!"
    );
    let _ = fs::remove_file(&live_sst);

    // A-02: Creating 5 snapshots with `snapshot_keep_last = 2` keeps <= 2 snap-*.bin files!
    for i in 2..=6u32 {
        engine.register_ledger(i, Currency::IDR).unwrap();
        engine.create_snapshot().unwrap();
    }
    let snap_files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| s.starts_with("snap-") && s.ends_with(".bin"))
        })
        .collect();
    assert!(
        snap_files.len() <= 2,
        "expected <= 2 pruned snapshots, found {}",
        snap_files.len()
    );
    let latest_snap = snap_files.into_iter().max().unwrap();
    drop(engine);

    // S-05: Flipping 1 bit in header byte 50 (`timestamp_ns` inside bytes 0..64) MUST be detected!
    let mut raw = fs::read(&latest_snap).unwrap();
    raw[50] ^= 0x01;
    fs::write(&latest_snap, &raw).unwrap();
    let tamper_err = match CoreBankEngine::open(cfg.clone()) {
        Ok(_) => panic!("tampered snapshot header should have failed verification"),
        Err(e) => e,
    };
    assert!(matches!(
        tamper_err.code,
        ErrorCode::ChecksumMismatch | ErrorCode::CorruptSnapshot
    ));
    let _ = fs::remove_dir_all(&dir);

    // S-09: A 96-byte zeroed hole MID-segment followed by valid bytes MUST NOT silently truncate!
    let wal_dir = tmp_dir("s09_zero_hole");
    let wal_cfg = WalConfig::new(&wal_dir);
    let (mut wal, _, _) = Wal::open(wal_cfg.clone(), 0, [0u8; 32]).unwrap();
    wal.append(WalRecordType::RegisterLedger, 100, b"payload1")
        .unwrap();
    wal.append(WalRecordType::RegisterLedger, 200, b"payload2")
        .unwrap();
    drop(wal);

    let seg1 = wal_dir.join("wal-00000001.log");
    let mut bytes = fs::read(&seg1).unwrap();
    // Overwrite the second frame's 96-byte header with zeros, leaving non-zero payload2 intact!
    let second_frame_start = WAL_HEADER_SIZE + b"payload1".len();
    for b in &mut bytes[second_frame_start..second_frame_start + WAL_HEADER_SIZE] {
        *b = 0;
    }
    fs::write(&seg1, &bytes).unwrap();
    let hole_err = match Wal::open(wal_cfg, 0, [0u8; 32]) {
        Ok(_) => {
            panic!("mid-segment zeroed header hole should have been rejected as CorruptRecord")
        }
        Err(e) => e,
    };
    assert_eq!(hole_err.code, ErrorCode::CorruptRecord);
    let _ = fs::remove_dir_all(&wal_dir);
}

// ============================================================================
// Surface 3: Replication Term Persistence, Quorum Anti-Spoofing & 2PC Safety
// ============================================================================

#[test]
fn test_paginated_customers_wire_limit_cold_rollback_and_evicted_settled_amount() {
    // --- (A) R2-P1-01 & R2-P1-02: 53-byte short-name customer wire decoding + pagination ---
    let svc = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        1024,
        32,
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let bsrv = BinaryServer::start("127.0.0.1:0", svc.client(), Arc::clone(&stop)).unwrap();
    let mut cli = BinaryClient::connect(bsrv.local_addr()).unwrap();

    for i in 1..=5u128 {
        cli.create_customer(&CreateCustomerInput {
            id: i,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Basic,
            name: FixedStr::from_str_trunc("A"), // 1-byte name, 0-byte ref -> 54 bytes (< old 80B bug!)
            external_ref: FixedStr::empty(),
            daily_debit_limit: 10_000,
        })
        .unwrap();
    }
    let all_custs = cli.list_customers().unwrap();
    assert_eq!(all_custs.len(), 5);
    let (page1, more1) = cli.list_customers_page(0, 2).unwrap();
    let (page2, more2) = cli.list_customers_page(2, 2).unwrap();
    let (page3, more3) = cli.list_customers_page(4, 2).unwrap();
    assert_eq!(page1.len(), 2);
    assert!(more1);
    assert_eq!(page2.len(), 2);
    assert!(more2);
    assert_eq!(page3.len(), 1);
    assert!(!more3);
    bsrv.stop();
    svc.shutdown(false).unwrap();

    // --- (B) R2-P1-05: ColdStore::rollback_flushed_table removes leaked .sst cleanly ---
    let cold_dir = tmp_dir("cold_rb");
    let mut cold = ColdStore::open(&cold_dir, &[]).unwrap();
    let dummy_tx = anvil::Transfer {
        id: 1,
        debit_account_id: 100,
        credit_account_id: 200,
        ledger_id: 1,
        requested_amount: 500,
        amount: 500,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::STANDARD,
        flags: TransferFlags::NONE,
        status: anvil::TransferStatus::Posted,
        lsn: 1,
        timestamp_ns: 1000,
        memo: FixedStr::empty(),
    };
    let tid = cold.flush_transfers(vec![dummy_tx]).unwrap();
    assert_eq!(cold.stats().table_count, 1);
    assert!(cold.get_transfer(1).unwrap().is_some());
    cold.rollback_flushed_table(tid);
    assert_eq!(cold.stats().table_count, 0);
    assert!(cold.get_transfer(1).unwrap().is_none());
    let _ = fs::remove_dir_all(&cold_dir);

    // --- (C) R2-P1-10: Hybrid CDC Evicted POST_PENDING retry with omitted zeros & Snapshot v5 settled_amount ---
    let hyb_dir = tmp_dir("hyb_evict");
    let mut cfg = EngineConfig::hybrid_cdc(&hyb_dir, 4, 2);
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
        eng.create_account_with_origin(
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
    // Create PENDING hold id=2 for 10_000, then POST_PENDING id=3 with `amount=0` (full capture = 10_000) & omitted zeros!
    eng.submit_transfers(&[TransferInput {
        id: 2,
        debit_account_id: 2001,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 10_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::STANDARD,
        flags: TransferFlags::PENDING,
        memo: FixedStr::empty(),
    }])
    .unwrap();
    let post_out = eng
        .submit_transfers(&[TransferInput {
            id: 3,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0, // "capture full pending amount = 10_000"
            pending_id: 2,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        post_out[0],
        TransferOutcome::Committed { amount: 10_000, .. }
    ));

    // Commit 5 filler transfers + ACK CDC LSN so id=3 is evicted from hot RAM into `evicted_idempotency`!
    for fid in 10..15u128 {
        eng.submit_transfers(&[TransferInput {
            id: fid,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    }
    let last_lsn = eng.metrics().last_lsn;
    eng.ack_cdc_lsn(last_lsn).unwrap();
    assert!(eng.metrics().evicted_transfer_count >= 3);
    assert!(
        eng.get_transfer(3).is_none(),
        "id=3 must be evicted from hot RAM"
    );

    // Persist Snapshot v5 and cold-restart!
    eng.create_snapshot().unwrap();
    drop(eng);
    let mut reopened = CoreBankEngine::open(cfg).unwrap();

    // Retry POST_PENDING id=3 with omitted zeros (`debit=0, credit=0, ledger=0, amount=0`) ->
    // MUST return `IdempotentExists { amount: 10_000 }` (NOT IdempotencyConflict, NOT amount=0)!
    let retry = reopened
        .submit_transfers(&[TransferInput {
            id: 3,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 2,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(
        matches!(
            retry[0],
            TransferOutcome::IdempotentExists { amount: 10_000, .. }
        ),
        "expected IdempotentExists with exact settled amount 10_000, got: {retry:?}"
    );
    let _ = fs::remove_dir_all(&hyb_dir);
}

// ============================================================================
// 8. R2-P1-03 & R2-P1-04: RouterServer Out-of-Bounds `shard_id` Panic Protection,
//    SSRF IP Allowlist & Untrusted SNI Override Rejection
// ============================================================================

#[test]
fn test_wal_disk_streaming_sha256_and_active_segment_corruption_detection() {
    let dir = tmp_dir("wal_read_after_sha");
    let cfg = WalConfig {
        dir: dir.clone(),
        sync_policy: SyncPolicy::Fdatasync,
        segment_max_bytes: 1024 * 1024,
        recovery_mode: RecoveryMode::Strict,
    };
    {
        let (mut wal, _, _) = Wal::open(cfg.clone(), 0, [0u8; 32]).unwrap();
        wal.append(
            anvil::storage::wal::WalRecordType::RegisterLedger,
            100,
            b"rec1",
        )
        .unwrap();
        wal.append(
            anvil::storage::wal::WalRecordType::RegisterLedger,
            200,
            b"rec2",
        )
        .unwrap();
    }

    // Reopen WAL so in-memory repl_ring is empty (forces disk slow path in `read_raw_frames_after`).
    let (wal, _, _) = Wal::open(cfg.clone(), 0, [0u8; 32]).unwrap();
    let seg_path = dir.join("wal-00000001.log");

    // Baseline slow-path read succeeds with 2 frames
    let frames = wal.read_raw_frames_after(0, 10, 1024 * 1024).unwrap();
    assert_eq!(frames.len(), 2);

    // ST-P2-03: Corrupt ONLY `record_hash` byte (`hdr[64]`) on frame 1 — CRC32C (`hdr[0..28] + payload`)
    // remains 100% VALID! Slow path MUST detect SHA-256 tamper and return `HashChainBroken`!
    let mut raw = fs::read(&seg_path).unwrap();
    let orig_byte = raw[64];
    raw[64] ^= 0xFF;
    fs::write(&seg_path, &raw).unwrap();
    let err = wal.read_raw_frames_after(0, 10, 1024 * 1024).unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::HashChainBroken,
        "slow path must verify SHA-256 header bytes [32..96], not only CRC32C"
    );

    // Restore hash, then corrupt active segment magic byte inside committed `active_size` -> MUST return CorruptRecord!
    raw[64] = orig_byte;
    raw[0] ^= 0xFF;
    fs::write(&seg_path, &raw).unwrap();
    let err2 = wal.read_raw_frames_after(0, 10, 1024 * 1024).unwrap_err();
    assert_eq!(
        err2.code,
        ErrorCode::CorruptRecord,
        "committed active-segment corruption must NOT be silently swallowed"
    );

    // Also verify truncated committed active segment returns CorruptRecord
    raw[0] ^= 0xFF;
    fs::write(&seg_path, &raw[..WAL_HEADER_SIZE / 2]).unwrap();
    let err3 = wal.read_raw_frames_after(0, 10, 1024 * 1024).unwrap_err();
    assert_eq!(err3.code, ErrorCode::CorruptRecord);

    drop(wal);
    let _ = fs::remove_dir_all(&dir);
}
