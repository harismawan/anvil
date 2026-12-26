//! Durability, Snapshot + WAL Replay, Torn-Write Crash Recovery, Bit-Flip
//! Detection, SHA-256 Tamper Detection, and Exclusive Lockfile Contention Tests.

use anvil::hash::{crc32c, crc32c_update};
use anvil::storage::wal::{GENESIS_HASH, WAL_HEADER_SIZE, Wal};
use anvil::{
    AccountFlags, AccountType, CoreBankEngine, CreateAccountInput, CreateProductInput, Currency,
    DayCountConvention, EngineConfig, ErrorCode, FixedStr, ProductCategory, RecoveryMode,
    SyncPolicy, TransferFlags, TransferInput, transfer_code,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_crash_test_{name}_{ts}"));
    let _ = fs::remove_dir_all(&p);
    p
}

fn seed_durable_bank(engine: &mut CoreBankEngine) {
    engine.register_ledger(1, Currency::IDR).unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 1001,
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
    engine
        .create_account(CreateAccountInput {
            id: 5001,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Expense,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 5001,
            name: FixedStr::from_str_trunc("INT_EXP"),
        })
        .unwrap();
    engine
        .create_product(CreateProductInput {
            id: 1,
            code: FixedStr::from_str_trunc("SAV1"),
            name: FixedStr::from_str_trunc("Savings"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            annual_interest_rate_ppm: 36_500,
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
            interest_gl_account_id: 5001,
            fee_income_gl_account_id: 0,
        })
        .unwrap();
    for id in [2001u128, 2002u128] {
        engine
            .create_account(CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc("CUST"),
            })
            .unwrap();
    }
    engine
        .submit_transfers(&[
            TransferInput {
                id: 1,
                debit_account_id: 1001,
                credit_account_id: 2001,
                ledger_id: 1,
                amount: 10_000_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Deposit"),
            },
            TransferInput {
                id: 2,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 2_500_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::PENDING,
                memo: FixedStr::from_str_trunc("Pending Hold"),
            },
        ])
        .unwrap();
}

#[test]
fn test_snapshot_plus_wal_replay_and_lock_contention() {
    let dir = temp_dir("snap_replay");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::Fdatasync;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    seed_durable_bank(&mut engine);

    // Exclusive lockfile MUST reject a second concurrent engine on the same dir
    let second = CoreBankEngine::open(cfg.clone());
    assert!(matches!(second, Err(e) if e.code == ErrorCode::LockContention));

    // Create snapshot mid-stream
    engine.create_snapshot().unwrap();

    // Perform post-snapshot mutations (post partial hold, accrue interest, capitalize)
    engine
        .submit_transfers(&[TransferInput {
            id: 3,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 1_500_000,
            pending_id: 2,
            timeout_secs: 0,
            code: 0,
            flags: TransferFlags::POST_PENDING,
            memo: FixedStr::from_str_trunc("Partial Post"),
        }])
        .unwrap();
    engine.accrue_daily_interest(20_001).unwrap();
    engine.capitalize_interest(20_001).unwrap();

    let expected_lsn = engine.metrics().last_lsn;
    let expected_hash = engine.metrics().head_hash;
    let expected_2001 = engine.get_account(2001).unwrap().clone();
    let expected_2002 = engine.get_account(2002).unwrap().clone();
    drop(engine);

    // Cold reopen: loads snapshot + replays post-snapshot WAL records!
    let recovered = CoreBankEngine::open(cfg).unwrap();
    assert_eq!(recovered.metrics().last_lsn, expected_lsn);
    assert_eq!(recovered.metrics().head_hash, expected_hash);
    assert_eq!(recovered.get_account(2001).unwrap(), &expected_2001);
    assert_eq!(recovered.get_account(2002).unwrap(), &expected_2002);
    assert!(recovered.verify_integrity().unwrap().ok);
    drop(recovered);

    // Offline full audit from Genesis MUST pass
    let audit = Wal::verify_directory(&dir, 0, GENESIS_HASH).unwrap();
    assert_eq!(audit.last_lsn, expected_lsn);
    assert_eq!(audit.head_hash, expected_hash);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_torn_tail_write_recovery() {
    let dir = temp_dir("torn_tail");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::Fdatasync;
    cfg.recovery_mode = RecoveryMode::TruncateTornTail;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    seed_durable_bank(&mut engine);
    let expected_lsn = engine.metrics().last_lsn;
    let expected_hash = engine.metrics().head_hash;
    drop(engine);

    // Simulate power loss mid-write: append an incomplete WAL header + partial garbage
    let wal_path = dir.join("wal-00000001.log");
    let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
    f.write_all(b"AWAL\x01\x07\x00\x00partial_torn_bytes")
        .unwrap();
    f.sync_all().unwrap();
    drop(f);

    // Reopen MUST cleanly truncate the 26 torn tail bytes & recover all committed records
    let mut recovered = CoreBankEngine::open(cfg.clone()).unwrap();
    assert_eq!(recovered.startup_audit().unwrap().truncated_tail_bytes, 26);
    assert_eq!(recovered.metrics().last_lsn, expected_lsn);
    assert_eq!(recovered.metrics().head_hash, expected_hash);
    assert!(recovered.verify_integrity().unwrap().ok);

    // Engine must continue appending cleanly after truncation!
    let res = recovered
        .submit_transfers(&[TransferInput {
            id: 99,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Post-recovery tx"),
        }])
        .unwrap();
    assert!(res[0].is_ok());
    drop(recovered);

    // Strict audit now passes with zero torn bytes
    let audit = Wal::verify_directory(&dir, 0, GENESIS_HASH).unwrap();
    assert_eq!(audit.last_lsn, expected_lsn + 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bitflip_crc_and_sha256_tamper_detection() {
    let dir = temp_dir("tamper");
    let cfg = EngineConfig::durable(&dir);

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    seed_durable_bank(&mut engine);
    drop(engine);

    let wal_path = dir.join("wal-00000001.log");
    let original = fs::read(&wal_path).unwrap();

    // Attack 1: Flip 1 bit in the payload of record #1 -> MUST fail with ChecksumMismatch!
    let mut bitflipped = original.clone();
    bitflipped[WAL_HEADER_SIZE] ^= 0x01;
    fs::write(&wal_path, &bitflipped).unwrap();

    let err1 = CoreBankEngine::open(cfg.clone()).err().unwrap();
    assert_eq!(err1.code, ErrorCode::ChecksumMismatch);

    // Attack 2: Sophisticated attacker alters record #1 payload AND recalculates CRC32C!
    // SHA-256 hash chain MUST still catch it with HashChainBroken!
    let payload_len = u32::from_le_bytes(bitflipped[24..28].try_into().unwrap()) as usize;
    let fake_crc = crc32c_update(
        crc32c(&bitflipped[0..28]),
        &bitflipped[WAL_HEADER_SIZE..WAL_HEADER_SIZE + payload_len],
    );
    bitflipped[28..32].copy_from_slice(&fake_crc.to_le_bytes());
    fs::write(&wal_path, &bitflipped).unwrap();

    let err2 = CoreBankEngine::open(cfg.clone()).err().unwrap();
    assert_eq!(err2.code, ErrorCode::HashChainBroken);

    let audit_err = Wal::verify_directory(&dir, 0, GENESIS_HASH).unwrap_err();
    assert_eq!(audit_err.code, ErrorCode::HashChainBroken);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_corrupt_snapshot_detection_and_multi_segment_wal_rotation() {
    let dir = temp_dir("multi_seg_snap");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    cfg.segment_max_bytes = 2_048; // Force rotation across multiple WAL segments

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    seed_durable_bank(&mut engine);

    for i in 0..40u128 {
        let res = engine
            .submit_transfers(&[TransferInput {
                id: 500 + i,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Rotation tx"),
            }])
            .unwrap();
        assert!(res[0].is_ok());
    }
    let expected_lsn = engine.metrics().last_lsn;
    let snap_path = engine.create_snapshot().unwrap();
    drop(engine);

    // Must have rotated across multiple WAL segments and stay unbroken across segment boundaries
    let audit = Wal::verify_directory(&dir, 0, GENESIS_HASH).unwrap();
    assert!(audit.segments_checked >= 3);
    assert_eq!(audit.last_lsn, expected_lsn);

    // Corrupt 1 bit inside the snapshot payload -> open MUST fail with ChecksumMismatch!
    let mut snap_bytes = fs::read(&snap_path).unwrap();
    let last_idx = snap_bytes.len() - 1;
    snap_bytes[last_idx] ^= 0x80;
    fs::write(&snap_path, &snap_bytes).unwrap();

    let err = CoreBankEngine::open(cfg).err().unwrap();
    assert_eq!(err.code, ErrorCode::ChecksumMismatch);

    let _ = fs::remove_dir_all(&dir);
}
