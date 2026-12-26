//! Multi-Instance High-Availability Replication & Horizontal Sharding Tests:
//! 1. 3-node Leader-Follower SyncQuorum (RPO=0) WAL streaming over Binary TCP
//! 2. Read-only Follower write rejection (`NotLeader`), read-replica offloading,
//!    safe Failover Promotion with term fencing (`FencedTerm`), and re-chaining
//! 3. 3-Shard Horizontal Scale-Out: local fast path + Cross-Shard ACID 2PC Commit & Abort
//! 4. 2PC Coordinator crash recovery for both `Preparing` (abort) and `Committing` (commit)
//! 5. Consolidated Global Trial Balance proving every shard balanced & ∑TransitGL == 0!

#![allow(clippy::inconsistent_digit_grouping)]

use anvil::cluster::shard::{CoordTxRecord, CoordTxState, CoordinatorLog};

use anvil::{
    AccountFlags, AccountType, BankService, BinaryServer, CoreBankEngine, CreateAccountInput,
    Currency, EngineConfig, ErrorCode, FixedStr, FollowerReplicator, NodeRole, ReplicationPolicy,
    ShardEndpoint, ShardStrategy, ShardedCluster, ShardedTransferResult, SyncPolicy, TransferFlags,
    TransferInput, transfer_code, transit_gl_account_id,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn tmp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_cluster_{tag}_{ts}"));
    let _ = fs::remove_dir_all(&p);
    p
}

#[test]
fn test_leader_follower_sync_quorum_replication_and_failover() {
    let dir_p = tmp_dir("repl_p");
    let dir_f1 = tmp_dir("repl_f1");
    let dir_f2 = tmp_dir("repl_f2");

    let mut cfg_p = EngineConfig::durable(&dir_p);
    cfg_p.sync_policy = SyncPolicy::Fdatasync;
    cfg_p.role = NodeRole::Primary { term: 1 };
    cfg_p.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1, // RPO=0 quorum (Primary + >=1 Follower)
        quorum_timeout: Duration::from_secs(5),
    };

    let mut cfg_f1 = EngineConfig::durable(&dir_f1);
    cfg_f1.sync_policy = SyncPolicy::Fdatasync;
    cfg_f1.role = NodeRole::Follower { term: 1 };

    let mut cfg_f2 = EngineConfig::durable(&dir_f2);
    cfg_f2.sync_policy = SyncPolicy::Fdatasync;
    cfg_f2.role = NodeRole::Follower { term: 1 };

    let p_svc = BankService::start(CoreBankEngine::open(cfg_p).unwrap(), 1024, 32).unwrap();
    let f1_svc = BankService::start(CoreBankEngine::open(cfg_f1).unwrap(), 1024, 32).unwrap();
    let f2_svc = BankService::start(CoreBankEngine::open(cfg_f2).unwrap(), 1024, 32).unwrap();

    let stop_p = Arc::new(AtomicBool::new(false));
    let stop_f = Arc::new(AtomicBool::new(false));
    let p_bin = BinaryServer::start("127.0.0.1:0", p_svc.client(), Arc::clone(&stop_p)).unwrap();
    let p_addr = p_bin.local_addr();

    let r1 = FollowerReplicator::start(11, p_addr, f1_svc.client(), Arc::clone(&stop_f)).unwrap();
    let r2 = FollowerReplicator::start(12, p_addr, f2_svc.client(), Arc::clone(&stop_f)).unwrap();

    // Followers MUST reject direct client writes with NotLeader!
    let err = f1_svc
        .client()
        .register_ledger(1, Currency::IDR)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotLeader);

    // Write via Primary (blocks until quorum Follower fsyncs & ACKs!)
    let p_cli = p_svc.client();
    p_cli.register_ledger(1, Currency::IDR).unwrap();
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
        p_cli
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
                name: FixedStr::from_str_trunc("NODE"),
            })
            .unwrap();
    }

    let out = p_cli
        .submit_transfers(vec![
            TransferInput {
                id: 1,
                debit_account_id: 1001,
                credit_account_id: 2001,
                ledger_id: 1,
                amount: 50_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Seed"),
            },
            TransferInput {
                id: 2,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 12_500,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Replicated Tx"),
            },
        ])
        .unwrap();
    assert!(out.iter().all(|o| o.is_ok()));

    let p_metrics = p_cli.metrics().unwrap();

    // Wait briefly for both followers to reach exact Primary LSN & SHA-256 head_hash
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if f1_svc.client().metrics().unwrap().last_lsn == p_metrics.last_lsn
            && f2_svc.client().metrics().unwrap().last_lsn == p_metrics.last_lsn
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        f1_svc.client().metrics().unwrap().head_hash,
        p_metrics.head_hash
    );
    assert_eq!(
        f2_svc.client().metrics().unwrap().head_hash,
        p_metrics.head_hash
    );
    // Read-replica offload query on Follower 2!
    assert_eq!(
        f2_svc
            .client()
            .get_account(2002)
            .unwrap()
            .unwrap()
            .posted_balance()
            .unwrap(),
        12_500
    );
    assert!(f1_svc.client().verify_integrity().unwrap().ok);

    // === SIMULATE PRIMARY CRASH & SAFE FAILOVER PROMOTION ===
    r1.stop();
    r2.stop();
    p_bin.stop();
    p_svc.shutdown(false).unwrap();

    // Stale term promotion (term=1 <= current term=1) MUST be rejected with FencedTerm!
    let stale_err = f1_svc.client().promote_to_primary(1).unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::FencedTerm);

    // Promote Follower 1 to Primary at term=2!
    f1_svc.client().promote_to_primary(2).unwrap();
    assert!(f1_svc.client().metrics().unwrap().role_is_primary);
    assert_eq!(f1_svc.client().metrics().unwrap().term, 2);

    // Expose promoted Follower 1 on Binary TCP and point Follower 2 to replicate from it!
    let stop_new_p = Arc::new(AtomicBool::new(false));
    let f1_bin =
        BinaryServer::start("127.0.0.1:0", f1_svc.client(), Arc::clone(&stop_new_p)).unwrap();
    let r2_rechained = FollowerReplicator::start(
        12,
        f1_bin.local_addr(),
        f2_svc.client(),
        Arc::clone(&stop_new_p),
    )
    .unwrap();

    // Commit a new post-failover transfer on the new Primary (Follower 1)!
    let post_failover = f1_svc
        .client()
        .submit_transfers(vec![TransferInput {
            id: 3,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 7_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Post-Failover Tx"),
        }])
        .unwrap();
    assert!(post_failover[0].is_ok());

    let new_p_metrics = f1_svc.client().metrics().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if f2_svc.client().metrics().unwrap().last_lsn == new_p_metrics.last_lsn {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    // Follower 2 seamlessly continued the unbroken SHA-256 chain from the new Primary!
    assert_eq!(
        f2_svc.client().metrics().unwrap().head_hash,
        new_p_metrics.head_hash
    );
    assert_eq!(f2_svc.client().metrics().unwrap().term, 2);
    assert_eq!(
        f2_svc
            .client()
            .get_account(2002)
            .unwrap()
            .unwrap()
            .posted_balance()
            .unwrap(),
        20_000
    );
    assert!(f2_svc.client().verify_integrity().unwrap().ok);

    r2_rechained.stop();
    f1_bin.stop();
    f1_svc.shutdown(false).unwrap();
    f2_svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_p);
    let _ = fs::remove_dir_all(&dir_f1);
    let _ = fs::remove_dir_all(&dir_f2);
}

#[test]
fn test_horizontal_sharding_2pc_commit_abort_and_coordinator_crash_recovery() {
    let stop = Arc::new(AtomicBool::new(false));
    let mut dirs = Vec::new();
    let mut services = Vec::new();
    let mut servers = Vec::new();
    let mut addrs = Vec::new();

    for s in 0..3 {
        let dir = tmp_dir(&format!("shard_{s}"));
        let mut cfg = EngineConfig::durable(&dir);
        cfg.sync_policy = SyncPolicy::None;
        let svc = BankService::start(CoreBankEngine::open(cfg).unwrap(), 2048, 64).unwrap();
        let srv = BinaryServer::start("127.0.0.1:0", svc.client(), Arc::clone(&stop)).unwrap();
        addrs.push(srv.local_addr());
        dirs.push(dir);
        services.push(svc);
        servers.push(srv);
    }

    let coord_dir = tmp_dir("coord_2pc");
    let endpoints: Vec<ShardEndpoint> = addrs.iter().copied().map(ShardEndpoint::remote).collect();
    let cluster = ShardedCluster::new(
        endpoints,
        ShardStrategy::Modulo,
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // Provision a local Vault GL on each shard + accounts across all 3 shards:
    // Modulo 3: 300 -> shard 0, 303 -> shard 0, 301 -> shard 1, 302 -> shard 2 (frozen!)
    for s in 0..3usize {
        cluster
            .create_account_on_shard(
                s,
                &CreateAccountInput {
                    id: 90_000 + s as u128,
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
                },
            )
            .unwrap();
    }

    for (aid, flags, name) in [
        (
            300u128,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "SHARD0_A",
        ),
        (
            303u128,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "SHARD0_B",
        ),
        (
            301u128,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "SHARD1_C",
        ),
        (
            302u128,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN),
            "SHARD2_FROZEN",
        ),
    ] {
        cluster
            .create_account(&CreateAccountInput {
                id: aid,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Liability,
                flags,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }

    // Fund account 300 (shard 0) with 100_000 via local vault 90_000 (shard 0)
    let seed = cluster
        .submit_transfer(TransferInput {
            id: 1,
            debit_account_id: 90_000,
            credit_account_id: 300,
            ledger_id: 1,
            amount: 100_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Seed Shard 0"),
        })
        .unwrap();
    assert!(matches!(seed, ShardedTransferResult::Local(_)));

    // 1. Intra-Shard Fast Path (300 -> 303, both on shard 0)
    let local_tx = cluster
        .submit_transfer(TransferInput {
            id: 2,
            debit_account_id: 300,
            credit_account_id: 303,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Intra-shard"),
        })
        .unwrap();
    assert!(matches!(local_tx, ShardedTransferResult::Local(o) if o.is_ok()));

    // 2. Cross-Shard ACID 2PC Commit (300 on shard 0 -> 301 on shard 1)
    let x_ok = cluster
        .submit_transfer(TransferInput {
            id: 3,
            debit_account_id: 300,
            credit_account_id: 301,
            ledger_id: 1,
            amount: 25_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Cross-shard 0->1"),
        })
        .unwrap();
    assert!(matches!(
        x_ok,
        ShardedTransferResult::CrossShardCommitted {
            debit_shard: 0,
            credit_shard: 1,
            amount: 25_000,
            ..
        }
    ));
    assert_eq!(
        cluster.get_account(300).unwrap().posted_balance().unwrap(),
        65_000
    );
    assert_eq!(
        cluster.get_account(301).unwrap().posted_balance().unwrap(),
        25_000
    );

    // 3. Cross-Shard 2PC ABORT: Debit Shard 0 succeeds Phase 1, Credit Shard 2 FAILS (FROZEN!)
    //    -> MUST roll back Shard 0 pending hold atomically with ZERO leaked holds!
    let x_abort = cluster
        .submit_transfer(TransferInput {
            id: 4,
            debit_account_id: 300,
            credit_account_id: 302,
            ledger_id: 1,
            amount: 15_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Must Abort Frozen"),
        })
        .unwrap();
    assert!(matches!(
        x_abort,
        ShardedTransferResult::CrossShardAborted { .. }
    ));
    let acct300 = cluster.get_account(300).unwrap();
    assert_eq!(acct300.posted_balance().unwrap(), 65_000);
    assert_eq!(acct300.balances.debits_pending, 0); // Hold was cleanly voided!

    // 4. SIMULATE 2PC COORDINATOR CRASH RECOVERY:
    //    (a) Tx 500 crashed in `Preparing` after both shards created PENDING holds -> MUST ABORT/VOID!
    //    (b) Tx 501 crashed in `Committing` after both shards created PENDING holds -> MUST COMMIT/POST!
    let transit = transit_gl_account_id(1);
    for (prep_d, prep_c, amt) in [(500_1u128, 500_2u128, 4_000u128), (501_1, 501_2, 6_000)] {
        let out_d = cluster
            .shard(0)
            .submit_system_transfers(&[TransferInput {
                id: prep_d,
                debit_account_id: 300,
                credit_account_id: transit,
                ledger_id: 1,
                amount: amt,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::PENDING,
                memo: FixedStr::from_str_trunc("Crashed Prep D"),
            }])
            .unwrap();
        assert!(out_d[0].is_ok());
        let out_c = cluster
            .shard(1)
            .submit_system_transfers(&[TransferInput {
                id: prep_c,
                debit_account_id: transit,
                credit_account_id: 301,
                ledger_id: 1,
                amount: amt,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::PENDING,
                memo: FixedStr::from_str_trunc("Crashed Prep C"),
            }])
            .unwrap();
        assert!(out_c[0].is_ok());
    }
    drop(cluster);

    // Append crashed in-flight entries directly into CoordinatorLog
    let clog = CoordinatorLog::open(Some(&coord_dir), true).unwrap();
    clog.append(&CoordTxRecord {
        tx_id: 500,
        state: CoordTxState::Preparing,
        debit_shard: 0,
        credit_shard: 1,
        debit_account_id: 300,
        credit_account_id: 301,
        ledger_id: 1,
        amount: 4_000,
        code: transfer_code::INTERNAL_TRANSFER,
        memo: FixedStr::from_str_trunc("Crash Preparing"),
        debit_prepare_id: 500_1,
        credit_prepare_id: 500_2,
        debit_post_id: 500_3,
        credit_post_id: 500_4,
        debit_void_id: 500_5,
        credit_void_id: 500_6,
        timestamp_ns: 1,
    })
    .unwrap();
    clog.append(&CoordTxRecord {
        tx_id: 501,
        state: CoordTxState::Committing,
        debit_shard: 0,
        credit_shard: 1,
        debit_account_id: 300,
        credit_account_id: 301,
        ledger_id: 1,
        amount: 6_000,
        code: transfer_code::INTERNAL_TRANSFER,
        memo: FixedStr::from_str_trunc("Crash Committing"),
        debit_prepare_id: 501_1,
        credit_prepare_id: 501_2,
        debit_post_id: 501_3,
        credit_post_id: 501_4,
        debit_void_id: 501_5,
        credit_void_id: 501_6,
        timestamp_ns: 2,
    })
    .unwrap();
    drop(clog);

    // Restart coordinator & execute crash recovery!
    let endpoints2: Vec<ShardEndpoint> = addrs.iter().copied().map(ShardEndpoint::remote).collect();
    let recovered_cluster = ShardedCluster::new(
        endpoints2,
        ShardStrategy::Modulo,
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();
    let (rec_committed, rec_aborted) = recovered_cluster.recover_in_flight().unwrap();
    assert_eq!(rec_committed, 1); // Tx 501 committed!
    assert_eq!(rec_aborted, 1); // Tx 500 aborted!

    // Account 300: 65_000 - 6_000 = 59_000 (0 pending!)
    // Account 301: 25_000 + 6_000 = 31_000 (0 pending!)
    let a300 = recovered_cluster.get_account(300).unwrap();
    let a301 = recovered_cluster.get_account(301).unwrap();
    assert_eq!(a300.posted_balance().unwrap(), 59_000);
    assert_eq!(a300.balances.debits_pending, 0);
    assert_eq!(a301.posted_balance().unwrap(), 31_000);
    assert_eq!(a301.balances.credits_pending, 0);

    // 5. Consolidated Global Trial Balance across ALL 3 shards!
    let ctb = recovered_cluster.consolidated_trial_balance().unwrap();
    assert!(ctb.all_shards_locally_balanced);
    assert!(ctb.all_globally_balanced);
    assert_eq!(ctb.ledgers[0].transit_gl_posted_net, 0);
    assert_eq!(ctb.ledgers[0].transit_gl_pending_net, 0);
    assert_eq!(ctb.ledgers[0].assets_net, 100_000);
    assert_eq!(ctb.ledgers[0].liabilities_net, 100_000);

    for srv in servers {
        srv.stop();
    }
    for svc in services {
        svc.shutdown(false).unwrap();
    }
    for d in dirs {
        let _ = fs::remove_dir_all(&d);
    }
    let _ = fs::remove_dir_all(&coord_dir);
}

#[test]
fn test_coordinator_log_concurrent_group_commit_durability() {
    use anvil::{LocalRoutedRecord, LocalTxState, TransferStatus};
    use std::sync::Barrier;

    let coord_dir = tmp_dir("coord_group_commit");
    let clog = Arc::new(CoordinatorLog::open(Some(&coord_dir), true).unwrap());
    let threads = 8usize;
    let per_thread = 25usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let log = Arc::clone(&clog);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..per_thread {
                let tx_id = (t as u128) * 10_000 + (i as u128) + 1;
                if i % 2 == 0 {
                    log.append(&CoordTxRecord {
                        tx_id,
                        state: CoordTxState::Committed,
                        debit_shard: 0,
                        credit_shard: 1,
                        debit_account_id: 100,
                        credit_account_id: 200,
                        ledger_id: 1,
                        amount: 500,
                        code: transfer_code::INTERNAL_TRANSFER,
                        memo: FixedStr::from_str_trunc("gc-2pc"),
                        debit_prepare_id: tx_id * 10 + 1,
                        credit_prepare_id: tx_id * 10 + 2,
                        debit_post_id: tx_id * 10 + 3,
                        credit_post_id: tx_id * 10 + 4,
                        debit_void_id: tx_id * 10 + 5,
                        credit_void_id: tx_id * 10 + 6,
                        timestamp_ns: i as u64,
                    })
                    .unwrap();
                } else {
                    log.append_local_batch(&[LocalRoutedRecord {
                        tx_id,
                        state: LocalTxState::Committed,
                        origin_shard: (t % 2) as u32,
                        fingerprint: [t as u8; 16],
                        lsn: (i + 1) as u64,
                        amount: 750,
                        status: TransferStatus::Posted,
                    }])
                    .unwrap();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Verify every record is durably persisted & passes CRC32C after reopen!
    drop(clog);
    let reopened = CoordinatorLog::open(Some(&coord_dir), true).unwrap();
    for t in 0..threads {
        for i in 0..per_thread {
            let tx_id = (t as u128) * 10_000 + (i as u128) + 1;
            if i % 2 == 0 {
                let rec = reopened.get(tx_id).expect("missing 2PC record");
                assert_eq!(rec.state, CoordTxState::Committed);
                assert_eq!(rec.amount, 500);
            } else {
                let rec = reopened.get_local(tx_id).expect("missing ALOC record");
                assert_eq!(rec.state, LocalTxState::Committed);
                assert_eq!(rec.amount, 750);
            }
        }
    }
    drop(reopened);
    let _ = fs::remove_dir_all(&coord_dir);
}
