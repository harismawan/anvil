#![allow(clippy::field_reassign_with_default)]

//! Replication, SyncQuorum Fencing, Failover, FollowLeader & HA Failback Tests.

mod common;

use anvil::cluster::shard::CoordinatorLog;
use anvil::{
    AccountFlags, AccountType, BankService, BinaryServer, BinaryServerConfig, CoreBankEngine,
    CreateAccountInput, Currency, EngineConfig, ErrorCode, FixedStr, FollowerReplicator,
    LocalRoutedRecord, LocalTxState, NetEndpoint, NodeRole, RemoteShardConfig, RemoteShardTemplate,
    ReplicationHub, ReplicationPolicy, ShardEndpoint, ShardStrategy, ShardedCluster,
    ShardedTransferResult, SyncPolicy, TransferFlags, TransferInput, TransferOutcome,
    TransferStatus, bucket_of_account, load_persisted_leader_endpoint, persist_leader_endpoint,
    transfer_code,
};
use common::{encode_coord_aloc_v1_frame, encode_coord_aloc_v2_frame, tmp_dir};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn test_quorum_ack_clamping_and_durable_term_persistence() {
    // D-01: Spoofed `u64::MAX` ACK clamped to `latest_lsn` and allowlist enforced!
    let hub = ReplicationHub::new(None, 1, 10);
    hub.set_allowed_replicas(Some(vec![2, 3]));
    // Rogue replica 999 ignored!
    hub.record_replica_ack(999, u64::MAX);
    assert!(hub.replica_progress().is_empty());
    // Allowed replica 2 sending u64::MAX clamped to latest_lsn (10)!
    hub.record_replica_ack(2, u64::MAX);
    assert_eq!(hub.replica_progress(), vec![(2, 10)]);
    // Cannot satisfy quorum for future LSN 11!
    assert!(
        hub.wait_for_quorum(11, 1, Duration::from_millis(20))
            .is_err()
    );
    // Bumping term clears stale ACKs from term 1!
    hub.set_term(2, 10);
    assert!(hub.replica_progress().is_empty());

    // D-03: Durable term persistence across restarts + reject u64::MAX sentinel term!
    let dir = tmp_dir("d03_meta");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    assert_eq!(
        engine.promote_to_primary(u64::MAX).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    engine.promote_to_primary(7).unwrap();
    assert_eq!(engine.role(), NodeRole::Primary { term: 7 });
    drop(engine);

    // Reopen with default config (term=1) MUST preserve persisted term 7!
    let reopened = CoreBankEngine::open(cfg).unwrap();
    assert_eq!(reopened.role(), NodeRole::Primary { term: 7 });
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_non_destructive_topology_term_failover_and_primary_demotion() {
    let dir_s0a = tmp_dir("ha_s0a");
    let dir_s0b = tmp_dir("ha_s0b");
    let dir_s1 = tmp_dir("ha_s1");
    let dir_s2 = tmp_dir("ha_s2");
    let coord_dir = tmp_dir("ha_coord");

    let stop = Arc::new(AtomicBool::new(false));
    let start_node = |dir: &Path, is_follower: bool| {
        let mut cfg = EngineConfig::durable(dir);
        cfg.sync_policy = SyncPolicy::None;
        let eng = CoreBankEngine::open(cfg).unwrap();
        let svc = BankService::start(eng, 1024, 32).unwrap();
        if is_follower {
            svc.client().demote_to_follower(1).unwrap();
        }
        let srv = BinaryServer::start("127.0.0.1:0", svc.client(), Arc::clone(&stop)).unwrap();
        (svc, srv)
    };

    let (svc_s0a, srv_s0a) = start_node(&dir_s0a, false); // Primary term 1
    let (svc_s0b, srv_s0b) = start_node(&dir_s0b, true); // Follower term 1
    let (svc_s1, srv_s1) = start_node(&dir_s1, false);
    let (svc_s2, srv_s2) = start_node(&dir_s2, false);

    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::ha(vec![
                srv_s0a.local_addr(),
                srv_s0b.local_addr(),
            ]))
            .unwrap(),
            ShardEndpoint::remote(srv_s1.local_addr()),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        false,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // --- R2-P0-10: Force failover Shard 0 (s0a -> s0b) MUST promote s0b to term 2 AND demote s0a! ---
    let ev = cluster.force_failover_shard(0).unwrap();
    assert_eq!(ev.new_primary_idx, 1);
    assert!(ev.new_term >= 2);
    assert!(svc_s0b.client().metrics().unwrap().role_is_primary);
    assert!(
        !svc_s0a.client().metrics().unwrap().role_is_primary,
        "old Primary s0a MUST be demoted to Follower on forced failover!"
    );

    // Dynamically add Shard 2 and verify non-destructive reload!
    let new_sid = cluster
        .add_shard(ShardEndpoint::remote(srv_s2.local_addr()))
        .unwrap();
    assert_eq!(new_sid, 2);
    assert_eq!(cluster.shard_count(), 3);
    drop(cluster);

    // --- R2-P0-09: Mismatched strategy or shard count MUST NOT overwrite cluster-topo.bin! ---
    let err_strat = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::ha(vec![
                srv_s0a.local_addr(),
                srv_s0b.local_addr(),
            ]))
            .unwrap(),
            ShardEndpoint::remote(srv_s1.local_addr()),
            ShardEndpoint::remote(srv_s2.local_addr()),
        ],
        ShardStrategy::Modulo, // WRONG strategy!
        Some(coord_dir.clone()),
        false,
    );
    assert_eq!(err_strat.err().unwrap().code, ErrorCode::IntegrityViolation);

    let err_count = ShardedCluster::new(
        vec![ShardEndpoint::remote(srv_s1.local_addr())], // WRONG count without remote template!
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        false,
    );
    assert_eq!(err_count.err().unwrap().code, ErrorCode::IntegrityViolation);

    // Reopening via `open_with_remote_template` with ONLY the initial 2 shards MUST automatically
    // reconstruct dynamically added Shard 2 AND preserve Shard 0's active_primary_idx == 1!
    let reopened = ShardedCluster::open_with_remote_template(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::ha(vec![
                srv_s0a.local_addr(),
                srv_s0b.local_addr(),
            ]))
            .unwrap(),
            ShardEndpoint::remote(srv_s1.local_addr()),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        false,
        Some(RemoteShardTemplate {
            tls: None,
            server_name: None,
            auth_token: None,
            allowed_ips: None,
        }),
    )
    .unwrap();
    assert_eq!(reopened.shard_count(), 3);
    let topo = reopened.topology_snapshot();
    assert_eq!(topo.shards[0].active_primary_idx, 1);
    assert!(topo.shards[0].term >= 2);
    assert!(
        reopened
            .consolidated_trial_balance()
            .unwrap()
            .all_globally_balanced
    );

    stop.store(true, Ordering::SeqCst);
    srv_s0a.stop();
    srv_s0b.stop();
    srv_s1.stop();
    srv_s2.stop();
    svc_s0a.shutdown(false).unwrap();
    svc_s0b.shutdown(false).unwrap();
    svc_s1.shutdown(false).unwrap();
    svc_s2.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_s0a);
    let _ = fs::remove_dir_all(&dir_s0b);
    let _ = fs::remove_dir_all(&dir_s1);
    let _ = fs::remove_dir_all(&dir_s2);
    let _ = fs::remove_dir_all(&coord_dir);
}

// ============================================================================
// 6. R2-P0-12, R2-P0-13, R2-P0-14, R2-P1-13, R2-P2-07:
//    PG CDC Single-Update CTEs & LSN Guard, `pg_wire` IPv6 + SCRAM `trust` Block,
//    Cross-Shard 2PC Compliance & Zero Daily-Debit Reset, CdcWorker TLS+Auth
// ============================================================================

#[test]
fn test_migration_forward_recovery_aloc_intent_and_dynamic_follow_leader() {
    // --- (A) D-P2-03: Intra-list duplicate replica addresses rejected ---
    let dup_addr: SocketAddr = "127.0.0.1:7777".parse().unwrap();
    assert_eq!(
        ShardEndpoint::remote_with_config(RemoteShardConfig::ha(vec![dup_addr, dup_addr]))
            .err()
            .unwrap()
            .code,
        ErrorCode::InvalidInput
    );

    // --- (B) D-P0-01 & D-P0-02: Unbrickable Phase-1 migration recovery & ALOC Intent recovery ---
    let d0 = tmp_dir("d_s0");
    let d1 = tmp_dir("d_s1");
    let cdir = tmp_dir("d_coord");

    let stop_s0 = Arc::new(AtomicBool::new(false));
    let mut cfg0 = EngineConfig::durable(&d0);
    cfg0.sync_policy = SyncPolicy::None;
    let svc0 = BankService::start(CoreBankEngine::open(cfg0).unwrap(), 1024, 32).unwrap();
    let srv0 = BinaryServer::start("127.0.0.1:0", svc0.client(), Arc::clone(&stop_s0)).unwrap();

    let stop_s1 = Arc::new(AtomicBool::new(false));
    let mut cfg1 = EngineConfig::durable(&d1);
    cfg1.sync_policy = SyncPolicy::None;
    let svc1 = BankService::start(CoreBankEngine::open(cfg1.clone()).unwrap(), 1024, 32).unwrap();
    let srv1 = BinaryServer::start("127.0.0.1:0", svc1.client(), Arc::clone(&stop_s1)).unwrap();
    let s1_addr = srv1.local_addr();

    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote(srv0.local_addr()),
            ShardEndpoint::remote(s1_addr),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(cdir.clone()),
        false,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();
    for s in 0..2 {
        cluster
            .shard(s)
            .create_account(&CreateAccountInput {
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
            })
            .unwrap();
    }

    // Pick Alice (bucket B on shard 0) and Dave (bucket B2 on shard 0)
    let mut alice = 0u128;
    let mut dave = 0u128;
    let mut bucket_b = 0u16;
    for cand in 1000u128..1200 {
        if cluster.shard_of(cand) == 0 {
            let b = bucket_of_account(cand, 16);
            if alice == 0 {
                alice = cand;
                bucket_b = b;
            } else if b != bucket_b && dave == 0 {
                dave = cand;
                break;
            }
        }
    }
    for (id, name) in [(alice, "ALICE"), (dave, "DAVE")] {
        cluster
            .create_account(&CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: id as u16,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }
    cluster
        .shard(0)
        .submit_system_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 100,
            credit_account_id: alice,
            ledger_id: 1,
            amount: 100_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();

    // Simulate D-P0-02 crash window: commit `tx = 777` directly on Shard 0, then record ONLY
    // write-ahead `ALOC(Intent)` in `coord-2pc.log` (simulating crash before `ALOC(Committed)`!)
    let local_tx = TransferInput {
        id: 777,
        debit_account_id: alice,
        credit_account_id: dave,
        ledger_id: 1,
        amount: 4_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc("intent-crash"),
    };
    let committed_777 = cluster
        .shard(0)
        .submit_transfers(std::slice::from_ref(&local_tx))
        .unwrap();
    assert!(committed_777[0].is_ok());
    drop(cluster);
    {
        let mut clog = CoordinatorLog::open(Some(&cdir), true).unwrap();
        clog.append_local(&LocalRoutedRecord {
            tx_id: 777,
            state: LocalTxState::Intent,
            origin_shard: 0,
            fingerprint: local_tx.canonical_fingerprint(),
            lsn: 0,
            amount: 0,
            status: TransferStatus::Pending,
        })
        .unwrap();
    }

    // Reopen cluster! Now simulate D-P0-01: kill Shard 1 AFTER `upsert_migrated_account`?
    // Even cleaner: stop Shard 1 RIGHT BEFORE calling `migrate_bucket` -> fails cleanly before
    // or during prepare; OR simulate mid-prepare by planting `active_migration` while Shard 1 is down
    // so `src_prep` commits `Pending` on Shard 0 while `dst_prep` fails `ShardUnavailable`!
    let cluster2 = ShardedCluster::new(
        vec![
            ShardEndpoint::remote(srv0.local_addr()),
            ShardEndpoint::remote(s1_addr),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(cdir.clone()),
        false,
    )
    .unwrap();
    // Stop Shard 1, attempt `migrate_bucket` -> fails while Shard 0 has `src_prep` or before -> bucket fenced!
    // To guarantee `src_prep` actually commits `Pending` on Shard 0 before Shard 1 fails,
    // first upsert Alice onto Shard 1 (or let `migrate_bucket` fail on Shard 1 after `active_migration` persisted):
    let mut topo = cluster2.topology_snapshot();
    let alice_snap = cluster2.get_account(alice).unwrap();
    topo.active_migration = Some(anvil::InFlightBucketMigration {
        migration_epoch: topo.epoch + 1,
        bucket: bucket_b,
        source_shard: 0,
        target_shard: 1,
        started_at_ns: 1,
        plans: vec![anvil::MigratingAccountPlan {
            account_id: alice,
            ledger_id: 1,
            posted_balance: alice_snap.posted_balance().unwrap(),
            orig_flags: alice_snap.flags.bits(),
            accrued_interest_nano: 0,
            last_accrual_day: 0,
            last_fee_day: 0,
            daily_debit_day: 0,
            daily_debit_used: 0,
        }],
    });
    topo.save(&cdir).unwrap();
    drop(cluster2);

    // Stop Shard 1 so Phase-1 prepare commits on Shard 0 (or fails reaching Shard 1)
    srv1.stop();
    svc1.shutdown(false).unwrap();

    let cluster3 = ShardedCluster::new(
        vec![
            ShardEndpoint::remote(srv0.local_addr()),
            ShardEndpoint::remote(s1_addr),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(cdir.clone()),
        false,
    )
    .unwrap();
    // Recovery fails transiently because Shard 1 is down (previously bricked bucket forever!)
    assert!(cluster3.recover_in_flight_migration().is_err());

    // Bring Shard 1 back online on the exact same port -> forward recovery MUST SUCCEED!
    let stop_s1_revived = Arc::new(AtomicBool::new(false));
    let svc1_b = BankService::start(CoreBankEngine::open(cfg1).unwrap(), 1024, 32).unwrap();
    let srv1_b =
        BinaryServer::start(s1_addr, svc1_b.client(), Arc::clone(&stop_s1_revived)).unwrap();
    let mig_rep = cluster3.recover_in_flight_migration().unwrap();
    assert!(
        mig_rep.is_some(),
        "forward recovery after transient Phase-1 failure MUST succeed!"
    );
    assert_eq!(cluster3.shard_of(alice), 1);
    assert_eq!(
        cluster3
            .get_account(alice)
            .unwrap()
            .posted_balance()
            .unwrap(),
        96_000
    );
    assert!(
        cluster3
            .consolidated_trial_balance()
            .unwrap()
            .all_globally_balanced
    );

    // Now test D-P0-02: retry `tx = 777` (Alice is now on Shard 1, Dave is still on Shard 0,
    // and `coord-2pc.log` ONLY had `ALOC(Intent)`!) -> MUST resolve against origin Shard 0
    // as `IdempotentExists` with ZERO double-spend!
    let retry_777 = cluster3.submit_transfer(local_tx).unwrap();
    assert!(
        matches!(
            retry_777,
            ShardedTransferResult::Local(TransferOutcome::IdempotentExists { amount: 4_000, .. })
        ),
        "expected ALOC(Intent) recovery to return IdempotentExists, got: {retry_777:?}"
    );
    assert_eq!(
        cluster3
            .get_account(alice)
            .unwrap()
            .posted_balance()
            .unwrap(),
        96_000
    );
    assert_eq!(
        cluster3
            .get_account(dave)
            .unwrap()
            .posted_balance()
            .unwrap(),
        4_000
    );

    srv1_b.stop();
    svc1_b.shutdown(false).unwrap();
    srv0.stop();
    svc0.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&d0);
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&cdir);

    // --- (C) D-P1-01: 3-Node SyncQuorum HA Shard Auto-Retargets Surviving Follower via `FollowLeader`! ---
    let dp = tmp_dir("ha3_p");
    let df1 = tmp_dir("ha3_f1");
    let df2 = tmp_dir("ha3_f2");
    let c3 = tmp_dir("ha3_coord");

    let start_ha_node = |dir: &Path,
                         role: NodeRole,
                         replica_id: u64,
                         leader: Option<SocketAddr>| {
        let mut cfg = EngineConfig::durable(dir);
        cfg.sync_policy = SyncPolicy::None;
        cfg.role = role;
        cfg.replication_policy = ReplicationPolicy {
            min_sync_replicas: 1,
            quorum_timeout: Duration::from_secs(3),
        };
        let svc = BankService::start(CoreBankEngine::open(cfg).unwrap(), 1024, 32).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let repl = FollowerReplicator::start_managed(
            replica_id,
            leader,
            svc.client(),
            Arc::clone(&stop),
            None,
            None,
            None,
        )
        .unwrap();
        let mut bcfg = BinaryServerConfig::default();
        bcfg.replicator = Some(repl.handle());
        let srv =
            BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bcfg)
                .unwrap();
        (svc, srv, repl, stop)
    };

    let (svc_p, srv_p, repl_p, _sp) = start_ha_node(&dp, NodeRole::Primary { term: 1 }, 1, None);
    let p_addr = srv_p.local_addr();
    let (svc_f1, srv_f1, repl_f1, _sf1) =
        start_ha_node(&df1, NodeRole::Follower { term: 1 }, 2, Some(p_addr));
    let (svc_f2, srv_f2, repl_f2, _sf2) =
        start_ha_node(&df2, NodeRole::Follower { term: 1 }, 3, Some(p_addr));

    let ha_cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::ha(vec![
                p_addr,
                srv_f1.local_addr(),
                srv_f2.local_addr(),
            ]))
            .unwrap(),
        ],
        ShardStrategy::Modulo,
        Some(c3.clone()),
        false,
    )
    .unwrap();
    ha_cluster.register_ledger(1, Currency::IDR).unwrap();

    // Wait for BOTH F1 and F2 to catch up to LSN >= 2
    let target_lsn = svc_p.client().metrics().unwrap().last_lsn;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if svc_f1.client().metrics().unwrap().last_lsn >= target_lsn
            && svc_f2.client().metrics().unwrap().last_lsn >= target_lsn
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    // Kill original Primary P!
    repl_p.stop();
    srv_p.stop();
    svc_p.shutdown(false).unwrap();

    // Auto-failover promotes F1 (or F2) to term 2 AND sends `WireOpcode::FollowLeader`
    // to the surviving follower so `SyncQuorum` (`min_sync_replicas = 1`) keeps working automatically!
    let ev = ha_cluster
        .check_and_failover_shard(0)
        .unwrap()
        .expect("expected failover event");
    assert!(ev.new_term >= 2);

    // Submit a brand-new SyncQuorum write to the cluster -> MUST SUCCEED because the
    // surviving follower was automatically retargeted to the newly promoted Primary!
    ha_cluster.register_ledger(2, Currency::USD).unwrap();

    repl_f1.stop();
    repl_f2.stop();
    srv_f1.stop();
    srv_f2.stop();
    svc_f1.shutdown(false).unwrap();
    svc_f2.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dp);
    let _ = fs::remove_dir_all(&df1);
    let _ = fs::remove_dir_all(&df2);
    let _ = fs::remove_dir_all(&c3);
}

// ============================================================================
// 7. N-P1-01/03, N-P2-07/08/10 & S-P1-01/S-P2-04:
//    Failed Authenticate Instant Disconnect, Desynced Client Rejection,
//    HTTP Duplicate Non-Bearer Auth / Bare-CR Request Line / Sticky Connection Close,
//    ColdStore `tid == 0` Rejection, and WAL Closed-Segment SHA-256 Prune Abort
// ============================================================================

#[test]
fn test_aloc_v1_compat_intent_recovery_and_stale_primary_failover_fencing() {
    // ------------------------------------------------------------------------
    // DS-P1-02: Demoted Primary's ReplicationHub MUST immediately refuse
    // `fetch_frames_blocking` (NotLeader) and abort `wait_for_quorum` (FencedTerm)!
    // ------------------------------------------------------------------------
    let mut eng = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    eng.register_ledger(1, Currency::USD).unwrap();
    let hub = eng.replication_hub();
    // Same-term demotion (term 1 -> Follower term 1) MUST still fence the hub!
    eng.demote_to_follower(1).unwrap();
    let fetch_err = hub
        .fetch_frames_blocking(99, 0, 0, 16, 64 * 1024, Duration::from_millis(50))
        .unwrap_err();
    assert_eq!(fetch_err.code, ErrorCode::NotLeader);
    let quorum_err = hub
        .wait_for_quorum(1, 1, Duration::from_millis(50))
        .unwrap_err();
    assert_eq!(quorum_err.code, ErrorCode::FencedTerm);

    // ------------------------------------------------------------------------
    // DS-P1-01 & DS-P1-03: Legacy v1 57-byte ALOC compat + `recover_in_flight`
    // promoting `ALOC(Intent)` + migrated uncommitted `ALOC(Intent)` read-only probe!
    // ------------------------------------------------------------------------
    let coord_dir = tmp_dir("coord_aloc_v1_v2");
    let s0_dir = tmp_dir("shard0");
    let s1_dir = tmp_dir("shard1");

    // Helper: pick two accounts in the SAME virtual bucket (`num_buckets = 16`)
    let acct_a = 10_000u128;
    let target_bucket = bucket_of_account(acct_a, 16);
    let mut acct_b = acct_a + 1;
    while bucket_of_account(acct_b, 16) != target_bucket {
        acct_b += 1;
    }

    let svc0 = BankService::start(
        CoreBankEngine::open(EngineConfig::durable(&s0_dir)).unwrap(),
        256,
        16,
    )
    .unwrap();
    let svc1 = BankService::start(
        CoreBankEngine::open(EngineConfig::durable(&s1_dir)).unwrap(),
        256,
        16,
    )
    .unwrap();

    // First create cluster to register ledger & accounts, commit tx 777 on Shard 0
    {
        let cluster = ShardedCluster::new(
            vec![
                ShardEndpoint::local(svc0.client()),
                ShardEndpoint::local(svc1.client()),
            ],
            ShardStrategy::VirtualBuckets { num_buckets: 16 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap();
        cluster.register_ledger(1, Currency::USD).unwrap();
        // Ensure target_bucket starts on shard 0
        let owner = cluster.topology_snapshot().bucket_owners[target_bucket as usize];
        if owner != 0 {
            cluster.migrate_bucket(target_bucket, 0).unwrap();
        }
        cluster
            .create_account(&CreateAccountInput {
                id: acct_a,
                customer_id: 0,
                product_id: 0,
                ledger_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::NONE,
                overdraft_limit: Some(0),
                min_balance: Some(0),
                max_single_debit: Some(0),
                code: 0,
                name: FixedStr::from_str_trunc("Acct A"),
            })
            .unwrap();
        cluster
            .create_account(&CreateAccountInput {
                id: acct_b,
                customer_id: 0,
                product_id: 0,
                ledger_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::NONE,
                overdraft_limit: Some(0),
                min_balance: Some(0),
                max_single_debit: Some(0),
                code: 0,
                name: FixedStr::from_str_trunc("Acct B"),
            })
            .unwrap();
        // Commit tx 777 directly on Shard 0 (simulating crash between Shard 0 commit & ALOC(Committed))
        let tx777 = TransferInput {
            id: 777,
            debit_account_id: acct_a,
            credit_account_id: acct_b,
            ledger_id: 1,
            amount: 1_234,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };
        let out = svc0.client().submit_transfers(vec![tx777.clone()]).unwrap();
        assert!(out[0].is_ok());

        // Migrate `target_bucket` to Shard 1 BEFORE writing our simulated crash records
        cluster.migrate_bucket(target_bucket, 1).unwrap();
        drop(cluster);

        // Append:
        // 1. A genuine 57-byte v1 ALOC record for tx 555 (DS-P1-01)
        // 2. A v2 ALOC(Intent, origin=0) for committed tx 777 (DS-P1-03 recover_in_flight)
        // 3. A v2 ALOC(Intent, origin=0) for UNCOMMITTED tx 888 whose bucket already moved to Shard 1 (DS-P1-03 read-only probe)
        let tx555 = TransferInput {
            id: 555,
            debit_account_id: acct_a,
            credit_account_id: acct_b,
            ledger_id: 1,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };
        let tx888 = TransferInput {
            id: 888,
            debit_account_id: acct_a,
            credit_account_id: acct_b,
            ledger_id: 1,
            amount: 2_500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };

        let mut log_bytes = fs::read(coord_dir.join("coord-2pc.log")).unwrap_or_default();
        log_bytes.extend_from_slice(&encode_coord_aloc_v1_frame(
            555,
            tx555.canonical_fingerprint(),
            42,
            500,
            TransferStatus::Posted,
        ));
        log_bytes.extend_from_slice(&encode_coord_aloc_v2_frame(&LocalRoutedRecord {
            tx_id: 777,
            state: LocalTxState::Intent,
            origin_shard: 0,
            fingerprint: tx777.canonical_fingerprint(),
            lsn: 0,
            amount: 0,
            status: TransferStatus::Pending,
        }));
        log_bytes.extend_from_slice(&encode_coord_aloc_v2_frame(&LocalRoutedRecord {
            tx_id: 888,
            state: LocalTxState::Intent,
            origin_shard: 0,
            fingerprint: tx888.canonical_fingerprint(),
            lsn: 0,
            amount: 0,
            status: TransferStatus::Pending,
        }));
        fs::write(coord_dir.join("coord-2pc.log"), &log_bytes).unwrap();

        // Reopen cluster: v1 57-byte ALOC MUST decode cleanly without CorruptRecord!
        let cluster2 = ShardedCluster::new(
            vec![
                ShardEndpoint::local(svc0.client()),
                ShardEndpoint::local(svc1.client()),
            ],
            ShardStrategy::VirtualBuckets { num_buckets: 16 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap();

        // v1 ALOC tx 555 replays idempotently!
        let r555 = cluster2.submit_transfer(tx555).unwrap();
        assert!(matches!(
            r555,
            ShardedTransferResult::Local(TransferOutcome::IdempotentExists {
                id: 555,
                lsn: 42,
                amount: 500,
                ..
            })
        ));

        // DS-P1-03: `recover_in_flight` promotes committed ALOC(Intent) tx 777 to Committed!
        let (rec_c, _rec_a) = cluster2.recover_in_flight().unwrap();
        assert!(
            rec_c >= 1,
            "recover_in_flight must promote committed ALOC(Intent) 777"
        );
        let r777 = cluster2.submit_transfer(tx777).unwrap();
        assert!(matches!(
            r777,
            ShardedTransferResult::Local(TransferOutcome::IdempotentExists { id: 777, .. })
        ));

        // DS-P1-03: Uncommitted ALOC(Intent, origin=0) tx 888 probes origin Shard 0 read-only,
        // confirms TransferNotFound (0 evicted), clears Intent, and commits cleanly on Shard 1!
        let r888 = cluster2.submit_transfer(tx888).unwrap();
        assert!(matches!(
            r888,
            ShardedTransferResult::Local(TransferOutcome::Committed {
                id: 888,
                amount: 2_500,
                ..
            })
        ));
        assert!(svc0.client().get_transfer(888).unwrap().is_none());
        assert!(svc1.client().get_transfer(888).unwrap().is_some());
    }

    // ------------------------------------------------------------------------
    // DS-P1-04: `failover_shard_internal` Case A MUST NOT adopt an isolated
    // stale Primary with `term < max_seen_term`, and MUST demote ALL stale Primaries!
    // ------------------------------------------------------------------------
    let r0 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        128,
        8,
    )
    .unwrap();
    let mut r1_cfg = EngineConfig::in_memory();
    r1_cfg.role = NodeRole::Follower { term: 1 };
    let r1 = BankService::start(CoreBankEngine::open(r1_cfg).unwrap(), 128, 8).unwrap();
    let mut r2_cfg = EngineConfig::in_memory();
    r2_cfg.role = NodeRole::Follower { term: 1 };
    let r2 = BankService::start(CoreBankEngine::open(r2_cfg).unwrap(), 128, 8).unwrap();

    // Create 1-shard 3-replica cluster at topology term 1 (active_primary_idx = 0)
    let ha_cluster = ShardedCluster::new(
        vec![ShardEndpoint::local_ha(vec![r0.client(), r1.client(), r2.client()]).unwrap()],
        ShardStrategy::VirtualBuckets { num_buckets: 8 },
        None,
        false,
    )
    .unwrap();

    // Simulate external split-brain state:
    // - r0 (old primary) demoted to Follower term 6 (max_seen_term = 6)
    // - r1 is an isolated stale Primary at term 5 (> topo term 1, but < max_seen_term 6!)
    // - r2 is a healthy Follower at term 6
    r0.client().demote_to_follower(6).unwrap();
    r1.client().promote_to_primary(5).unwrap();
    r2.client().demote_to_follower(6).unwrap();

    let ev = ha_cluster.check_and_failover_shard(0).unwrap().unwrap();
    // Must fence stale Primary r1 and promote a Follower at term 7 (> max_seen_term 6)!
    assert_eq!(
        ev.new_term, 7,
        "must NOT adopt stale term-5 Primary when max_seen_term=6"
    );
    assert_ne!(
        ev.new_primary_idx, 1,
        "stale Primary r1 must NOT be adopted"
    );
    // Verify stale Primary r1 was fenced/demoted to Follower at term 7!
    let r1_m = r1.client().metrics().unwrap();
    assert!(!r1_m.role_is_primary, "stale Primary r1 must be demoted");
    assert_eq!(r1_m.term, 7);

    r0.shutdown(false).unwrap();
    r1.shutdown(false).unwrap();
    r2.shutdown(false).unwrap();
    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&coord_dir);
    let _ = fs::remove_dir_all(&s0_dir);
    let _ = fs::remove_dir_all(&s1_dir);
}

#[test]
fn test_ha_failback_ring_continuity_u64_max_term_sync_quorum_ack_forgery_and_idle_term() {
    // ------------------------------------------------------------------------
    // 1. HA Failback `A -> B -> A` MUST NOT leave stale/gapped frames in
    //    `ReplicationHub.ring` (lagging Follower C must catch up cleanly!).
    // ------------------------------------------------------------------------
    let dir_a = tmp_dir("p5_ha_a");
    let dir_b = tmp_dir("p5_ha_b");
    let dir_c = tmp_dir("p5_ha_c");

    let mut eng_a = CoreBankEngine::open(EngineConfig::durable(&dir_a)).unwrap();
    let mut cfg_b = EngineConfig::durable(&dir_b);
    cfg_b.role = NodeRole::Follower { term: 1 };
    let mut eng_b = CoreBankEngine::open(cfg_b).unwrap();
    let mut cfg_c = EngineConfig::durable(&dir_c);
    cfg_c.role = NodeRole::Follower { term: 1 };
    let mut eng_c = CoreBankEngine::open(cfg_c).unwrap();

    // Term 1 on A: commit LSN 1..=2
    eng_a.register_ledger(1, Currency::USD).unwrap();
    eng_a.register_ledger(2, Currency::EUR).unwrap();
    let (t1, f1_2) = eng_a
        .replication_hub()
        .fetch_frames_blocking(2, 0, 0, 16, 1024 * 1024, Duration::from_millis(50))
        .unwrap();
    assert_eq!(t1, 1);
    assert_eq!(f1_2.len(), 2);
    eng_b.apply_replicated_wal_frames(t1, &f1_2).unwrap();
    eng_c.apply_replicated_wal_frames(t1, &f1_2).unwrap();

    // Failover A -> B (term 2): B commits LSN 3..=4, A replicates them, C lags at LSN 2!
    eng_a.demote_to_follower(2).unwrap();
    eng_b.promote_to_primary(2).unwrap();
    eng_b.register_ledger(3, Currency::GBP).unwrap();
    eng_b.register_ledger(4, Currency::SGD).unwrap();
    let (t2, f3_4) = eng_b
        .replication_hub()
        .fetch_frames_blocking(1, 2, 2, 16, 1024 * 1024, Duration::from_millis(50))
        .unwrap();
    assert_eq!(t2, 2);
    assert_eq!(f3_4.len(), 2);
    eng_a.apply_replicated_wal_frames(t2, &f3_4).unwrap();
    assert_eq!(eng_a.metrics().last_lsn, 4);

    // Failback B -> A (term 3): A commits LSN 5!
    eng_b.demote_to_follower(3).unwrap();
    eng_a.promote_to_primary(3).unwrap();
    eng_a.register_ledger(5, Currency::JPY).unwrap();
    assert_eq!(eng_a.metrics().last_lsn, 5);

    // Lagging Follower C (at LSN 2) fetches from A -> MUST receive contiguous LSN 3..=5
    // via on-disk WAL fallback (zero gap, zero HashChainBroken, zero busy-spin)!
    let (t3, f3_5) = eng_a
        .replication_hub()
        .fetch_frames_blocking(3, 2, 2, 16, 1024 * 1024, Duration::from_millis(50))
        .unwrap();
    assert_eq!(t3, 3);
    assert_eq!(
        f3_5.len(),
        3,
        "lagging follower C must receive contiguous LSN 3, 4, 5"
    );
    eng_c.apply_replicated_wal_frames(t3, &f3_5).unwrap();
    assert_eq!(eng_c.metrics().last_lsn, 5);
    assert_eq!(eng_c.metrics().ledger_count, 5);

    // ------------------------------------------------------------------------
    // 2. Sentinel `u64::MAX` term MUST be rejected by `demote_to_follower` AND
    //    `apply_replicated_wal_frames` (prevents permanent meta.bin failover brick!).
    // ------------------------------------------------------------------------
    assert_eq!(
        eng_a.demote_to_follower(u64::MAX).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        eng_b
            .apply_replicated_wal_frames(u64::MAX, &[])
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // ------------------------------------------------------------------------
    // 3. `recover_in_flight()` MUST verify `tx.canonical_fingerprint() == latest.fingerprint`
    //    and clear mismatched `ALOC(Intent)` as `Rejected` instead of falsely promoting it!
    // ------------------------------------------------------------------------
    let coord_dir = tmp_dir("p5_intent_fp");
    let s0_dir = tmp_dir("p5_intent_s0");
    let svc0 = BankService::start(
        CoreBankEngine::open(EngineConfig::durable(&s0_dir)).unwrap(),
        128,
        16,
    )
    .unwrap();
    {
        let cluster = ShardedCluster::new(
            vec![ShardEndpoint::local(svc0.client())],
            ShardStrategy::VirtualBuckets { num_buckets: 8 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap();
        cluster.register_ledger(1, Currency::USD).unwrap();
        cluster
            .create_account(&CreateAccountInput {
                id: 101,
                customer_id: 0,
                product_id: 0,
                ledger_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::NONE,
                overdraft_limit: Some(0),
                min_balance: Some(0),
                max_single_debit: Some(0),
                code: 0,
                name: FixedStr::from_str_trunc("A"),
            })
            .unwrap();
        cluster
            .create_account(&CreateAccountInput {
                id: 102,
                customer_id: 0,
                product_id: 0,
                ledger_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::NONE,
                overdraft_limit: Some(0),
                min_balance: Some(0),
                max_single_debit: Some(0),
                code: 0,
                name: FixedStr::from_str_trunc("B"),
            })
            .unwrap();
        // Commit REAL tx 999 directly on Shard 0 with amount = 100
        let tx_real = TransferInput {
            id: 999,
            debit_account_id: 101,
            credit_account_id: 102,
            ledger_id: 1,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };
        assert!(
            svc0.client()
                .submit_transfers(vec![tx_real.clone()])
                .unwrap()[0]
                .is_ok()
        );
        drop(cluster);

        // Inject conflicting ALOC(Intent) for tx 999 with DIFFERENT amount = 999_999!
        let tx_conflict = TransferInput {
            id: 999,
            debit_account_id: 101,
            credit_account_id: 102,
            ledger_id: 1,
            amount: 999_999,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };
        let mut log_bytes = fs::read(coord_dir.join("coord-2pc.log")).unwrap_or_default();
        log_bytes.extend_from_slice(&encode_coord_aloc_v2_frame(&LocalRoutedRecord {
            tx_id: 999,
            state: LocalTxState::Intent,
            origin_shard: 0,
            fingerprint: tx_conflict.canonical_fingerprint(),
            lsn: 0,
            amount: 0,
            status: TransferStatus::Pending,
        }));
        fs::write(coord_dir.join("coord-2pc.log"), &log_bytes).unwrap();

        let cluster2 = ShardedCluster::new(
            vec![ShardEndpoint::local(svc0.client())],
            ShardStrategy::VirtualBuckets { num_buckets: 8 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap();
        let (rec_c, rec_a) = cluster2.recover_in_flight().unwrap();
        assert_eq!(
            rec_c, 0,
            "mismatched ALOC(Intent) MUST NOT be promoted to Committed"
        );
        assert_eq!(
            rec_a, 1,
            "mismatched ALOC(Intent) must be reconciled as aborted while preserving real tx fingerprint"
        );
        // Retrying conflicting tx 999 MUST be rejected with IdempotencyConflict!
        let retry = cluster2.submit_transfer(tx_conflict);
        assert!(
            matches!(
                &retry,
                Err(e) if e.code == ErrorCode::IdempotencyConflict
            ) || matches!(
                &retry,
                Ok(ShardedTransferResult::Local(TransferOutcome::Rejected {
                    code: ErrorCode::IdempotencyConflict,
                    ..
                }))
            ),
            "expected IdempotencyConflict for conflicting retry, got: {retry:?}"
        );
        // Meanwhile, retrying the REAL tx 999 (amount=100) MUST still replay idempotently
        // from CoordinatorLog so future bucket migrations can never double-spend it!
        let real_retry = cluster2.submit_transfer(tx_real).unwrap();
        assert!(
            matches!(
                real_retry,
                ShardedTransferResult::Local(TransferOutcome::IdempotentExists {
                    id: 999,
                    amount: 100,
                    ..
                })
            ),
            "expected IdempotentExists for real tx 999, got: {real_retry:?}"
        );
    }

    svc0.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
    let _ = fs::remove_dir_all(&coord_dir);
    let _ = fs::remove_dir_all(&s0_dir);

    // ------------------------------------------------------------------------
    // 4. Diverged old Primary MUST NOT forge SyncQuorum ACKs on new Primary!
    // ------------------------------------------------------------------------
    let dir_p1 = tmp_dir("p6_div_a");
    let dir_p2 = tmp_dir("p6_div_b");
    let mut node_a = CoreBankEngine::open(EngineConfig::durable(&dir_p1)).unwrap();
    let mut cfg_p2 = EngineConfig::durable(&dir_p2);
    cfg_p2.role = NodeRole::Follower { term: 1 };
    let mut node_b = CoreBankEngine::open(cfg_p2).unwrap();

    // Common prefix: LSN 1 replicated to both A and B
    node_a.register_ledger(1, Currency::USD).unwrap();
    let (t1, f1) = node_a
        .replication_hub()
        .fetch_frames_blocking(2, 0, 0, 16, 1024 * 1024, Duration::from_millis(50))
        .unwrap();
    node_b.apply_replicated_wal_frames(t1, &f1).unwrap();
    assert_eq!(node_b.metrics().last_lsn, 1);

    // Partition: A commits orphaned LSN 2 (ledger 2) locally, then gets demoted;
    // B gets promoted to term 2 (at LSN 1) and commits DIFFERENT LSN 2 (ledger 99)!
    node_a.register_ledger(2, Currency::EUR).unwrap();
    assert_eq!(node_a.metrics().last_lsn, 2);
    node_a.demote_to_follower(2).unwrap();

    node_b.promote_to_primary(2).unwrap();
    node_b.register_ledger(99, Currency::GBP).unwrap();
    assert_eq!(node_b.metrics().last_lsn, 2);

    // Diverged A polls B with (acked_lsn=2, after_lsn=2) WITHOUT having received LSN 2 from B!
    let _ = node_b
        .replication_hub()
        .fetch_frames_blocking(1, 2, 2, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap();
    // B's SyncQuorum MUST NOT count A's unprovable ACK for LSN 2 (only capped to term_start_lsn=1)!
    let q_err = node_b
        .replication_hub()
        .wait_for_quorum(2, 1, Duration::from_millis(40))
        .unwrap_err();
    assert_eq!(
        q_err.code,
        ErrorCode::QuorumTimeout,
        "diverged old Primary MUST NOT satisfy SyncQuorum for term-2 LSN 2 it never streamed!"
    );

    // Peer ahead of Primary (after_lsn=3 > latest_lsn=2) MUST immediately fail with HashChainBroken!
    let ahead_err = node_b
        .replication_hub()
        .fetch_frames_blocking(1, 3, 3, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap_err();
    assert_eq!(ahead_err.code, ErrorCode::HashChainBroken);

    // Gap-bypass test: B commits LSN 3; diverged A (at LSN 2) polls (acked=2, after=2) TWICE!
    // Poll 1 streams LSN 3, MUST NOT advance `replica_sent_lsn[1]` because `after_lsn (2) > term_start_lsn (1)`!
    // Poll 2 MUST STILL NOT satisfy `wait_for_quorum(2, 1)`!
    node_b.register_ledger(100, Currency::JPY).unwrap();
    assert_eq!(node_b.metrics().last_lsn, 3);
    let (_t2a, f3_only) = node_b
        .replication_hub()
        .fetch_frames_blocking(1, 2, 2, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap();
    assert_eq!(f3_only.len(), 1);
    let _ = node_b
        .replication_hub()
        .fetch_frames_blocking(1, 2, 2, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap();
    let q_err2 = node_b
        .replication_hub()
        .wait_for_quorum(2, 1, Duration::from_millis(40))
        .unwrap_err();
    assert_eq!(
        q_err2.code,
        ErrorCode::QuorumTimeout,
        "gap-bypass polling (after_lsn=2 while latest_lsn=3) MUST NOT advance replica_sent_lsn!"
    );

    // Legitimate follower (replica 3 at LSN 1) pulls LSN 2..=3 from B, then ACKs LSN 3 -> Quorum SUCCEEDS!
    let (t2, f2_3) = node_b
        .replication_hub()
        .fetch_frames_blocking(3, 1, 1, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap();
    assert_eq!(t2, 2);
    assert_eq!(f2_3.len(), 2);
    let _ = node_b
        .replication_hub()
        .fetch_frames_blocking(3, 3, 3, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap();
    node_b
        .replication_hub()
        .wait_for_quorum(3, 1, Duration::from_millis(50))
        .unwrap();

    // Cold-disk pruned WAL gap test: remove wal-00000001.log after snapshot & reopen with empty ring ->
    // `fetch_frames_blocking` from `after_lsn = 0` MUST return `HashChainBroken` instead of empty/gapped frames!
    node_b.create_snapshot().unwrap();
    drop(node_b);
    fs::remove_file(dir_p2.join("wal-00000001.log")).unwrap();
    let node_b_pruned = CoreBankEngine::open(EngineConfig::durable(&dir_p2)).unwrap();
    let pruned_err = node_b_pruned
        .replication_hub()
        .fetch_frames_blocking(9, 0, 0, 16, 1024 * 1024, Duration::from_millis(20))
        .unwrap_err();
    assert_eq!(
        pruned_err.code,
        ErrorCode::HashChainBroken,
        "pruned/missing cold-disk WAL must return HashChainBroken instead of empty Ok([]) busy-spin"
    );
    drop(node_b_pruned);

    // Idle-leader fencing-term propagation via `FollowerReplicator` (empty WAL poll):
    // Primary bumps term 1 -> 4 with ZERO new writes -> Follower must persist term 4!
    let dir_ip = tmp_dir("p6_idle_p");
    let dir_if = tmp_dir("p6_idle_f");
    let svc_ip = BankService::start(
        CoreBankEngine::open(EngineConfig::durable(&dir_ip)).unwrap(),
        64,
        8,
    )
    .unwrap();
    let mut cfg_if = EngineConfig::durable(&dir_if);
    cfg_if.role = NodeRole::Follower { term: 1 };
    let svc_if = BankService::start(CoreBankEngine::open(cfg_if).unwrap(), 64, 8).unwrap();
    let stop_i = Arc::new(AtomicBool::new(false));
    let bin_ip = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_ip.client(),
        Arc::clone(&stop_i),
        BinaryServerConfig::default(),
    )
    .unwrap();
    let repl_i = FollowerReplicator::start(
        77,
        bin_ip.local_addr(),
        svc_if.client(),
        Arc::clone(&stop_i),
    )
    .unwrap();
    // Bump Primary term 1 -> 4 with ZERO new WAL writes
    svc_ip.client().promote_to_primary(4).unwrap();
    let dl_i = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_i && svc_if.client().metrics().unwrap().term < 4 {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        svc_if.client().metrics().unwrap().term,
        4,
        "FollowerReplicator must propagate idle leader fencing term advancement"
    );
    stop_i.store(true, Ordering::SeqCst);
    drop(repl_i);
    bin_ip.stop();
    svc_if.shutdown(false).unwrap();
    svc_ip.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_ip);
    let _ = fs::remove_dir_all(&dir_if);

    let _ = fs::remove_dir_all(&dir_p1);
    let _ = fs::remove_dir_all(&dir_p2);
}

#[test]
fn test_follow_leader_dns_persistence_and_recovered_zombie_primary_reconciliation() {
    let dir0 = tmp_dir("rejoin_n0");
    let dir1 = tmp_dir("rejoin_n1");
    let dir2 = tmp_dir("rejoin_n2");
    let coord_dir = tmp_dir("rejoin_coord");

    // 3-replica HA shard (2-of-3 SyncQuorum RPO=0): n0 Primary (term 1), n1 & n2 Followers (term 1)
    let mut cfg0 = EngineConfig::durable(&dir0);
    cfg0.sync_policy = SyncPolicy::None;
    cfg0.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1,
        quorum_timeout: Duration::from_secs(3),
    };
    let svc0 = BankService::start(CoreBankEngine::open(cfg0).unwrap(), 256, 16).unwrap();
    svc0.replication_hub()
        .set_allowed_replicas(Some(vec![100, 101, 102]));

    let mut cfg1 = EngineConfig::durable(&dir1);
    cfg1.sync_policy = SyncPolicy::None;
    cfg1.role = NodeRole::Follower { term: 1 };
    cfg1.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1,
        quorum_timeout: Duration::from_secs(3),
    };
    let svc1 = BankService::start(CoreBankEngine::open(cfg1).unwrap(), 256, 16).unwrap();
    svc1.replication_hub()
        .set_allowed_replicas(Some(vec![100, 101, 102]));

    let mut cfg2 = EngineConfig::durable(&dir2);
    cfg2.sync_policy = SyncPolicy::None;
    cfg2.role = NodeRole::Follower { term: 1 };
    cfg2.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1,
        quorum_timeout: Duration::from_secs(3),
    };
    let svc2 = BankService::start(CoreBankEngine::open(cfg2).unwrap(), 256, 16).unwrap();
    svc2.replication_hub()
        .set_allowed_replicas(Some(vec![100, 101, 102]));

    let stop0 = Arc::new(AtomicBool::new(false));
    let stop12 = Arc::new(AtomicBool::new(false));

    let repl0 = FollowerReplicator::start_managed_endpoint(
        100,
        None,
        Some(dir0.clone()),
        svc0.client(),
        Arc::clone(&stop0),
        None,
        None,
        None,
    )
    .unwrap();
    let mut bcfg0 = BinaryServerConfig::default();
    bcfg0.replicator = Some(repl0.handle());
    let srv0 =
        BinaryServer::start_with_config("127.0.0.1:0", svc0.client(), Arc::clone(&stop0), bcfg0)
            .unwrap();
    let n0_port = srv0.local_addr().port();
    let ep0 = NetEndpoint::parse(&format!("localhost:{n0_port}")).unwrap();

    let repl1 = FollowerReplicator::start_managed_endpoint(
        101,
        Some(ep0.clone()),
        Some(dir1.clone()),
        svc1.client(),
        Arc::clone(&stop12),
        None,
        None,
        None,
    )
    .unwrap();
    let mut bcfg1 = BinaryServerConfig::default();
    bcfg1.replicator = Some(repl1.handle());
    let srv1 =
        BinaryServer::start_with_config("127.0.0.1:0", svc1.client(), Arc::clone(&stop12), bcfg1)
            .unwrap();
    let ep1 = NetEndpoint::parse(&format!("localhost:{}", srv1.local_addr().port())).unwrap();

    let repl2 = FollowerReplicator::start_managed_endpoint(
        102,
        Some(ep0.clone()),
        Some(dir2.clone()),
        svc2.client(),
        Arc::clone(&stop12),
        None,
        None,
        None,
    )
    .unwrap();
    let mut bcfg2 = BinaryServerConfig::default();
    bcfg2.replicator = Some(repl2.handle());
    let srv2 =
        BinaryServer::start_with_config("127.0.0.1:0", svc2.client(), Arc::clone(&stop12), bcfg2)
            .unwrap();
    let ep2 = NetEndpoint::parse(&format!("localhost:{}", srv2.local_addr().port())).unwrap();

    // Cluster configured with DNS NetEndpoints (`localhost:<port>`)
    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::ha_endpoints(vec![
                ep0.clone(),
                ep1.clone(),
                ep2.clone(),
            ]))
            .unwrap(),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 8 },
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();

    // Commit initial state on Primary n0 (2-of-3 SyncQuorum commits cleanly)
    cluster.register_ledger(1, Currency::IDR).unwrap();
    let acct = |id: u128, ty: AccountType| CreateAccountInput {
        id,
        customer_id: 0,
        ledger_id: 1,
        product_id: 0,
        account_type: ty,
        flags: AccountFlags::NONE,
        overdraft_limit: None,
        min_balance: None,
        max_single_debit: None,
        code: 0,
        name: FixedStr::empty(),
    };
    cluster
        .create_account(&acct(1, AccountType::Asset))
        .unwrap();
    cluster
        .create_account(&acct(2, AccountType::Liability))
        .unwrap();
    cluster
        .submit_transfer(TransferInput {
            id: 1001,
            debit_account_id: 1,
            credit_account_id: 2,
            ledger_id: 1,
            amount: 50_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();

    let pre_lsn = svc0.client().metrics().unwrap().last_lsn;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl
        && (svc1.client().metrics().unwrap().last_lsn < pre_lsn
            || svc2.client().metrics().unwrap().last_lsn < pre_lsn)
    {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(svc1.client().metrics().unwrap().last_lsn, pre_lsn);
    assert_eq!(svc2.client().metrics().unwrap().last_lsn, pre_lsn);

    // Crash n0 cleanly (leaves meta.bin = Primary { term: 1 } on dir0, simulating Pod crash!)
    stop0.store(true, Ordering::SeqCst);
    repl0.stop();
    srv0.stop();
    svc0.shutdown(false).unwrap();

    // Failover promotes n1 (or n2) to Primary { term: 2 } and persists DNS leader.addr on survivor!
    let evs = cluster.check_all_shards_health();
    assert_eq!(evs.len(), 1);
    let new_primary_idx = evs[0].new_primary_idx;
    let new_term = evs[0].new_term;
    assert_eq!(new_term, 2);
    let (expected_leader_ep, survivor_dir, active_svc) = if new_primary_idx == 1 {
        (&ep1, &dir2, &svc1)
    } else {
        (&ep2, &dir1, &svc2)
    };
    assert_eq!(
        load_persisted_leader_endpoint(survivor_dir)
            .unwrap()
            .as_ref(),
        Some(expected_leader_ep),
        "FollowLeader must atomically persist DNS leader.addr on surviving follower"
    );

    // Writes CONTINUE with RPO=0 SyncQuorum (2-of-3 online) while n0 is dead!
    cluster
        .submit_transfer(TransferInput {
            id: 1002,
            debit_account_id: 1,
            credit_account_id: 2,
            ledger_id: 1,
            amount: 25_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        })
        .unwrap();
    let post_failover_lsn = active_svc.client().metrics().unwrap().last_lsn;
    assert!(post_failover_lsn > pre_lsn);

    // Restart n0 from dir0 on the SAME port (meta.bin still says Primary { term: 1 }, no --leader-addr!)
    let mut cfg0_reboot = EngineConfig::durable(&dir0);
    cfg0_reboot.sync_policy = SyncPolicy::None;
    let svc0_reboot =
        BankService::start(CoreBankEngine::open(cfg0_reboot).unwrap(), 256, 16).unwrap();
    assert!(svc0_reboot.client().metrics().unwrap().role_is_primary);
    assert_eq!(svc0_reboot.client().metrics().unwrap().term, 1);

    let stop0_reboot = Arc::new(AtomicBool::new(false));
    let repl0_reboot = FollowerReplicator::start_managed_endpoint(
        100,
        None,
        Some(dir0.clone()),
        svc0_reboot.client(),
        Arc::clone(&stop0_reboot),
        None,
        None,
        None,
    )
    .unwrap();
    let mut bcfg0_reboot = BinaryServerConfig::default();
    bcfg0_reboot.replicator = Some(repl0_reboot.handle());
    let srv0_reboot = BinaryServer::start_with_config(
        format!("127.0.0.1:{n0_port}"),
        svc0_reboot.client(),
        Arc::clone(&stop0_reboot),
        bcfg0_reboot,
    )
    .unwrap();

    // Health sweep MUST detect zombie Primary n0, fence it via FollowLeader(term=2, DNS ep),
    // persist dir0/leader.addr, and bring n0 back into full sync!
    let evs2 = cluster.check_all_shards_health();
    assert!(
        evs2.is_empty(),
        "active primary is healthy; should reconcile standby without failover"
    );

    let dl_rejoin = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl_rejoin {
        let m0 = svc0_reboot.client().metrics().unwrap();
        if !m0.role_is_primary && m0.term == new_term && m0.last_lsn == post_failover_lsn {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let m0_final = svc0_reboot.client().metrics().unwrap();
    let m_act_final = active_svc.client().metrics().unwrap();
    assert!(
        !m0_final.role_is_primary,
        "zombie Primary n0 must be demoted to Follower"
    );
    assert_eq!(m0_final.term, new_term);
    assert_eq!(m0_final.last_lsn, post_failover_lsn);
    assert_eq!(m0_final.head_hash, m_act_final.head_hash);
    assert_eq!(
        load_persisted_leader_endpoint(&dir0).unwrap().as_ref(),
        Some(expected_leader_ep),
        "reconciled old Primary must persist DNS leader.addr for future restarts"
    );

    // Verify ReplicatorHandle::set_leader_addr ignores invalid 0.0.0.0 without clobbering active leader
    let h0 = repl0_reboot.handle();
    h0.set_leader_addr("0.0.0.0:7000".parse().unwrap());
    assert_eq!(
        h0.leader_endpoint().as_ref(),
        Some(expected_leader_ep),
        "invalid 0.0.0.0:7000 must not clobber active leader endpoint"
    );

    // Verify stale on-disk `leader.addr` is ALWAYS overwritten when `initial_leader == new_leader`
    // (3-node failover rotation: RAM starts with `ep0` while disk still has stale `ep2`!)
    let stale_dir = tmp_dir("rejoin_stale_leader_addr");
    persist_leader_endpoint(&stale_dir, &ep2).unwrap();
    assert_eq!(
        load_persisted_leader_endpoint(&stale_dir).unwrap().as_ref(),
        Some(&ep2)
    );
    let stale_stop = Arc::new(AtomicBool::new(false));
    let stale_repl = FollowerReplicator::start_managed_endpoint(
        199,
        Some(ep0.clone()),
        Some(stale_dir.clone()),
        svc0_reboot.client(),
        stale_stop,
        None,
        None,
        None,
    )
    .unwrap();
    stale_repl.set_leader_endpoint(ep0.clone()).unwrap();
    assert_eq!(
        load_persisted_leader_endpoint(&stale_dir).unwrap().as_ref(),
        Some(&ep0),
        "set_leader_endpoint must overwrite stale on-disk leader.addr even when RAM initial_leader matches"
    );
    // Term-fenced FollowLeader guard:
    // (a) valid current term succeeds on Follower and updates leader.addr
    // (b) stale term < cur_term returns FencedTerm without clobbering RAM or disk
    // (c) Primary role returns FencedTerm without clobbering RAM or disk
    let stale_h = stale_repl.handle();
    let cur_term = svc0_reboot.client().metrics().unwrap().term;
    stale_h
        .set_leader_endpoint_for_term(cur_term, ep1.clone(), &svc0_reboot.client())
        .unwrap();
    assert_eq!(
        load_persisted_leader_endpoint(&stale_dir).unwrap().as_ref(),
        Some(&ep1)
    );
    assert_eq!(
        stale_h
            .set_leader_endpoint_for_term(cur_term - 1, ep2.clone(), &svc0_reboot.client())
            .unwrap_err()
            .code,
        ErrorCode::FencedTerm,
        "stale term must fence FollowLeader endpoint update"
    );
    assert_eq!(
        stale_h
            .set_leader_endpoint_for_term(cur_term, ep2.clone(), &active_svc.client())
            .unwrap_err()
            .code,
        ErrorCode::FencedTerm,
        "Primary role must fence FollowLeader endpoint update"
    );
    assert_eq!(stale_h.leader_endpoint().as_ref(), Some(&ep1));
    assert_eq!(
        load_persisted_leader_endpoint(&stale_dir).unwrap().as_ref(),
        Some(&ep1),
        "fenced FollowLeader must NOT overwrite leader.addr"
    );
    stale_repl.stop();
    let _ = fs::remove_dir_all(&stale_dir);

    // Split-brain adoption while old Primary is STILL reachable:
    // Externally promote `n0` to Primary at `term = new_term + 1` while `active_svc` is still
    // healthy at `new_term` -> `check_all_shards_health()` MUST adopt `n0` and fence `active_svc`!
    let split_term = new_term + 1;
    svc0_reboot.client().promote_to_primary(split_term).unwrap();
    let split_evs = cluster.check_all_shards_health();
    assert_eq!(
        split_evs.len(),
        1,
        "check_all_shards_health must adopt strictly higher-term Primary even while old Primary is reachable"
    );
    assert_eq!(split_evs[0].new_primary_idx, 0);
    assert_eq!(split_evs[0].new_term, split_term);
    assert!(
        !active_svc.client().metrics().unwrap().role_is_primary,
        "superseded Primary must be demoted to Follower upon higher-term adoption"
    );
    assert_eq!(active_svc.client().metrics().unwrap().term, split_term);

    // Verify ReplicationHub::mark_wal_poisoned immediately fails streaming & quorum waits
    let poison_hub = ReplicationHub::new(None, 1, 5);
    poison_hub.mark_wal_poisoned();
    assert_eq!(
        poison_hub
            .fetch_frames_blocking(1, 0, 0, 16, 4096, Duration::from_millis(20))
            .unwrap_err()
            .code,
        ErrorCode::StorageIo
    );
    assert_eq!(
        poison_hub
            .wait_for_quorum(5, 1, Duration::from_millis(20))
            .unwrap_err()
            .code,
        ErrorCode::StorageIo
    );

    stop0_reboot.store(true, Ordering::SeqCst);
    stop12.store(true, Ordering::SeqCst);
    repl0_reboot.stop();
    repl1.stop();
    repl2.stop();
    srv0_reboot.stop();
    srv1.stop();
    srv2.stop();
    svc0_reboot.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    svc2.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir0);
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&coord_dir);
}
