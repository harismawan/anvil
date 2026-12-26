//! Anvil Core Banking Performance, Beyond-RAM Tiered Storage,
//! Leader-Follower SyncQuorum (RPO=0), and Multi-Shard Scale-Out Benchmark Suite.

use anvil::storage::wal::{GENESIS_HASH, Wal};
use anvil::{
    AccountFlags, AccountType, BankService, BinaryClient, BinaryServer, CoreBankEngine,
    CreateAccountInput, Currency, EngineConfig, FixedStr, FollowerReplicator, NodeRole,
    ReplicationPolicy, ShardEndpoint, ShardStrategy, ShardedCluster, SyncPolicy, TransferFlags,
    TransferInput, transfer_code,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let pgo_mode = std::env::args().skip(1).any(|a| a == "--pgo");
    println!("=========================================================================");
    println!(
        "  ANVIL CORE BANKING — PERFORMANCE, TIERED STORAGE & CLUSTER BENCHMARK{}",
        if pgo_mode { " (PGO)" } else { "" }
    );
    println!("=========================================================================\n");

    if pgo_mode {
        // Compact representative workload exercising every hot path (engine, WAL,
        // Binary TCP group-commit, Cold SSTable spill/compaction, SyncQuorum HA, 4-shard 2PC)
        // for fast LLVM Profile-Guided Optimization training.
        bench_in_memory_batches(40_000, 1_000);
        bench_in_memory_single_latency(15_000);
        bench_durable_wal_batches(20_000, 1_000, SyncPolicy::Fdatasync);
        bench_tcp_group_commit(4, 150, 15, SyncPolicy::Fdatasync);
        bench_beyond_ram_tiered_cold_storage(30_000, 4_000);
        bench_replicated_sync_quorum_ha(6_000, 200);
        bench_horizontal_sharding_scale_out(4, 6_000, 200);
    } else {
        bench_in_memory_batches(100_000, 1_000);
        bench_in_memory_single_latency(50_000);
        bench_durable_wal_batches(50_000, 1_000, SyncPolicy::Fdatasync);
        bench_tcp_group_commit(8, 250, 20, SyncPolicy::Fdatasync);
        bench_beyond_ram_tiered_cold_storage(40_000, 5_000);
        bench_replicated_sync_quorum_ha(20_000, 200);
        bench_horizontal_sharding_scale_out(4, 20_000, 200);
    }
}

fn seed_accounts(engine: &mut CoreBankEngine, num_accounts: usize) {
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

    let mut fund_batch = Vec::with_capacity(num_accounts);
    for i in 0..num_accounts {
        let acct_id = (i + 100) as u128;
        engine
            .create_account(CreateAccountInput {
                id: acct_id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc("CUST"),
            })
            .unwrap();
        fund_batch.push(TransferInput {
            id: (i + 1) as u128,
            debit_account_id: 1,
            credit_account_id: acct_id,
            ledger_id: 1,
            amount: 1_000_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        });
    }
    engine.submit_transfers(&fund_batch).unwrap();
}

fn bench_in_memory_batches(total_transfers: usize, batch_size: usize) {
    let mut cfg = EngineConfig::in_memory();
    cfg.initial_account_capacity = 2_048;
    cfg.initial_transfer_capacity = total_transfers + 2_048;
    let mut engine = CoreBankEngine::open(cfg).unwrap();
    let num_accts = 1_000;
    seed_accounts(&mut engine, num_accts);

    let batches = total_transfers / batch_size;
    let mut next_id = 1_000_000u128;
    let mut batch = Vec::with_capacity(batch_size);

    let start = Instant::now();
    for b in 0..batches {
        batch.clear();
        for j in 0..batch_size {
            let src = ((b * batch_size + j) % num_accts + 100) as u128;
            let dst = ((b * batch_size + j + 1) % num_accts + 100) as u128;
            batch.push(TransferInput {
                id: next_id,
                debit_account_id: src,
                credit_account_id: dst,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            });
            next_id += 1;
        }
        let outcomes = engine.submit_transfers(&batch).unwrap();
        debug_assert!(outcomes.iter().all(|o| o.is_ok()));
    }
    let elapsed = start.elapsed();
    let tps = (total_transfers as f64) / elapsed.as_secs_f64();

    let integrity = engine.verify_integrity().unwrap();
    assert!(integrity.ok);

    println!("[1] In-Memory Batch Engine (batch={batch_size}, total={total_transfers}):");
    println!("    Elapsed:    {:.2} ms", elapsed.as_secs_f64() * 1000.0);
    println!("    Throughput: {:.0} transfers/sec", tps);
    println!(
        "    Integrity:  OK (trial_balance={} journal_reconciled={} transfers={})\n",
        integrity.trial_balance.all_balanced,
        integrity.journal_reconciled,
        integrity.total_transfers_checked
    );
}

fn bench_in_memory_single_latency(total_transfers: usize) {
    let mut cfg = EngineConfig::in_memory();
    cfg.initial_transfer_capacity = total_transfers + 2_048;
    let mut engine = CoreBankEngine::open(cfg).unwrap();
    let num_accts = 1_000;
    seed_accounts(&mut engine, num_accts);

    let mut latencies_ns = Vec::with_capacity(total_transfers);
    let start = Instant::now();
    for i in 0..total_transfers {
        let src = (i % num_accts + 100) as u128;
        let dst = ((i + 7) % num_accts + 100) as u128;
        let inp = TransferInput {
            id: 5_000_000 + i as u128,
            debit_account_id: src,
            credit_account_id: dst,
            ledger_id: 1,
            amount: 50,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        };
        let t0 = Instant::now();
        let res = engine.submit_transfers(&[inp]).unwrap();
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
        debug_assert!(res[0].is_ok());
    }
    let elapsed = start.elapsed();
    latencies_ns.sort_unstable();

    println!("[2] In-Memory Single-Transfer Latency (total={total_transfers}):");
    println!(
        "    Throughput: {:.0} transfers/sec",
        (total_transfers as f64) / elapsed.as_secs_f64()
    );
    println!(
        "    Latency:    p50={}ns  p95={}ns  p99={}ns  p99.9={}ns\n",
        percentile(&latencies_ns, 50.0),
        percentile(&latencies_ns, 95.0),
        percentile(&latencies_ns, 99.0),
        percentile(&latencies_ns, 99.9)
    );
}

fn bench_durable_wal_batches(total_transfers: usize, batch_size: usize, sync: SyncPolicy) {
    let dir = temp_bench_dir("wal_batch");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = sync;
    cfg.initial_transfer_capacity = total_transfers + 2_048;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    let num_accts = 1_000;
    seed_accounts(&mut engine, num_accts);

    let batches = total_transfers / batch_size;
    let mut next_id = 10_000_000u128;
    let mut batch = Vec::with_capacity(batch_size);

    let start = Instant::now();
    for b in 0..batches {
        batch.clear();
        for j in 0..batch_size {
            let src = ((b * batch_size + j) % num_accts + 100) as u128;
            let dst = ((b * batch_size + j + 3) % num_accts + 100) as u128;
            batch.push(TransferInput {
                id: next_id,
                debit_account_id: src,
                credit_account_id: dst,
                ledger_id: 1,
                amount: 250,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            });
            next_id += 1;
        }
        let outcomes = engine.submit_transfers(&batch).unwrap();
        debug_assert!(outcomes.iter().all(|o| o.is_ok()));
    }
    let elapsed = start.elapsed();
    let expected_lsn = engine.metrics().last_lsn;
    let expected_hash = engine.metrics().head_hash;
    drop(engine);

    let rec_start = Instant::now();
    let recovered = CoreBankEngine::open(cfg).unwrap();
    let rec_elapsed = rec_start.elapsed();
    assert!(recovered.verify_integrity().unwrap().ok);
    assert_eq!(recovered.metrics().last_lsn, expected_lsn);
    assert_eq!(recovered.metrics().head_hash, expected_hash);
    drop(recovered);

    let audit = Wal::verify_directory(&dir, 0, GENESIS_HASH).unwrap();
    assert_eq!(audit.last_lsn, expected_lsn);

    println!(
        "[3] Durable WAL Batch Engine (sync={sync:?}, batch={batch_size}, total={total_transfers}):"
    );
    println!(
        "    Elapsed:    {:.2} ms ({batches} fsynced CRC32C+SHA256 batches)",
        elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "    Throughput: {:.0} durable transfers/sec",
        (total_transfers as f64) / elapsed.as_secs_f64()
    );
    println!(
        "    Recovery:   {:.2} ms (verified {} WAL records, unbroken SHA-256 chain)\n",
        rec_elapsed.as_secs_f64() * 1000.0,
        audit.records_verified
    );
    let _ = fs::remove_dir_all(&dir);
}

fn bench_tcp_group_commit(
    workers: usize,
    batches_per_worker: usize,
    batch_size: usize,
    sync: SyncPolicy,
) {
    let dir = temp_bench_dir("tcp_group");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = sync;
    let mut engine = CoreBankEngine::open(cfg).unwrap();
    let num_accts = 1_000;
    seed_accounts(&mut engine, num_accts);

    let service = BankService::start(engine, 16_384, 256).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let server =
        BinaryServer::start("127.0.0.1:0", service.client(), Arc::clone(&shutdown)).unwrap();
    let addr = server.local_addr();

    let total_transfers = workers * batches_per_worker * batch_size;
    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);

    for w in 0..workers {
        handles.push(thread::spawn(move || {
            let mut client = BinaryClient::connect(addr).unwrap();
            let mut lats = Vec::with_capacity(batches_per_worker);
            let base_id = ((w + 1) as u128) * 1_000_000_000;
            let mut batch = Vec::with_capacity(batch_size);

            for b in 0..batches_per_worker {
                batch.clear();
                for j in 0..batch_size {
                    let seq = b * batch_size + j;
                    let src = ((w * 97 + seq) % num_accts + 100) as u128;
                    let dst = ((w * 97 + seq + 11) % num_accts + 100) as u128;
                    batch.push(TransferInput {
                        id: base_id + seq as u128,
                        debit_account_id: src,
                        credit_account_id: dst,
                        ledger_id: 1,
                        amount: 10,
                        pending_id: 0,
                        timeout_secs: 0,
                        code: transfer_code::INTERNAL_TRANSFER,
                        flags: TransferFlags::NONE,
                        memo: FixedStr::empty(),
                    });
                }
                let t0 = Instant::now();
                let res = client.submit_transfers(&batch).unwrap();
                lats.push(t0.elapsed().as_micros() as u64);
                assert!(res.iter().all(|o| o.is_ok()));
            }
            lats
        }));
    }

    let mut all_lats_us = Vec::with_capacity(workers * batches_per_worker);
    for h in handles {
        all_lats_us.extend(h.join().unwrap());
    }
    let elapsed = start.elapsed();
    all_lats_us.sort_unstable();

    let metrics = service.client().metrics().unwrap();
    let integrity = service.client().verify_integrity().unwrap();
    assert!(integrity.ok);

    server.stop();
    service.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);

    println!(
        "[4] End-to-End Binary TCP Group-Commit ({workers} workers, sync={sync:?}, total={total_transfers}):"
    );
    println!(
        "    Throughput:   {:.0} durable networked transfers/sec",
        (total_transfers as f64) / elapsed.as_secs_f64()
    );
    println!(
        "    Batch Lat:    p50={}us  p95={}us  p99={}us",
        percentile(&all_lats_us, 50.0),
        percentile(&all_lats_us, 95.0),
        percentile(&all_lats_us, 99.0)
    );
    println!(
        "    GroupCommit:  {} WAL flushes, {} client batches merged\n",
        metrics.wal_batches_committed, metrics.group_commits_merged
    );
}

fn bench_beyond_ram_tiered_cold_storage(total_transfers: usize, max_hot: usize) {
    let dir = temp_bench_dir("tiered_cold");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::Fdatasync;
    cfg.max_hot_transfers = max_hot;
    cfg.auto_compact_cold_tables = 4;

    let mut engine = CoreBankEngine::open(cfg.clone()).unwrap();
    let num_accts = 500;
    seed_accounts(&mut engine, num_accts);

    let batch_size = 1_000;
    let batches = total_transfers / batch_size;
    let mut next_id = 50_000_000u128;
    let mut batch = Vec::with_capacity(batch_size);

    let start = Instant::now();
    for b in 0..batches {
        batch.clear();
        for j in 0..batch_size {
            let src = ((b * batch_size + j) % num_accts + 100) as u128;
            let dst = ((b * batch_size + j + 1) % num_accts + 100) as u128;
            batch.push(TransferInput {
                id: next_id,
                debit_account_id: src,
                credit_account_id: dst,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            });
            next_id += 1;
        }
        let outcomes = engine.submit_transfers(&batch).unwrap();
        assert!(outcomes.iter().all(|o| o.is_ok()));
    }
    let elapsed = start.elapsed();

    // Measure single-pread Cold SSTable point lookup latency on an archived transfer
    let mut cold_lats_ns = Vec::with_capacity(500);
    for k in 0..500u128 {
        let tid = 50_000_000 + k * 50;
        let t0 = Instant::now();
        let found = engine.lookup_transfer(tid).unwrap();
        cold_lats_ns.push(t0.elapsed().as_nanos() as u64);
        assert!(found.is_some());
    }
    cold_lats_ns.sort_unstable();

    let m = engine.metrics();
    let integrity = engine.verify_integrity().unwrap();
    assert!(integrity.ok);

    // Verify cold restart loads Snapshot + Cold SSTables cleanly
    drop(engine);
    let rec_start = Instant::now();
    let reopened = CoreBankEngine::open(cfg).unwrap();
    let rec_ms = rec_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reopened.metrics().transfer_count, m.transfer_count);
    assert!(reopened.verify_integrity().unwrap().ok);
    drop(reopened);

    let est_full_ram_bytes =
        m.cold_transfer_count * (std::mem::size_of::<anvil::Transfer>() as u64);
    let compression_ratio = (est_full_ram_bytes as f64) / (m.cold_index_memory_bytes.max(1) as f64);

    println!(
        "[5] Beyond-RAM Tiered Cold SSTable Engine (max_hot={max_hot}, total={total_transfers}):"
    );
    println!(
        "    Throughput:   {:.0} durable transfers/sec (incl. automatic hot->cold spills + compaction)",
        (total_transfers as f64) / elapsed.as_secs_f64()
    );
    println!(
        "    Tier Split:   hot_in_ram={}  cold_on_disk={}  sstables={}",
        m.hot_transfer_count, m.cold_transfer_count, m.cold_table_count
    );
    println!(
        "    RAM Savings:  cold index RAM = {} KB vs ~{} KB full RAM ({:.1}x memory reduction!)",
        m.cold_index_memory_bytes / 1024,
        est_full_ram_bytes / 1024,
        compression_ratio
    );
    println!(
        "    Cold Lookup:  p50={}us  p99={}us (Bloom + single pread)",
        percentile(&cold_lats_ns, 50.0) / 1_000,
        percentile(&cold_lats_ns, 99.0) / 1_000
    );
    println!(
        "    Recovery:     {:.2} ms (verified hot+cold reconciliation across {} transfers)\n",
        rec_ms, integrity.total_transfers_checked
    );
    let _ = fs::remove_dir_all(&dir);
}

fn bench_replicated_sync_quorum_ha(total_transfers: usize, batch_size: usize) {
    let dir_p = temp_bench_dir("ha_primary");
    let dir_f1 = temp_bench_dir("ha_follower1");
    let dir_f2 = temp_bench_dir("ha_follower2");

    let mut cfg_p = EngineConfig::durable(&dir_p);
    cfg_p.sync_policy = SyncPolicy::Fdatasync;
    cfg_p.role = NodeRole::Primary { term: 1 };
    cfg_p.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1, // 2-of-3 Quorum (RPO = 0!)
        quorum_timeout: Duration::from_secs(5),
    };

    let mut cfg_f1 = EngineConfig::durable(&dir_f1);
    cfg_f1.sync_policy = SyncPolicy::Fdatasync;
    cfg_f1.role = NodeRole::Follower { term: 1 };

    let mut cfg_f2 = EngineConfig::durable(&dir_f2);
    cfg_f2.sync_policy = SyncPolicy::Fdatasync;
    cfg_f2.role = NodeRole::Follower { term: 1 };

    let p_svc = BankService::start(CoreBankEngine::open(cfg_p).unwrap(), 4096, 64).unwrap();
    let f1_svc = BankService::start(CoreBankEngine::open(cfg_f1).unwrap(), 4096, 64).unwrap();
    let f2_svc = BankService::start(CoreBankEngine::open(cfg_f2).unwrap(), 4096, 64).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let p_bin = BinaryServer::start("127.0.0.1:0", p_svc.client(), Arc::clone(&stop)).unwrap();
    let leader_addr = p_bin.local_addr();

    let r1 =
        FollowerReplicator::start(101, leader_addr, f1_svc.client(), Arc::clone(&stop)).unwrap();
    let r2 =
        FollowerReplicator::start(102, leader_addr, f2_svc.client(), Arc::clone(&stop)).unwrap();

    // Seed accounts through Primary (automatically replicated to quorum!)
    let cli = p_svc.client();
    cli.register_ledger(1, Currency::IDR).unwrap();
    cli.create_account(CreateAccountInput {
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
    let num_accts = 100usize;
    let mut seeds = Vec::with_capacity(num_accts);
    for i in 0..num_accts {
        let aid = (100 + i) as u128;
        cli.create_account(CreateAccountInput {
            id: aid,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("HA"),
        })
        .unwrap();
        seeds.push(TransferInput {
            id: (i + 1) as u128,
            debit_account_id: 1,
            credit_account_id: aid,
            ledger_id: 1,
            amount: 10_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        });
    }
    cli.submit_transfers(seeds).unwrap();

    let batches = total_transfers / batch_size;
    let mut lats_us = Vec::with_capacity(batches);
    let start = Instant::now();
    for b in 0..batches {
        let mut batch = Vec::with_capacity(batch_size);
        for j in 0..batch_size {
            let seq = b * batch_size + j;
            batch.push(TransferInput {
                id: 1_000_000 + seq as u128,
                debit_account_id: (100 + seq % num_accts) as u128,
                credit_account_id: (100 + (seq + 1) % num_accts) as u128,
                ledger_id: 1,
                amount: 10,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            });
        }
        let t0 = Instant::now();
        let res = cli.submit_transfers(batch).unwrap();
        lats_us.push(t0.elapsed().as_micros() as u64);
        assert!(res.iter().all(|o| o.is_ok()));
    }
    let elapsed = start.elapsed();
    lats_us.sort_unstable();

    let pm = cli.metrics().unwrap();
    // Wait briefly so both followers catch up completely for parity check
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if f1_svc.client().metrics().unwrap().last_lsn == pm.last_lsn
            && f2_svc.client().metrics().unwrap().last_lsn == pm.last_lsn
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(f1_svc.client().metrics().unwrap().head_hash, pm.head_hash);
    assert_eq!(f2_svc.client().metrics().unwrap().head_hash, pm.head_hash);

    r1.stop();
    r2.stop();
    p_bin.stop();
    p_svc.shutdown(false).unwrap();
    f1_svc.shutdown(false).unwrap();
    f2_svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_p);
    let _ = fs::remove_dir_all(&dir_f1);
    let _ = fs::remove_dir_all(&dir_f2);

    println!(
        "[6] 3-Node HA SyncQuorum Replication (RPO=0, Primary+2 Followers, fdatasync, total={total_transfers}):"
    );
    println!(
        "    Throughput:   {:.0} RPO=0 quorum-replicated transfers/sec",
        (total_transfers as f64) / elapsed.as_secs_f64()
    );
    println!(
        "    Quorum Lat:   p50={}us  p95={}us  p99={}us (full Primary+Follower fsync + SHA-256 chain parity)\n",
        percentile(&lats_us, 50.0),
        percentile(&lats_us, 95.0),
        percentile(&lats_us, 99.0)
    );
}

fn bench_horizontal_sharding_scale_out(
    num_shards: usize,
    intra_per_shard: usize,
    cross_shard_2pc_txs: usize,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let mut dirs = Vec::new();
    let mut services = Vec::new();
    let mut servers = Vec::new();
    let mut addrs = Vec::new();

    for s in 0..num_shards {
        let dir = temp_bench_dir(&format!("shard_{s}"));
        let mut cfg = EngineConfig::durable(&dir);
        cfg.sync_policy = SyncPolicy::Fdatasync;
        let svc = BankService::start(CoreBankEngine::open(cfg).unwrap(), 8_192, 128).unwrap();
        let srv = BinaryServer::start("127.0.0.1:0", svc.client(), Arc::clone(&stop)).unwrap();
        addrs.push(srv.local_addr());
        dirs.push(dir);
        services.push(svc);
        servers.push(srv);
    }

    let coord_dir = temp_bench_dir("shard_coord");
    let endpoints: Vec<ShardEndpoint> = addrs.iter().copied().map(ShardEndpoint::remote).collect();
    let cluster = ShardedCluster::new(
        endpoints,
        ShardStrategy::Modulo,
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // Seed 100 accounts + local Vault GL per shard
    for s in 0..num_shards {
        let vault_id = 900_000 + s as u128;
        cluster
            .create_account_on_shard(
                s,
                &CreateAccountInput {
                    id: vault_id,
                    customer_id: 0,
                    ledger_id: 1,
                    product_id: 0,
                    account_type: AccountType::Asset,
                    flags: AccountFlags::IS_SYSTEM_GL,
                    overdraft_limit: None,
                    min_balance: None,
                    max_single_debit: None,
                    code: 1001,
                    name: FixedStr::from_str_trunc("SHARD_VAULT"),
                },
            )
            .unwrap();
        let mut seed_batch = Vec::with_capacity(100);
        for k in 0..100usize {
            let aid = ((k + 1) * num_shards + s) as u128; // Guaranteed Modulo -> shard `s`
            cluster
                .create_account(&CreateAccountInput {
                    id: aid,
                    customer_id: 0,
                    ledger_id: 1,
                    product_id: 0,
                    account_type: AccountType::Liability,
                    flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                    overdraft_limit: None,
                    min_balance: None,
                    max_single_debit: None,
                    code: 2001,
                    name: FixedStr::from_str_trunc("SHARD_CUST"),
                })
                .unwrap();
            seed_batch.push(TransferInput {
                id: ((s + 1) as u128) * 10_000 + k as u128 + 1,
                debit_account_id: vault_id,
                credit_account_id: aid,
                ledger_id: 1,
                amount: 100_000_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            });
        }
        cluster.shard(s).submit_transfers(&seed_batch).unwrap();
    }

    // 1. Parallel intra-shard throughput across all 4 shards simultaneously over Binary TCP
    let batch_size = 500;
    let batches = intra_per_shard / batch_size;
    let start_intra = Instant::now();
    let mut handles = Vec::with_capacity(num_shards);
    for (s, &addr) in addrs.iter().enumerate() {
        handles.push(thread::spawn(move || {
            let mut client = BinaryClient::connect(addr).unwrap();
            let base = ((s + 1) as u128) * 100_000_000;
            let mut batch = Vec::with_capacity(batch_size);
            for b in 0..batches {
                batch.clear();
                for j in 0..batch_size {
                    let seq = b * batch_size + j;
                    let src = (((seq % 100) + 1) * num_shards + s) as u128;
                    let dst = ((((seq + 1) % 100) + 1) * num_shards + s) as u128;
                    batch.push(TransferInput {
                        id: base + seq as u128,
                        debit_account_id: src,
                        credit_account_id: dst,
                        ledger_id: 1,
                        amount: 10,
                        pending_id: 0,
                        timeout_secs: 0,
                        code: transfer_code::INTERNAL_TRANSFER,
                        flags: TransferFlags::NONE,
                        memo: FixedStr::empty(),
                    });
                }
                let res = client.submit_transfers(&batch).unwrap();
                assert!(res.iter().all(|o| o.is_ok()));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let intra_elapsed = start_intra.elapsed();
    let total_intra = num_shards * intra_per_shard;

    // 2. Concurrent Cross-Shard ACID 2PC transfers (8 parallel callers across 4 shards!)
    let cluster = Arc::new(cluster);
    let x_workers = 8usize;
    let per_worker = cross_shard_2pc_txs / x_workers;
    let total_x = x_workers * per_worker;
    let start_x = Instant::now();
    let mut x_handles = Vec::with_capacity(x_workers);
    for w in 0..x_workers {
        let cl = Arc::clone(&cluster);
        x_handles.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(per_worker);
            for k in 0..per_worker {
                let seq = w * per_worker + k;
                let s1 = seq % num_shards;
                let s2 = (seq + 1) % num_shards;
                let src = (((seq % 50) + 1) * num_shards + s1) as u128;
                let dst = (((seq % 50) + 1) * num_shards + s2) as u128;
                let t0 = Instant::now();
                let res = cl
                    .submit_transfer(TransferInput {
                        id: 999_000_000 + seq as u128,
                        debit_account_id: src,
                        credit_account_id: dst,
                        ledger_id: 1,
                        amount: 500,
                        pending_id: 0,
                        timeout_secs: 0,
                        code: transfer_code::INTERNAL_TRANSFER,
                        flags: TransferFlags::NONE,
                        memo: FixedStr::from_str_trunc("2PC Cross-Shard"),
                    })
                    .unwrap();
                lats.push(t0.elapsed().as_micros() as u64);
                assert!(res.is_committed());
            }
            lats
        }));
    }
    let mut xshard_lats_us = Vec::with_capacity(total_x);
    for h in x_handles {
        xshard_lats_us.extend(h.join().unwrap());
    }
    let x_elapsed = start_x.elapsed();
    xshard_lats_us.sort_unstable();

    let ctb = cluster.consolidated_trial_balance().unwrap();
    assert!(ctb.all_globally_balanced);
    assert_eq!(ctb.ledgers[0].transit_gl_posted_net, 0);
    assert_eq!(ctb.ledgers[0].transit_gl_pending_net, 0);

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

    println!(
        "[7] Horizontal {num_shards}-Shard Scale-Out + Cross-Shard ACID 2PC (Binary TCP, fdatasync):"
    );
    println!(
        "    Intra-Shard:  {:.0} aggregate durable TPS across {num_shards} shards ({total_intra} txs in {:.2} ms)",
        (total_intra as f64) / intra_elapsed.as_secs_f64(),
        intra_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "    Cross-Shard:  {:.0} ACID 2PC txs/sec ({x_workers} workers, p50={}us  p99={}us, Presumed-Abort 2PC)",
        (total_x as f64) / x_elapsed.as_secs_f64(),
        percentile(&xshard_lats_us, 50.0),
        percentile(&xshard_lats_us, 99.0)
    );
    println!(
        "    Global Audit: OK (all_shards_balanced={} ∑TransitGL_posted={} ∑TransitGL_pending={})\n",
        ctb.all_globally_balanced,
        ctb.ledgers[0].transit_gl_posted_net,
        ctb.ledgers[0].transit_gl_pending_net
    );
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * (pct / 100.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn temp_bench_dir(tag: &str) -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_bench_{tag}_{ts}"));
    let _ = fs::remove_dir_all(&p);
    p
}
