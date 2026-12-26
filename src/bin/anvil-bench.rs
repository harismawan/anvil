//! Anvil Core Banking Performance, Beyond-RAM Tiered Storage,
//! Leader-Follower SyncQuorum (RPO=0), and Multi-Shard Scale-Out Benchmark Suite.

use anvil::storage::wal::{GENESIS_HASH, Wal};
use anvil::{
    AccountFlags, AccountType, AuthConfig, BankService, BinaryClient, BinaryServer,
    BinaryServerConfig, CdcSink, CdcWorker, CoreBankEngine, CreateAccountInput, Currency,
    EngineConfig, FixedStr, FollowerReplicator, NetEndpoint, NodeRole, PgConfig, PgConnection,
    PostgresSink, RemoteShardConfig, ReplicationPolicy, RetentionMode, RouterServer,
    RouterServerConfig, ShardEndpoint, ShardStrategy, ShardedCluster, SyncPolicy, TransferFlags,
    TransferInput, reconcile_anvil_with_postgres, transfer_code,
};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let mut pgo_mode = false;
    let mut pg_dsn: Option<String> = None;
    let mut pg_reset = false;
    let mut pg_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pgo" => pgo_mode = true,
            "--pg-dsn" => {
                pg_dsn = Some(args.next().unwrap_or_else(|| {
                    eprintln!("ERROR: --pg-dsn requires a PostgreSQL DSN value");
                    std::process::exit(2);
                }));
            }
            "--pg-dsn-file" => {
                let path = args.next().unwrap_or_else(|| {
                    eprintln!("ERROR: --pg-dsn-file requires a file path");
                    std::process::exit(2);
                });
                let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
                    eprintln!("ERROR: failed to read --pg-dsn-file '{path}': {e}");
                    std::process::exit(2);
                });
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    eprintln!("ERROR: --pg-dsn-file '{path}' is empty");
                    std::process::exit(2);
                }
                pg_dsn = Some(trimmed);
            }
            "--pg-bench" => {
                let env_dsn = std::env::var("ANVIL_PG_DSN").unwrap_or_else(|_| {
                    eprintln!("ERROR: --pg-bench requires ANVIL_PG_DSN environment variable");
                    std::process::exit(2);
                });
                pg_dsn = Some(env_dsn);
            }
            "--pg-reset" => pg_reset = true,
            "--pg-only" => pg_only = true,
            "-h" | "--help" => {
                println!(
                    "Usage: anvil-bench [--pgo] [--pg-dsn <DSN> | --pg-dsn-file <PATH> | --pg-bench] [--pg-reset] [--pg-only]"
                );
                println!(
                    "  --pgo                  Compact profile-guided optimization training workload"
                );
                println!(
                    "  --pg-dsn <DSN>         Enable [9] live PostgreSQL Hybrid CDC + Router RYOW benchmark"
                );
                println!(
                    "  --pg-dsn-file <PATH>   Read PostgreSQL DSN from file (avoids argv exposure)"
                );
                println!("  --pg-bench             Read PostgreSQL DSN from ANVIL_PG_DSN env var");
                println!(
                    "  --pg-reset             Truncate existing Anvil CDC tables before [9] benchmark"
                );
                println!(
                    "  --pg-only              Run ONLY [9] PostgreSQL Hybrid CDC + Router RYOW benchmark"
                );
                return;
            }
            other => {
                eprintln!("ERROR: unknown flag '{other}' (use --help)");
                std::process::exit(2);
            }
        }
    }

    if pg_only && pg_dsn.is_none() {
        if let Ok(env_dsn) = std::env::var("ANVIL_PG_DSN")
            && !env_dsn.trim().is_empty()
        {
            pg_dsn = Some(env_dsn);
        } else {
            eprintln!("ERROR: --pg-only requires --pg-dsn, --pg-dsn-file, or ANVIL_PG_DSN");
            std::process::exit(2);
        }
    }

    let pg_cfg = pg_dsn.as_deref().map(|dsn| {
        PgConfig::parse_dsn(dsn).unwrap_or_else(|e| {
            eprintln!("ERROR: invalid PostgreSQL DSN: {e}");
            std::process::exit(2);
        })
    });

    println!("=========================================================================");
    println!(
        "  ANVIL CORE BANKING — PERFORMANCE, TIERED STORAGE & CLUSTER BENCHMARK{}",
        if pgo_mode {
            " (PGO)"
        } else if pg_only {
            " (PG HYBRID CDC)"
        } else {
            ""
        }
    );
    println!("=========================================================================\n");

    if !pg_only {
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
            bench_http_router_gateway(4, 25, 20, 40, 80);
        } else {
            bench_in_memory_batches(100_000, 1_000);
            bench_in_memory_single_latency(50_000);
            bench_durable_wal_batches(50_000, 1_000, SyncPolicy::Fdatasync);
            bench_tcp_group_commit(8, 250, 20, SyncPolicy::Fdatasync);
            bench_beyond_ram_tiered_cold_storage(40_000, 5_000);
            bench_replicated_sync_quorum_ha(20_000, 200);
            bench_horizontal_sharding_scale_out(4, 20_000, 200);
            bench_http_router_gateway(8, 50, 50, 120, 400);
        }
    }

    if let Some(cfg) = pg_cfg {
        bench_pg_hybrid_cdc_and_router_ryow(cfg, pg_reset, 2_000, 8, 50);
    } else if !pgo_mode {
        println!(
            "[9] Live PostgreSQL Hybrid CDC + Router RYOW Benchmark: skipped (pass --pg-dsn <DSN> --pg-reset or --pg-only)\n"
        );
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

    // Measure single-pread Cold SSTable point lookup throughput & latency on archived transfers
    let mut cold_lats_ns = Vec::with_capacity(500);
    let cold_lookup_start = Instant::now();
    for k in 0..500u128 {
        let tid = 50_000_000 + k * 50;
        let t0 = Instant::now();
        let found = engine.lookup_transfer(tid).unwrap();
        cold_lats_ns.push(t0.elapsed().as_nanos() as u64);
        assert!(found.is_some());
    }
    let cold_lookup_elapsed = cold_lookup_start.elapsed();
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
        "    Cold Lookup:  {:.0} lookups/sec (p50={}us  p99={}us, Bloom + single pread)",
        500.0 / cold_lookup_elapsed.as_secs_f64(),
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

/// Minimal persistent HTTP/1.1 Keep-Alive client for benchmarking `anvil-router`.
struct BenchHttpClient {
    reader: BufReader<TcpStream>,
    line_buf: String,
    body_buf: Vec<u8>,
}

impl BenchHttpClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        Self {
            reader: BufReader::new(stream),
            line_buf: String::with_capacity(256),
            body_buf: Vec::with_capacity(4096),
        }
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&str>,
    ) -> (u16, &str) {
        let mut req = String::with_capacity(256 + body.map_or(0, str::len));
        req.push_str(method);
        req.push(' ');
        req.push_str(path);
        req.push_str(
            " HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAuthorization: Bearer ",
        );
        req.push_str(token);
        req.push_str("\r\n");
        if let Some(b) = body {
            req.push_str("Content-Type: application/json\r\nContent-Length: ");
            req.push_str(&b.len().to_string());
            req.push_str("\r\n\r\n");
            req.push_str(b);
        } else {
            req.push_str("\r\n");
        }
        {
            let w = self.reader.get_mut();
            w.write_all(req.as_bytes()).unwrap();
            w.flush().unwrap();
        }

        self.line_buf.clear();
        let n = self.reader.read_line(&mut self.line_buf).unwrap();
        assert!(
            n > 0,
            "HTTP server closed connection before status line for {method} {path}"
        );
        let status: u16 = self
            .line_buf
            .split_whitespace()
            .nth(1)
            .unwrap_or_else(|| panic!("malformed HTTP status line: {:?}", self.line_buf))
            .parse()
            .unwrap();

        let mut content_len = 0usize;
        loop {
            self.line_buf.clear();
            let hn = self.reader.read_line(&mut self.line_buf).unwrap();
            assert!(
                hn > 0,
                "HTTP server closed connection mid-headers for {method} {path}"
            );
            let trimmed = self.line_buf.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':')
                && k.eq_ignore_ascii_case("Content-Length")
            {
                content_len = v.trim().parse().unwrap();
            }
        }
        self.body_buf.resize(content_len, 0);
        if content_len > 0 {
            self.reader.read_exact(&mut self.body_buf).unwrap();
        }
        let body_str = std::str::from_utf8(&self.body_buf).unwrap();
        (status, body_str)
    }
}

fn bench_http_router_gateway(
    workers: usize,
    batches_per_worker: usize,
    batch_size: usize,
    cross_shard_2pc_txs: usize,
    cold_reads: usize,
) {
    let dir_s0 = temp_bench_dir("router_s0");
    let dir_s1 = temp_bench_dir("router_s1");
    let coord_dir = temp_bench_dir("router_coord");

    let mk_cfg = |d: PathBuf| {
        let mut cfg = EngineConfig::durable(d);
        cfg.sync_policy = SyncPolicy::Fdatasync;
        cfg.retention_mode = RetentionMode::ColdSstable;
        cfg.max_hot_transfers = 2_000;
        cfg.auto_compact_cold_tables = 4;
        cfg
    };

    let svc_s0 = BankService::start(
        CoreBankEngine::open(mk_cfg(dir_s0.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let svc_s1 = BankService::start(
        CoreBankEngine::open(mk_cfg(dir_s1.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let shard_bin_cfg = || BinaryServerConfig {
        auth: AuthConfig {
            api_token: None,
            admin_token: Some("bench-shard-adm".to_string()),
            replication_token: None,
        },
        allow_admin_opcodes: true,
        ..BinaryServerConfig::default()
    };
    let srv_s0 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s0.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();
    let srv_s1 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s1.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();

    let ep_s0 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s0.local_addr()).with_auth_token("bench-shard-adm"),
    )
    .unwrap();
    let ep_s1 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s1.local_addr()).with_auth_token("bench-shard-adm"),
    )
    .unwrap();

    let cluster = Arc::new(
        ShardedCluster::new(
            vec![ep_s0, ep_s1],
            ShardStrategy::VirtualBuckets { num_buckets: 64 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );
    let router = RouterServer::start(
        "127.0.0.1:0",
        Arc::clone(&cluster),
        Arc::clone(&stop),
        RouterServerConfig {
            auth: AuthConfig {
                api_token: Some("bench-api".to_string()),
                admin_token: Some("bench-adm".to_string()),
                replication_token: None,
            },
            allow_admin_routes: true,
            recovery_interval: None,
            health_check_interval: None,
            shard_auth_token: Some("bench-shard-adm".to_string()),
            ..RouterServerConfig::default()
        },
    )
    .unwrap();
    let raddr = router.local_addr();

    // Seed ledger, per-shard Vault GLs, and 80 customer accounts across both shards via HTTP
    let mut setup_cli = BenchHttpClient::connect(raddr);
    let (st, _) = setup_cli.request(
        "POST",
        "/v1/ledgers",
        "bench-adm",
        Some(r#"{"ledger_id":1,"currency":"IDR"}"#),
    );
    assert_eq!(st, 201);
    for (sid, vid) in [(0usize, 100u128), (1usize, 101u128)] {
        let (st, _) = setup_cli.request(
            "POST",
            "/v1/accounts",
            "bench-adm",
            Some(&format!(
                r#"{{"id":{vid},"ledger_id":1,"account_type":"ASSET","flags":{},"shard_id":{sid},"name":"VAULT-{sid}"}}"#,
                AccountFlags::IS_SYSTEM_GL.bits()
            )),
        );
        assert_eq!(st, 201);
    }

    let mut s0_accts = Vec::new();
    let mut s1_accts = Vec::new();
    let mut candidate = 10_000u128;
    while s0_accts.len() < 40 || s1_accts.len() < 40 {
        let sid = cluster.shard_of(candidate);
        if sid == 0 && s0_accts.len() < 40 {
            s0_accts.push(candidate);
        } else if sid == 1 && s1_accts.len() < 40 {
            s1_accts.push(candidate);
        }
        candidate += 1;
    }
    for (sid, vid, accts) in [(0usize, 100u128, &s0_accts), (1usize, 101u128, &s1_accts)] {
        let mut seed_json = String::from(r#"{"transfers":["#);
        for (i, &aid) in accts.iter().enumerate() {
            let (st, _) = setup_cli.request(
                "POST",
                "/v1/accounts",
                "bench-api",
                Some(&format!(
                    r#"{{"id":{aid},"ledger_id":1,"account_type":"LIABILITY","name":"RC-{aid}"}}"#
                )),
            );
            assert_eq!(st, 201);
            if i > 0 {
                seed_json.push(',');
            }
            let tid = ((sid + 1) as u128) * 100_000 + i as u128 + 1;
            seed_json.push_str(&format!(
                r#"{{"id":{tid},"debit_account_id":{vid},"credit_account_id":{aid},"ledger_id":1,"amount":100000000}}"#
            ));
        }
        seed_json.push_str("]}");
        let (st, _) = setup_cli.request("POST", "/v1/transfers", "bench-api", Some(&seed_json));
        assert_eq!(st, 200);
    }
    drop(setup_cli);

    let s0_arc = Arc::new(s0_accts);
    let s1_arc = Arc::new(s1_accts);

    // 8a. Concurrent Intra-Shard Batched HTTP/1.1 Transfers (`POST /v1/transfers` {"transfers":[...]})
    let total_batch_txs = workers * batches_per_worker * batch_size;
    let start_batch = Instant::now();
    let mut b_handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let accts = if w % 2 == 0 {
            Arc::clone(&s0_arc)
        } else {
            Arc::clone(&s1_arc)
        };
        b_handles.push(thread::spawn(move || {
            let mut cli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(batches_per_worker);
            let base_id = 50_000_000u128 + (w as u128) * 1_000_000;
            let mut payload = String::with_capacity(batch_size * 120);
            for b in 0..batches_per_worker {
                payload.clear();
                payload.push_str(r#"{"transfers":["#);
                for j in 0..batch_size {
                    if j > 0 {
                        payload.push(',');
                    }
                    let seq = b * batch_size + j;
                    let src = accts[(w * 5 + seq) % accts.len()];
                    let dst = accts[(w * 5 + seq + 1) % accts.len()];
                    let tid = base_id + seq as u128;
                    payload.push_str(&format!(
                        r#"{{"id":{tid},"debit_account_id":{src},"credit_account_id":{dst},"ledger_id":1,"amount":50}}"#
                    ));
                }
                payload.push_str("]}");
                let t0 = Instant::now();
                let (st, _) = cli.request("POST", "/v1/transfers", "bench-api", Some(&payload));
                lats.push(t0.elapsed().as_micros() as u64);
                assert_eq!(st, 200);
            }
            lats
        }));
    }
    let mut batch_lats_us = Vec::with_capacity(workers * batches_per_worker);
    for h in b_handles {
        batch_lats_us.extend(h.join().unwrap());
    }
    let batch_elapsed = start_batch.elapsed();
    batch_lats_us.sort_unstable();

    // 8b. Concurrent Cross-Shard ACID 2PC HTTP/1.1 Transfers (`POST /v1/transfers`)
    let per_x_worker = (cross_shard_2pc_txs / workers).max(1);
    let total_x_txs = workers * per_x_worker;
    let start_x = Instant::now();
    let mut x_handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let a0 = Arc::clone(&s0_arc);
        let a1 = Arc::clone(&s1_arc);
        x_handles.push(thread::spawn(move || {
            let mut cli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(per_x_worker);
            let base_id = 90_000_000u128 + (w as u128) * 100_000;
            for k in 0..per_x_worker {
                let (src, dst) = if (w + k) % 2 == 0 {
                    (a0[(w * 3 + k) % a0.len()], a1[(w * 3 + k) % a1.len()])
                } else {
                    (a1[(w * 3 + k) % a1.len()], a0[(w * 3 + k) % a0.len()])
                };
                let tid = base_id + k as u128;
                let payload = format!(
                    r#"{{"id":{tid},"debit_account_id":{src},"credit_account_id":{dst},"ledger_id":1,"amount":200,"memo":"router-2pc"}}"#
                );
                let t0 = Instant::now();
                let (st, body) = cli.request("POST", "/v1/transfers", "bench-api", Some(&payload));
                lats.push(t0.elapsed().as_micros() as u64);
                assert_eq!(st, 200);
                assert!(body.contains("cross_shard_committed"));
            }
            lats
        }));
    }
    let mut x_lats_us = Vec::with_capacity(total_x_txs);
    for h in x_handles {
        x_lats_us.extend(h.join().unwrap());
    }
    let x_elapsed = start_x.elapsed();
    x_lats_us.sort_unstable();

    // 8c. Spill Cold SSTables on both shards, then benchmark CONCURRENT Cold Account Statements &
    //     Cold Transfer Lookups transparently through `anvil-router` HTTP!
    let _ = svc_s0.client().spill_cold_storage(4).unwrap();
    let _ = svc_s1.client().spill_cold_storage(4).unwrap();

    let stmt_per_worker = (cold_reads / workers).max(1);
    let total_stmt_reads = workers * stmt_per_worker;
    let start_stmt = Instant::now();
    let mut stmt_handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let a0 = Arc::clone(&s0_arc);
        let a1 = Arc::clone(&s1_arc);
        stmt_handles.push(thread::spawn(move || {
            let mut cli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(stmt_per_worker);
            for k in 0..stmt_per_worker {
                let acct = if (w + k) % 2 == 0 {
                    a0[(w * 3 + k) % a0.len()]
                } else {
                    a1[(w * 3 + k) % a1.len()]
                };
                let t0 = Instant::now();
                let (st, body) = cli.request(
                    "GET",
                    &format!("/v1/accounts/{acct}/statement?from=0"),
                    "bench-api",
                    None,
                );
                lats.push(t0.elapsed().as_micros() as u64);
                assert_eq!(st, 200);
                assert!(body.contains(r#""sha256_digest":""#));
            }
            lats
        }));
    }
    let mut stmt_lats_us = Vec::with_capacity(total_stmt_reads);
    for h in stmt_handles {
        stmt_lats_us.extend(h.join().unwrap());
    }
    let stmt_elapsed = start_stmt.elapsed();
    stmt_lats_us.sort_unstable();

    let lookup_per_worker = (stmt_per_worker * 2).max(1);
    let total_lookup_reads = workers * lookup_per_worker;
    let max_tid_offset = (batches_per_worker * batch_size) as u128;
    let start_lookup = Instant::now();
    let mut lookup_handles = Vec::with_capacity(workers);
    for w in 0..workers {
        lookup_handles.push(thread::spawn(move || {
            let mut cli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(lookup_per_worker);
            for k in 0..lookup_per_worker {
                let tid = 50_000_000u128 + ((w * 17 + k) as u128) % max_tid_offset;
                let t1 = Instant::now();
                let (st, _) =
                    cli.request("GET", &format!("/v1/transfers/{tid}"), "bench-api", None);
                lats.push(t1.elapsed().as_micros() as u64);
                assert_eq!(st, 200);
            }
            lats
        }));
    }
    let mut lookup_lats_us = Vec::with_capacity(total_lookup_reads);
    for h in lookup_handles {
        lookup_lats_us.extend(h.join().unwrap());
    }
    let lookup_elapsed = start_lookup.elapsed();
    lookup_lats_us.sort_unstable();

    let mut verify_cli = BenchHttpClient::connect(raddr);
    let (st, tb_body) = verify_cli.request("GET", "/v1/trial-balance", "bench-api", None);
    assert_eq!(st, 200);
    assert!(tb_body.contains(r#""all_globally_balanced":true"#));
    assert!(tb_body.contains(r#""transit_gl_posted_net":"0""#));
    let (st, m_body) = verify_cli.request("GET", "/metrics", "bench-api", None);
    assert_eq!(st, 200);
    assert!(m_body.contains(r#""service":"anvil-router""#));
    drop(verify_cli);

    router.stop();
    drop(cluster);
    srv_s0.stop();
    srv_s1.stop();
    svc_s0.shutdown(false).unwrap();
    svc_s1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_s0);
    let _ = fs::remove_dir_all(&dir_s1);
    let _ = fs::remove_dir_all(&coord_dir);

    // 8d. Head-to-head Static Sharding (`ShardStrategy::Hash`) HTTP Batch under identical
    //     2-shard, 8-worker, batch=50, ColdSstable, Keep-Alive, RBAC, fdatasync conditions
    //     (bypasses `ALOC(Intent)` -> 1-fsync fast path!).
    let (static_elapsed, static_lats_us) =
        bench_http_router_static_hash_batch(workers, batches_per_worker, batch_size);

    println!(
        "[8] End-to-End HTTP/1.1 Router Gateway (anvil-router, 2 Shards, Keep-Alive, fdatasync):"
    );
    println!(
        "    HTTP Batch:   {:.0} durable TPS (VirtualBuckets=64, {workers} workers, batch={batch_size}, total={total_batch_txs}, p50={}us  p99={}us)",
        (total_batch_txs as f64) / batch_elapsed.as_secs_f64(),
        percentile(&batch_lats_us, 50.0),
        percentile(&batch_lats_us, 99.0)
    );
    println!(
        "    Static Batch: {:.0} durable TPS (Static Hash, {workers} workers, batch={batch_size}, total={total_batch_txs}, p50={}us  p99={}us, 1-fsync fast path)",
        (total_batch_txs as f64) / static_elapsed.as_secs_f64(),
        percentile(&static_lats_us, 50.0),
        percentile(&static_lats_us, 99.0)
    );
    println!(
        "    HTTP 2PC:     {:.0} cross-shard ACID 2PC txs/sec ({workers} workers, p50={}us  p99={}us)",
        (total_x_txs as f64) / x_elapsed.as_secs_f64(),
        percentile(&x_lats_us, 50.0),
        percentile(&x_lats_us, 99.0)
    );
    println!(
        "    Cold Stmt:    {:.0} RPS ({workers} workers, total={total_stmt_reads}, p50={}us  p99={}us, Hot+Cold SHA-256 via Router)",
        (total_stmt_reads as f64) / stmt_elapsed.as_secs_f64(),
        percentile(&stmt_lats_us, 50.0),
        percentile(&stmt_lats_us, 99.0)
    );
    println!(
        "    Cold Lookup:  {:.0} RPS ({workers} workers, total={total_lookup_reads}, p50={}us  p99={}us, Hot+Cold via Router)\n",
        (total_lookup_reads as f64) / lookup_elapsed.as_secs_f64(),
        percentile(&lookup_lats_us, 50.0),
        percentile(&lookup_lats_us, 99.0)
    );
}

fn bench_http_router_static_hash_batch(
    workers: usize,
    batches_per_worker: usize,
    batch_size: usize,
) -> (Duration, Vec<u64>) {
    let dir_s0 = temp_bench_dir("router_static_s0");
    let dir_s1 = temp_bench_dir("router_static_s1");
    let coord_dir = temp_bench_dir("router_static_coord");

    let mk_cfg = |d: PathBuf| {
        let mut cfg = EngineConfig::durable(d);
        cfg.sync_policy = SyncPolicy::Fdatasync;
        cfg.retention_mode = RetentionMode::ColdSstable;
        cfg.max_hot_transfers = 2_000;
        cfg.auto_compact_cold_tables = 4;
        cfg
    };

    let svc_s0 = BankService::start(
        CoreBankEngine::open(mk_cfg(dir_s0.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let svc_s1 = BankService::start(
        CoreBankEngine::open(mk_cfg(dir_s1.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let shard_bin_cfg = || BinaryServerConfig {
        auth: AuthConfig {
            api_token: None,
            admin_token: Some("bench-shard-adm".to_string()),
            replication_token: None,
        },
        allow_admin_opcodes: true,
        ..BinaryServerConfig::default()
    };
    let srv_s0 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s0.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();
    let srv_s1 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s1.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();

    let ep_s0 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s0.local_addr()).with_auth_token("bench-shard-adm"),
    )
    .unwrap();
    let ep_s1 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s1.local_addr()).with_auth_token("bench-shard-adm"),
    )
    .unwrap();

    let cluster = Arc::new(
        ShardedCluster::new(
            vec![ep_s0, ep_s1],
            ShardStrategy::Hash,
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );
    let router = RouterServer::start(
        "127.0.0.1:0",
        Arc::clone(&cluster),
        Arc::clone(&stop),
        RouterServerConfig {
            auth: AuthConfig {
                api_token: Some("bench-api".to_string()),
                admin_token: Some("bench-adm".to_string()),
                replication_token: None,
            },
            allow_admin_routes: true,
            recovery_interval: None,
            health_check_interval: None,
            shard_auth_token: Some("bench-shard-adm".to_string()),
            ..RouterServerConfig::default()
        },
    )
    .unwrap();
    let raddr = router.local_addr();

    let mut setup_cli = BenchHttpClient::connect(raddr);
    let (st, _) = setup_cli.request(
        "POST",
        "/v1/ledgers",
        "bench-adm",
        Some(r#"{"ledger_id":1,"currency":"IDR"}"#),
    );
    assert_eq!(st, 201);
    for (sid, vid) in [(0usize, 100u128), (1usize, 101u128)] {
        let (st, _) = setup_cli.request(
            "POST",
            "/v1/accounts",
            "bench-adm",
            Some(&format!(
                r#"{{"id":{vid},"ledger_id":1,"account_type":"ASSET","flags":{},"shard_id":{sid},"name":"VAULT-{sid}"}}"#,
                AccountFlags::IS_SYSTEM_GL.bits()
            )),
        );
        assert_eq!(st, 201);
    }

    let mut s0_accts = Vec::new();
    let mut s1_accts = Vec::new();
    let mut candidate = 10_000u128;
    while s0_accts.len() < 40 || s1_accts.len() < 40 {
        let sid = cluster.shard_of(candidate);
        if sid == 0 && s0_accts.len() < 40 {
            s0_accts.push(candidate);
        } else if sid == 1 && s1_accts.len() < 40 {
            s1_accts.push(candidate);
        }
        candidate += 1;
    }
    for (sid, vid, accts) in [(0usize, 100u128, &s0_accts), (1usize, 101u128, &s1_accts)] {
        let mut seed_json = String::from(r#"{"transfers":["#);
        for (i, &aid) in accts.iter().enumerate() {
            let (st, _) = setup_cli.request(
                "POST",
                "/v1/accounts",
                "bench-api",
                Some(&format!(
                    r#"{{"id":{aid},"ledger_id":1,"account_type":"LIABILITY","name":"RC-{aid}"}}"#
                )),
            );
            assert_eq!(st, 201);
            if i > 0 {
                seed_json.push(',');
            }
            let tid = ((sid + 1) as u128) * 100_000 + i as u128 + 1;
            seed_json.push_str(&format!(
                r#"{{"id":{tid},"debit_account_id":{vid},"credit_account_id":{aid},"ledger_id":1,"amount":100000000}}"#
            ));
        }
        seed_json.push_str("]}");
        let (st, _) = setup_cli.request("POST", "/v1/transfers", "bench-api", Some(&seed_json));
        assert_eq!(st, 200);
    }
    drop(setup_cli);

    let s0_arc = Arc::new(s0_accts);
    let s1_arc = Arc::new(s1_accts);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let accts = if w % 2 == 0 {
            Arc::clone(&s0_arc)
        } else {
            Arc::clone(&s1_arc)
        };
        handles.push(thread::spawn(move || {
            let mut cli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(batches_per_worker);
            let base_id = 70_000_000u128 + (w as u128) * 1_000_000;
            let mut payload = String::with_capacity(batch_size * 120);
            for b in 0..batches_per_worker {
                payload.clear();
                payload.push_str(r#"{"transfers":["#);
                for j in 0..batch_size {
                    if j > 0 {
                        payload.push(',');
                    }
                    let seq = b * batch_size + j;
                    let src = accts[(w * 5 + seq) % accts.len()];
                    let dst = accts[(w * 5 + seq + 1) % accts.len()];
                    let tid = base_id + seq as u128;
                    payload.push_str(&format!(
                        r#"{{"id":{tid},"debit_account_id":{src},"credit_account_id":{dst},"ledger_id":1,"amount":50}}"#
                    ));
                }
                payload.push_str("]}");
                let t0 = Instant::now();
                let (st, _) = cli.request("POST", "/v1/transfers", "bench-api", Some(&payload));
                lats.push(t0.elapsed().as_micros() as u64);
                assert_eq!(st, 200);
            }
            lats
        }));
    }
    let mut lats_us = Vec::with_capacity(workers * batches_per_worker);
    for h in handles {
        lats_us.extend(h.join().unwrap());
    }
    let elapsed = start.elapsed();
    lats_us.sort_unstable();

    let mut verify_cli = BenchHttpClient::connect(raddr);
    let (st, tb_body) = verify_cli.request("GET", "/v1/trial-balance", "bench-api", None);
    assert_eq!(st, 200);
    assert!(tb_body.contains(r#""all_globally_balanced":true"#));
    drop(verify_cli);

    router.stop();
    drop(cluster);
    srv_s0.stop();
    srv_s1.stop();
    svc_s0.shutdown(false).unwrap();
    svc_s1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_s0);
    let _ = fs::remove_dir_all(&dir_s1);
    let _ = fs::remove_dir_all(&coord_dir);

    (elapsed, lats_us)
}

fn bench_pg_hybrid_cdc_and_router_ryow(
    pg_cfg: PgConfig,
    pg_reset: bool,
    transfers_per_shard: usize,
    read_workers: usize,
    reads_per_worker: usize,
) {
    // 1. Initialize PostgreSQL schema and verify clean benchmark database (never clobber without --pg-reset!)
    {
        let mut init_sink = PostgresSink::connect(pg_cfg.clone()).unwrap_or_else(|e| {
            eprintln!("ERROR: failed to connect to PostgreSQL for [9] benchmark: {e}");
            std::process::exit(1);
        });
        init_sink.init_schema().unwrap_or_else(|e| {
            eprintln!("ERROR: failed to initialize Anvil PostgreSQL schema: {e}");
            std::process::exit(1);
        });
        drop(init_sink);

        let mut pg_conn = PgConnection::connect(&pg_cfg).unwrap();
        if pg_reset {
            pg_conn
                .execute(
                    "TRUNCATE anvil_transfers, anvil_accounts, anvil_products, anvil_customers, anvil_ledgers, anvil_cdc_checkpoints;",
                )
                .unwrap();
        } else {
            let rows = pg_conn
                .query_rows(
                    "SELECT (SELECT COUNT(*) FROM anvil_cdc_checkpoints) \
                     + (SELECT COUNT(*) FROM anvil_ledgers) \
                     + (SELECT COUNT(*) FROM anvil_customers) \
                     + (SELECT COUNT(*) FROM anvil_products) \
                     + (SELECT COUNT(*) FROM anvil_accounts) \
                     + (SELECT COUNT(*) FROM anvil_transfers);",
                )
                .unwrap();
            let count: u64 = rows
                .first()
                .and_then(|r| r.first())
                .and_then(|c| c.as_deref())
                .unwrap_or("0")
                .trim()
                .parse()
                .unwrap_or(0);
            if count > 0 {
                eprintln!(
                    "ERROR: PostgreSQL database already contains {count} Anvil row(s) across Anvil tables; use a dedicated benchmark database or pass --pg-reset"
                );
                std::process::exit(2);
            }
        }
        pg_conn.close();
    }

    let dir_s0 = temp_bench_dir("pg_hyb_s0");
    let dir_s1 = temp_bench_dir("pg_hyb_s1");
    let coord_dir = temp_bench_dir("pg_hyb_coord");

    let mk_hyb_cfg = |d: PathBuf| {
        let mut cfg = EngineConfig::hybrid_cdc(d, 300, 50);
        cfg.sync_policy = SyncPolicy::Fdatasync;
        cfg
    };

    let svc_s0 = BankService::start(
        CoreBankEngine::open(mk_hyb_cfg(dir_s0.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let svc_s1 = BankService::start(
        CoreBankEngine::open(mk_hyb_cfg(dir_s1.clone())).unwrap(),
        8_192,
        128,
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let shard_bin_cfg = || BinaryServerConfig {
        auth: AuthConfig {
            api_token: None,
            admin_token: Some("bench-pg-adm".to_string()),
            replication_token: Some("bench-pg-repl".to_string()),
        },
        allow_admin_opcodes: true,
        ..BinaryServerConfig::default()
    };
    let srv_s0 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s0.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();
    let srv_s1 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s1.client(),
        Arc::clone(&stop),
        shard_bin_cfg(),
    )
    .unwrap();

    let ep_s0 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s0.local_addr()).with_auth_token("bench-pg-adm"),
    )
    .unwrap();
    let ep_s1 = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv_s1.local_addr()).with_auth_token("bench-pg-adm"),
    )
    .unwrap();

    let cluster = Arc::new(
        ShardedCluster::new(
            vec![ep_s0, ep_s1],
            ShardStrategy::VirtualBuckets { num_buckets: 64 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );
    let router = RouterServer::start(
        "127.0.0.1:0",
        Arc::clone(&cluster),
        Arc::clone(&stop),
        RouterServerConfig {
            auth: AuthConfig {
                api_token: Some("bench-api".to_string()),
                admin_token: Some("bench-adm".to_string()),
                replication_token: None,
            },
            allow_admin_routes: true,
            recovery_interval: None,
            health_check_interval: None,
            shard_auth_token: Some("bench-pg-adm".to_string()),
            pg_config: Some(pg_cfg.clone()),
            ..RouterServerConfig::default()
        },
    )
    .unwrap();
    let raddr = router.local_addr();

    // Seed ledger, per-shard Vault GLs, and 40 customer accounts across both shards via router HTTP
    let mut cli = BenchHttpClient::connect(raddr);
    let (st, _) = cli.request(
        "POST",
        "/v1/ledgers",
        "bench-adm",
        Some(r#"{"ledger_id":1,"currency":"IDR"}"#),
    );
    assert_eq!(st, 201);
    for (sid, vid) in [(0usize, 100u128), (1usize, 101u128)] {
        let (st, _) = cli.request(
            "POST",
            "/v1/accounts",
            "bench-adm",
            Some(&format!(
                r#"{{"id":{vid},"ledger_id":1,"account_type":"ASSET","flags":{},"shard_id":{sid},"name":"PG-VAULT-{sid}"}}"#,
                AccountFlags::IS_SYSTEM_GL.bits()
            )),
        );
        assert_eq!(st, 201);
    }

    let mut s0_accts = Vec::new();
    let mut s1_accts = Vec::new();
    let mut cand = 20_000u128;
    while s0_accts.len() < 20 || s1_accts.len() < 20 {
        let sid = cluster.shard_of(cand);
        if sid == 0 && s0_accts.len() < 20 {
            s0_accts.push(cand);
        } else if sid == 1 && s1_accts.len() < 20 {
            s1_accts.push(cand);
        }
        cand += 1;
    }
    for (sid, vid, accts) in [(0usize, 100u128, &s0_accts), (1usize, 101u128, &s1_accts)] {
        let mut seed_json = String::from(r#"{"transfers":["#);
        for (i, &aid) in accts.iter().enumerate() {
            let (st, _) = cli.request(
                "POST",
                "/v1/accounts",
                "bench-api",
                Some(&format!(
                    r#"{{"id":{aid},"ledger_id":1,"account_type":"LIABILITY","name":"PG-C-{aid}"}}"#
                )),
            );
            assert_eq!(st, 201);
            if i > 0 {
                seed_json.push(',');
            }
            let tid = ((sid + 1) as u128) * 500_000 + i as u128 + 1;
            seed_json.push_str(&format!(
                r#"{{"id":{tid},"debit_account_id":{vid},"credit_account_id":{aid},"ledger_id":1,"amount":100000000}}"#
            ));
        }
        seed_json.push_str("]}");
        let (st, _) = cli.request("POST", "/v1/transfers", "bench-api", Some(&seed_json));
        assert_eq!(st, 200);
    }

    // Submit `transfers_per_shard` per shard in batches of 50 BEFORE starting CDC so we measure
    // pure end-to-end PostgreSQL CDC catch-up projection throughput cleanly!
    let batch_size = 50usize;
    let batches = transfers_per_shard / batch_size;
    let mut payload = String::with_capacity(batch_size * 120);
    for (sid, accts) in [(0usize, &s0_accts), (1usize, &s1_accts)] {
        let base_id = 70_000_000u128 + (sid as u128) * 10_000_000;
        for b in 0..batches {
            payload.clear();
            payload.push_str(r#"{"transfers":["#);
            for j in 0..batch_size {
                if j > 0 {
                    payload.push(',');
                }
                let seq = b * batch_size + j;
                let src = accts[seq % accts.len()];
                let dst = accts[(seq + 1) % accts.len()];
                let tid = base_id + seq as u128;
                payload.push_str(&format!(
                    r#"{{"id":{tid},"debit_account_id":{src},"credit_account_id":{dst},"ledger_id":1,"amount":100}}"#
                ));
            }
            payload.push_str("]}");
            let (st, _) = cli.request("POST", "/v1/transfers", "bench-api", Some(&payload));
            assert_eq!(st, 200);
        }
    }
    let total_transfers = 2 * batches * batch_size;
    let target_lsn_s0 = svc_s0.client().metrics().unwrap().last_lsn;
    let target_lsn_s1 = svc_s1.client().metrics().unwrap().last_lsn;

    // 2. Start 2 live HA-aware `CdcWorker`s streaming WAL -> PostgreSQL and measure projection TPS!
    let cdc_stop = Arc::new(AtomicBool::new(false));
    let cdc_start = Instant::now();
    let w0 = CdcWorker::start_ha_with_auth(
        0,
        9001,
        vec![NetEndpoint::from_socket_addr(srv_s0.local_addr()).unwrap()],
        PostgresSink::connect(pg_cfg.clone()).unwrap(),
        false,
        500,
        Arc::clone(&cdc_stop),
        None,
        None,
        Some("bench-pg-repl".to_string()),
    )
    .unwrap();
    let w1 = CdcWorker::start_ha_with_auth(
        1,
        9002,
        vec![NetEndpoint::from_socket_addr(srv_s1.local_addr()).unwrap()],
        PostgresSink::connect(pg_cfg.clone()).unwrap(),
        false,
        500,
        Arc::clone(&cdc_stop),
        None,
        None,
        Some("bench-pg-repl".to_string()),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if w0.last_projected_lsn() >= target_lsn_s0 && w1.last_projected_lsn() >= target_lsn_s1 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let cdc_elapsed = cdc_start.elapsed();
    assert!(
        w0.last_projected_lsn() >= target_lsn_s0 && w1.last_projected_lsn() >= target_lsn_s1,
        "CDC workers did not catch up within 60s (s0={}/{}, s1={}/{})",
        w0.last_projected_lsn(),
        target_lsn_s0,
        w1.last_projected_lsn(),
        target_lsn_s1
    );

    // Wait briefly so `AckCdcLsn` arrives at both shards, then submit 1 small post-ACK batch per
    // shard to trigger Hybrid RAM eviction (`max_hot_transfers=300`, `hot_retain=50`)!
    let ack_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < ack_deadline {
        if svc_s0.client().metrics().unwrap().cdc_acked_lsn >= target_lsn_s0
            && svc_s1.client().metrics().unwrap().cdc_acked_lsn >= target_lsn_s1
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    for (sid, accts) in [(0usize, &s0_accts), (1usize, &s1_accts)] {
        let tid = 95_000_000u128 + sid as u128;
        let body = format!(
            r#"{{"id":{tid},"debit_account_id":{},"credit_account_id":{},"ledger_id":1,"amount":250,"memo":"post-evict-tail"}}"#,
            accts[0], accts[1]
        );
        let (st, _) = cli.request("POST", "/v1/transfers", "bench-api", Some(&body));
        assert_eq!(st, 200);
    }

    let final_lsn_s0 = svc_s0.client().metrics().unwrap().last_lsn;
    let final_lsn_s1 = svc_s1.client().metrics().unwrap().last_lsn;
    let catchup2 = Instant::now() + Duration::from_secs(15);
    while Instant::now() < catchup2 {
        if w0.last_projected_lsn() >= final_lsn_s0 && w1.last_projected_lsn() >= final_lsn_s1 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let m0 = svc_s0.client().metrics().unwrap();
    let m1 = svc_s1.client().metrics().unwrap();
    assert!(
        m0.evicted_transfer_count > 0 && m1.evicted_transfer_count > 0,
        "expected Hybrid CDC RAM eviction on both shards (s0={}, s1={})",
        m0.evicted_transfer_count,
        m1.evicted_transfer_count
    );
    assert_eq!(m0.cold_transfer_count, 0);
    assert_eq!(m1.cold_transfer_count, 0);

    // 3. Cross-System EOD Reconciliation (`reconcile_anvil_with_postgres`) across both shards!
    let mut pg_rec = PostgresSink::connect(pg_cfg).unwrap();
    for (sid, addr) in [(0u32, srv_s0.local_addr()), (1u32, srv_s1.local_addr())] {
        let mut bcli = BinaryClient::connect(addr).unwrap();
        bcli.authenticate("bench-pg-adm").unwrap();
        let rep = reconcile_anvil_with_postgres(sid, &mut bcli, &mut pg_rec).unwrap();
        assert!(
            rep.ok,
            "PostgreSQL reconciliation failed on shard {sid}: {rep:?}"
        );
    }
    drop(pg_rec);

    // 4. Benchmark CONCURRENT Live Router HTTP RYOW Hybrid Statements & Evicted PG Lookups!
    drop(cli);
    let s0_arc = Arc::new(s0_accts);
    let s1_arc = Arc::new(s1_accts);

    // Warm up `PgPool` across `read_workers` so steady-state pooled RPS & p99 exclude initial SCRAM connect.
    let mut warm_handles = Vec::with_capacity(read_workers);
    for w in 0..read_workers {
        warm_handles.push(thread::spawn(move || {
            let mut wcli = BenchHttpClient::connect(raddr);
            let tid = 70_000_000u128 + (w as u128);
            let (st, body) =
                wcli.request("GET", &format!("/v1/transfers/{tid}"), "bench-api", None);
            assert_eq!(st, 200, "pool warm-up lookup failed: {body}");
        }));
    }
    for h in warm_handles {
        h.join().unwrap();
    }

    // 4a. Concurrent RYOW Hybrid Statements (`GET /v1/accounts/{id}/statement?from=0`)
    let total_stmt_reads = read_workers * reads_per_worker;
    let start_stmt = Instant::now();
    let mut stmt_handles = Vec::with_capacity(read_workers);
    for w in 0..read_workers {
        let a0 = Arc::clone(&s0_arc);
        let a1 = Arc::clone(&s1_arc);
        stmt_handles.push(thread::spawn(move || {
            let mut wcli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(reads_per_worker);
            for k in 0..reads_per_worker {
                let acct = if (w + k) % 2 == 0 {
                    a0[(w * 3 + k) % a0.len()]
                } else {
                    a1[(w * 3 + k) % a1.len()]
                };
                let t0 = Instant::now();
                let (st, body) = wcli.request(
                    "GET",
                    &format!("/v1/accounts/{acct}/statement?from=0"),
                    "bench-api",
                    None,
                );
                lats.push(t0.elapsed().as_micros() as u64);
                assert_eq!(st, 200, "RYOW statement failed: {body}");
                assert!(body.contains(r#""sha256_digest":""#));
            }
            lats
        }));
    }
    let mut stmt_lats_us = Vec::with_capacity(total_stmt_reads);
    for h in stmt_handles {
        stmt_lats_us.extend(h.join().unwrap());
    }
    let stmt_elapsed = start_stmt.elapsed();
    stmt_lats_us.sort_unstable();

    // 4b. Concurrent Evicted Transfer Lookups (`GET /v1/transfers/{id}` via `PgPool`)
    let lookup_per_worker = reads_per_worker * 2;
    let total_lookup_reads = read_workers * lookup_per_worker;
    let start_lookup = Instant::now();
    let mut lookup_handles = Vec::with_capacity(read_workers);
    for w in 0..read_workers {
        lookup_handles.push(thread::spawn(move || {
            let mut wcli = BenchHttpClient::connect(raddr);
            let mut lats = Vec::with_capacity(lookup_per_worker);
            for k in 0..lookup_per_worker {
                let tid = 70_000_000u128
                    + (((w + k) % 2) as u128) * 10_000_000
                    + (((w * 17 + k) % 500) as u128);
                let t1 = Instant::now();
                let (st, t_body) =
                    wcli.request("GET", &format!("/v1/transfers/{tid}"), "bench-api", None);
                lats.push(t1.elapsed().as_micros() as u64);
                assert_eq!(st, 200, "evicted PG transfer lookup {tid} failed: {t_body}");
            }
            lats
        }));
    }
    let mut lookup_lats_us = Vec::with_capacity(total_lookup_reads);
    for h in lookup_handles {
        lookup_lats_us.extend(h.join().unwrap());
    }
    let lookup_elapsed = start_lookup.elapsed();
    lookup_lats_us.sort_unstable();

    w0.stop();
    w1.stop();
    router.stop();
    drop(cluster);
    srv_s0.stop();
    srv_s1.stop();
    svc_s0.shutdown(false).unwrap();
    svc_s1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_s0);
    let _ = fs::remove_dir_all(&dir_s1);
    let _ = fs::remove_dir_all(&coord_dir);

    println!(
        "[9] Live PostgreSQL Hybrid CDC + Router RYOW Benchmark (2 Shards, HybridExternalCdc, fdatasync):"
    );
    println!(
        "    CDC Stream:   {:.0} transfers/sec ({total_transfers} txs + {} WAL records projected in {:.2} ms, 0 Cold SSTables)",
        (total_transfers as f64) / cdc_elapsed.as_secs_f64(),
        target_lsn_s0 + target_lsn_s1,
        cdc_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "    RAM Evicted:  {} transfers evicted to PostgreSQL (hot_in_ram={}, cold_sstables=0)",
        m0.evicted_transfer_count + m1.evicted_transfer_count,
        m0.hot_transfer_count + m1.hot_transfer_count
    );
    println!(
        "    RYOW Stmt:    {:.0} RPS ({read_workers} workers, total={total_stmt_reads}, p50={}us  p99={}us, PG Snapshot + Hot Tail, SHA-256)",
        (total_stmt_reads as f64) / stmt_elapsed.as_secs_f64(),
        percentile(&stmt_lats_us, 50.0),
        percentile(&stmt_lats_us, 99.0)
    );
    println!(
        "    PG Lookup:    {:.0} RPS ({read_workers} workers, total={total_lookup_reads}, p50={}us  p99={}us, Evicted Transfer via PgPool)",
        (total_lookup_reads as f64) / lookup_elapsed.as_secs_f64(),
        percentile(&lookup_lats_us, 50.0),
        percentile(&lookup_lats_us, 99.0)
    );
    println!("    Reconcile:    OK (Anvil Hot Core == PostgreSQL across 2 shards, 0 drift)\n");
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
