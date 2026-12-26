//! End-to-End Integration & Chaos Tests for Elastic Dynamic Sharding:
//! 1. Hardened `ShardEndpoint::Remote` with native TLS 1.3 / mTLS + RBAC authentication
//! 2. Online Virtual-Bucket Resharding (`add_shard`, `migrate_bucket`, `rebalance`,
//!    concurrent live traffic, bidirectional migration, and mid-migration crash recovery)
//! 3. Dedicated `RouterServer` (`anvil-router`) with RBAC security-plane isolation,
//!    automatic Primary -> Follower SyncQuorum failover, and Admin HTTP cluster scaling.

#![allow(clippy::field_reassign_with_default)]

use anvil::{
    AccountFlags, AccountType, AuthConfig, BankService, BinaryServer, BinaryServerConfig,
    ClusterTopology, CoreBankEngine, CreateAccountInput, CreateCustomerInput, CreateProductInput,
    Currency, CustomerType, DayCountConvention, EngineConfig, ErrorCode, FixedStr,
    FollowerReplicator, InFlightBucketMigration, KycTier, MigratingAccountPlan, NodeRole,
    ProductCategory, RemoteShardConfig, ReplicationPolicy, RouterServer, RouterServerConfig,
    ShardEndpoint, ShardStrategy, ShardedCluster, ShardedTransferResult, SyncPolicy, TransferFlags,
    TransferInput, bucket_of_account, build_client_tls_config, build_server_tls_config,
    transfer_code, transit_gl_account_id,
};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn tmp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "anvil_dyn_shard_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    p
}

fn generate_ephemeral_mtls_certs(
    dir: &std::path::Path,
) -> Option<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf)> {
    fs::create_dir_all(dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_cert = dir.join("srv.crt");
    let srv_ext = dir.join("srv.ext");
    let cli_key = dir.join("cli.key");
    let cli_csr = dir.join("cli.csr");
    let cli_cert = dir.join("cli.crt");
    let cli_ext = dir.join("cli.ext");

    fs::write(
        &srv_ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    fs::write(
        &cli_ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();

    let ca_ok = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=AnvilClusterRootCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        .ok()?;
    assert!(ca_ok.status.success(), "CA gen failed");

    for (key, csr, cert, ext, subj) in [
        (&srv_key, &srv_csr, &srv_cert, &srv_ext, "/CN=localhost"),
        (&cli_key, &cli_csr, &cli_cert, &cli_ext, "/CN=anvil-router"),
    ] {
        let r1 = std::process::Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-nodes",
                "-subj",
                subj,
            ])
            .output()
            .unwrap();
        assert!(r1.status.success(), "CSR failed");
        let r2 = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                ca_cert.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                ext.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(r2.status.success(), "cert sign failed");
    }

    Some((ca_cert, srv_cert, srv_key, cli_cert, cli_key))
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body_str = body.unwrap_or("");
    let auth_hdr = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

// ============================================================================
// Test 1 (Point 3): Native mTLS 1.3 + RBAC on `ShardEndpoint::Remote`
// ============================================================================

#[test]
fn test_mtls_and_rbac_on_remote_shard_endpoints() {
    let dir = tmp_dir("mtls_shards");
    let Some((ca_cert, srv_cert, srv_key, cli_cert, cli_key)) = generate_ephemeral_mtls_certs(&dir)
    else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    let srv_tls = build_server_tls_config(&srv_cert, &srv_key, Some(&ca_cert)).unwrap();
    let cli_mtls = build_client_tls_config(
        Some(&ca_cert),
        Some((cli_cert.as_path(), cli_key.as_path())),
    )
    .unwrap();
    let cli_no_client_cert = build_client_tls_config(Some(&ca_cert), None).unwrap();

    let shard_auth = AuthConfig {
        api_token: Some("shard-api-only".to_string()),
        admin_token: Some("shard-internal-admin".to_string()),
        replication_token: None,
    };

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

    let stop = Arc::new(AtomicBool::new(false));
    let mut cfg0 = BinaryServerConfig::default();
    cfg0.tls = Some(Arc::clone(&srv_tls));
    cfg0.auth = shard_auth.clone();
    let srv0 =
        BinaryServer::start_with_config("127.0.0.1:0", svc0.client(), Arc::clone(&stop), cfg0)
            .unwrap();

    let mut cfg1 = BinaryServerConfig::default();
    cfg1.tls = Some(srv_tls);
    cfg1.auth = shard_auth;
    let srv1 =
        BinaryServer::start_with_config("127.0.0.1:0", svc1.client(), Arc::clone(&stop), cfg1)
            .unwrap();

    // (a) Plaintext remote shard MUST fail against mTLS shard
    let plain_ep = ShardEndpoint::remote(srv0.local_addr());
    assert!(plain_ep.ping().is_err());

    // (b) TLS without client cert MUST fail against mTLS server
    let no_cert_ep = ShardEndpoint::remote_with_config(
        RemoteShardConfig::single(srv0.local_addr())
            .with_tls(cli_no_client_cert, "localhost")
            .with_auth_token("shard-internal-admin"),
    )
    .unwrap();
    assert!(no_cert_ep.ping().is_err());

    // (c) Full mTLS + privileged `shard-internal-admin` sets up ledger & Vault GL,
    // while low-privilege `api_token` MUST be Forbidden on admin DDL, system GL creation,
    // and cross-shard 2PC `submit_cross_shard_transfers`/`submit_system_transfers`!
    let cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(
                RemoteShardConfig::single(srv0.local_addr())
                    .with_tls(Arc::clone(&cli_mtls), "localhost")
                    .with_auth_token("shard-internal-admin"),
            )
            .unwrap(),
            ShardEndpoint::remote_with_config(
                RemoteShardConfig::single(srv1.local_addr())
                    .with_tls(Arc::clone(&cli_mtls), "localhost")
                    .with_auth_token("shard-internal-admin"),
            )
            .unwrap(),
        ],
        ShardStrategy::Modulo,
        None,
        false,
    )
    .unwrap();
    cluster.register_ledger(1, Currency::IDR).unwrap();
    cluster
        .create_account(&CreateAccountInput {
            id: 100, // shard 0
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
        })
        .unwrap();

    let low_priv_cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::remote_with_config(
                RemoteShardConfig::single(srv0.local_addr())
                    .with_tls(Arc::clone(&cli_mtls), "localhost")
                    .with_auth_token("shard-api-only"),
            )
            .unwrap(),
            ShardEndpoint::remote_with_config(
                RemoteShardConfig::single(srv1.local_addr())
                    .with_tls(cli_mtls, "localhost")
                    .with_auth_token("shard-api-only"),
            )
            .unwrap(),
        ],
        ShardStrategy::Modulo,
        None,
        false,
    )
    .unwrap();
    // Low-privilege `api_token` MUST be Forbidden on Admin DDL & privileged GL flags (R2-P0-02/04)!
    assert_eq!(
        low_priv_cluster
            .register_ledger(2, Currency::USD)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        low_priv_cluster
            .create_account(&CreateAccountInput {
                id: 102,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 1000,
                name: FixedStr::from_str_trunc("ROGUE_GL"),
            })
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    low_priv_cluster
        .create_account(&CreateAccountInput {
            id: 200, // shard 0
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
    low_priv_cluster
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
            code: 2000,
            name: FixedStr::from_str_trunc("BOB"),
        })
        .unwrap();
    assert!(
        low_priv_cluster
            .submit_transfer(TransferInput {
                id: 1,
                debit_account_id: 100,
                credit_account_id: 200,
                ledger_id: 1,
                amount: 50_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            })
            .unwrap()
            .is_committed()
    );

    // Low-privilege token cannot call `submit_cross_shard_transfers`/`submit_system_transfers` -> Forbidden!
    let forbidden_2pc = low_priv_cluster.submit_transfer(TransferInput {
        id: 2,
        debit_account_id: 200,
        credit_account_id: 201,
        ledger_id: 1,
        amount: 10_000,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::empty(),
    });
    assert!(forbidden_2pc.is_err());

    // (d) Full mTLS + privileged `shard-internal-admin` token succeeds E2E on cross-shard 2PC!
    let res = cluster
        .submit_transfer(TransferInput {
            id: 3,
            debit_account_id: 200,
            credit_account_id: 201,
            ledger_id: 1,
            amount: 15_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("mTLS 2PC"),
        })
        .unwrap();
    assert!(matches!(
        res,
        ShardedTransferResult::CrossShardCommitted { amount: 15_000, .. }
    ));
    assert_eq!(
        cluster.get_account(200).unwrap().posted_balance().unwrap(),
        35_000
    );
    assert_eq!(
        cluster.get_account(201).unwrap().posted_balance().unwrap(),
        15_000
    );
    let tb = cluster.consolidated_trial_balance().unwrap();
    assert!(tb.all_shards_locally_balanced);
    assert!(tb.all_globally_balanced);
    assert_eq!(tb.ledgers[0].transit_gl_posted_net, 0);

    srv0.stop();
    srv1.stop();
    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 2 (Point 1): Online Virtual-Bucket Resharding, Rebalance, Bidirectional
// Migration, Concurrent Live Traffic & Mid-Migration Crash Recovery
// ============================================================================

#[test]
fn test_online_virtual_bucket_resharding_rebalance_and_crash_recovery() {
    let coord_dir = tmp_dir("vb_coord");
    let make_shard = |name: &str| -> (PathBuf, BankService) {
        let d = tmp_dir(name);
        let mut cfg = EngineConfig::durable(&d);
        cfg.sync_policy = SyncPolicy::None;
        let svc = BankService::start(CoreBankEngine::open(cfg).unwrap(), 2048, 32).unwrap();
        (d, svc)
    };

    let (d0, svc0) = make_shard("vb_s0");
    let (d1, svc1) = make_shard("vb_s1");
    let (d2, svc2) = make_shard("vb_s2");
    let (d3, svc3) = make_shard("vb_s3");

    let cluster = Arc::new(
        ShardedCluster::new(
            vec![
                ShardEndpoint::local(svc0.client()),
                ShardEndpoint::local(svc1.client()),
            ],
            ShardStrategy::VirtualBuckets { num_buckets: 32 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );

    cluster.register_ledger(1, Currency::IDR).unwrap();
    cluster
        .create_customer(&CreateCustomerInput {
            id: 500,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Retail Customer"),
            external_ref: FixedStr::from_str_trunc("CIF-500"),
            daily_debit_limit: 5_000_000,
        })
        .unwrap();

    // Seed per-shard Vault & Product GLs on shards 0 & 1
    for s in 0..2 {
        for (id, ty, name) in [
            (1000 + s as u128, AccountType::Asset, "VAULT"),
            (4001, AccountType::Revenue, "FEE_INC_GL"),
            (5001, AccountType::Expense, "INT_EXP_GL"),
        ] {
            cluster
                .create_account_on_shard(
                    s,
                    &CreateAccountInput {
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
                )
                .unwrap();
        }
    }

    cluster
        .create_product(&CreateProductInput {
            id: 1,
            code: FixedStr::from_str_trunc("SAV"),
            name: FixedStr::from_str_trunc("Savings"),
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
            default_overdraft_limit: 0,
            min_balance: 1_000,
            max_single_debit: 100_000,
            interest_gl_account_id: 5001,
            fee_income_gl_account_id: 4001,
        })
        .unwrap();

    // Create 32 normal savings accounts (with balance +50_000, min_balance=1_000),
    // 1 overdrafted checking account (-12_000), 1 loan asset (+80_000), 1 FROZEN account (+30_000),
    // and 1 zero-balance account!
    let mut expected_balances: Vec<(u128, i128)> = Vec::new();
    let mut tx_seq = 1u128;

    for i in 0..32u128 {
        let aid = 20_000 + i;
        cluster
            .create_account(&CreateAccountInput {
                id: aid,
                customer_id: 500,
                ledger_id: 1,
                product_id: 1,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc(&format!("SAV-{i}")),
            })
            .unwrap();
        let owner = cluster.shard_of(aid);
        let vault_id = 1000 + owner as u128;
        cluster
            .shard(owner)
            .submit_transfers(&[TransferInput {
                id: tx_seq,
                debit_account_id: vault_id,
                credit_account_id: aid,
                ledger_id: 1,
                amount: 50_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            }])
            .unwrap();
        tx_seq += 1;
        expected_balances.push((aid, 50_000));
    }

    // Overdrafted checking account (-12_000)
    let od_id = 30_001u128;
    cluster
        .create_account(&CreateAccountInput {
            id: od_id,
            customer_id: 500,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(25_000),
            min_balance: Some(0),
            max_single_debit: None,
            code: 2002,
            name: FixedStr::from_str_trunc("CHECKING_OD"),
        })
        .unwrap();
    let od_owner = cluster.shard_of(od_id);
    cluster
        .shard(od_owner)
        .submit_transfers(&[TransferInput {
            id: tx_seq,
            debit_account_id: od_id,
            credit_account_id: 1000 + od_owner as u128,
            ledger_id: 1,
            amount: 12_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_WITHDRAWAL,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    tx_seq += 1;
    expected_balances.push((od_id, -12_000));

    // Customer Loan Asset account (+80_000)
    let loan_id = 30_002u128;
    cluster
        .create_account(&CreateAccountInput {
            id: loan_id,
            customer_id: 500,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Asset,
            flags: AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 1200,
            name: FixedStr::from_str_trunc("LOAN_ACCT"),
        })
        .unwrap();
    let loan_owner = cluster.shard_of(loan_id);
    let loan_disb = cluster
        .shard(loan_owner)
        .submit_system_transfers(&[TransferInput {
            id: tx_seq,
            debit_account_id: loan_id,
            credit_account_id: 1000 + loan_owner as u128,
            ledger_id: 1,
            amount: 80_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::LOAN_DISBURSEMENT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(loan_disb[0].is_ok());
    tx_seq += 1;
    expected_balances.push((loan_id, 80_000));

    // FROZEN savings account (+30_000)
    let frozen_id = 30_003u128;
    cluster
        .create_account(&CreateAccountInput {
            id: frozen_id,
            customer_id: 500,
            ledger_id: 1,
            product_id: 1,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("FROZEN_SAV"),
        })
        .unwrap();
    let frozen_owner = cluster.shard_of(frozen_id);
    cluster
        .shard(frozen_owner)
        .submit_transfers(&[TransferInput {
            id: tx_seq,
            debit_account_id: 1000 + frozen_owner as u128,
            credit_account_id: frozen_id,
            ledger_id: 1,
            amount: 30_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    cluster
        .shard(frozen_owner)
        .update_account(
            frozen_id,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN)),
            None,
            None,
            None,
        )
        .unwrap();
    expected_balances.push((frozen_id, 30_000));

    // Dynamically expand cluster online: 2 -> 4 shards!
    assert_eq!(
        cluster
            .add_shard(ShardEndpoint::local(svc2.client()))
            .unwrap(),
        2
    );
    assert_eq!(
        cluster
            .add_shard(ShardEndpoint::local(svc3.client()))
            .unwrap(),
        3
    );
    assert_eq!(cluster.shard_count(), 4);

    // Run concurrent live transfers between savings accounts DURING live `rebalance()`!
    let bg_cluster = Arc::clone(&cluster);
    let stop_bg = Arc::new(AtomicBool::new(false));
    let bg_stop = Arc::clone(&stop_bg);
    let bg_handle = thread::spawn(move || {
        let mut local_tx = 500_000u128;
        let mut moved_pair_count = 0usize;
        while !bg_stop.load(Ordering::Relaxed) && moved_pair_count < 40 {
            let a = 20_000 + (moved_pair_count as u128 % 16);
            let b = 20_016 + (moved_pair_count as u128 % 16);
            // Round-trip a -> b -> a so net balances stay exact for assertion!
            let r1 = bg_cluster
                .submit_transfer(TransferInput {
                    id: local_tx,
                    debit_account_id: a,
                    credit_account_id: b,
                    ledger_id: 1,
                    amount: 100,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::INTERNAL_TRANSFER,
                    flags: TransferFlags::NONE,
                    memo: FixedStr::from_str_trunc("live-during-rebalance"),
                })
                .unwrap();
            assert!(
                r1.is_committed(),
                "live transfer failed during rebalance: {r1:?}"
            );
            local_tx += 1;

            let r2 = bg_cluster
                .submit_transfer(TransferInput {
                    id: local_tx,
                    debit_account_id: b,
                    credit_account_id: a,
                    ledger_id: 1,
                    amount: 100,
                    pending_id: 0,
                    timeout_secs: 0,
                    code: transfer_code::INTERNAL_TRANSFER,
                    flags: TransferFlags::NONE,
                    memo: FixedStr::from_str_trunc("live-during-rebalance-back"),
                })
                .unwrap();
            assert!(r2.is_committed(), "live return transfer failed: {r2:?}");
            local_tx += 1;
            moved_pair_count += 1;
        }
        moved_pair_count
    });

    // Execute live online rebalance across 4 shards!
    let rep = cluster.rebalance().unwrap();
    stop_bg.store(true, Ordering::Relaxed);
    let live_pairs = bg_handle.join().unwrap();
    assert!(live_pairs > 0);

    assert_eq!(rep.moved_buckets, 16); // 32 buckets: 16 moved to shards 2 & 3!
    assert_eq!(rep.per_shard_bucket_counts, vec![8, 8, 8, 8]);
    assert!(rep.migrated_accounts > 0);
    assert!(rep.total_balance_moved > 0);

    // Verify EVERY single account's exact balance & flags after rebalance!
    for &(aid, exp_bal) in &expected_balances {
        let acct = cluster.get_account(aid).unwrap();
        assert_eq!(
            acct.posted_balance().unwrap(),
            exp_bal,
            "balance mismatch for account {aid}"
        );
    }
    // Verify FROZEN account is STILL FROZEN on its new shard!
    let frozen_after = cluster.get_account(frozen_id).unwrap();
    assert!(frozen_after.flags.contains(AccountFlags::FROZEN));

    // Verify old-shard stubs of migrated accounts have 0 balance & `AccountFlags::MIGRATED`!
    let moved_acct_id = (20_000..20_032)
        .find(|&id| cluster.shard_of(id) >= 2)
        .expect("at least one savings account must have moved to shard 2 or 3");
    let old_owner = (bucket_of_account(moved_acct_id, 32) as usize) % 2;
    let old_stub = cluster.shard(old_owner).get_account(moved_acct_id).unwrap();
    assert!(old_stub.flags.contains(AccountFlags::MIGRATED));
    assert_eq!(old_stub.posted_balance().unwrap(), 0);
    // Direct transfer hitting old shard stub MUST be rejected with AccountMigrated!
    let stale_out = cluster
        .shard(old_owner)
        .submit_transfers(&[TransferInput {
            id: 999_001,
            debit_account_id: 1000 + old_owner as u128,
            credit_account_id: moved_acct_id,
            ledger_id: 1,
            amount: 500,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    assert!(matches!(
        stale_out[0],
        anvil::TransferOutcome::Rejected {
            code: ErrorCode::AccountMigrated,
            ..
        }
    ));

    // Bidirectional migration: move `moved_acct_id`'s bucket BACK to `old_owner`!
    let b = bucket_of_account(moved_acct_id, 32);
    let back_rep = cluster.migrate_bucket(b, old_owner).unwrap();
    assert!(back_rep.migrated_accounts >= 1);
    assert_eq!(cluster.shard_of(moved_acct_id), old_owner);
    assert_eq!(
        cluster
            .get_account(moved_acct_id)
            .unwrap()
            .posted_balance()
            .unwrap(),
        50_000
    );
    assert!(
        !cluster
            .get_account(moved_acct_id)
            .unwrap()
            .flags
            .contains(AccountFlags::MIGRATED)
    );

    // Verify Consolidated Global Trial Balance across ALL 4 shards:
    // Every shard locally balanced AND ∑TRANSIT_GL == 0 globally!
    let tb = cluster.consolidated_trial_balance().unwrap();
    assert_eq!(tb.shard_count, 4);
    assert!(tb.all_shards_locally_balanced);
    assert!(tb.all_globally_balanced);
    assert_eq!(tb.ledgers[0].transit_gl_posted_net, 0);
    assert_eq!(tb.ledgers[0].transit_gl_pending_net, 0);

    // Mid-migration crash recovery simulation!
    // Drop cluster, inject an interrupted `active_migration` into `cluster-topo.bin`
    // where bucket `b` is mid-move from `old_owner` -> shard 3, reopen cluster, run `recover_all()`!
    let crash_acct = cluster.get_account(moved_acct_id).unwrap();
    let mut topo = cluster.topology_snapshot();
    drop(cluster);

    let crash_epoch = topo.epoch + 1;
    let bucket_accts: Vec<MigratingAccountPlan> = svc0
        .client()
        .list_accounts()
        .unwrap()
        .into_iter()
        .chain(svc1.client().list_accounts().unwrap())
        .filter(|a| {
            !a.flags.contains(AccountFlags::IS_SYSTEM_GL)
                && !a.flags.contains(AccountFlags::SYSTEM_TRANSIT)
                && !a.flags.contains(AccountFlags::CLOSED)
                && !a.flags.contains(AccountFlags::MIGRATED)
                && bucket_of_account(a.id, 32) == b
        })
        .map(|a| MigratingAccountPlan {
            account_id: a.id,
            ledger_id: a.ledger_id,
            posted_balance: a.posted_balance().unwrap(),
            orig_flags: a.flags.bits(),
            accrued_interest_nano: a.accrued_interest_nano,
            last_accrual_day: a.last_accrual_day,
            last_fee_day: a.last_fee_day,
            daily_debit_day: a.daily_debit_day,
            daily_debit_used: a.daily_debit_used,
        })
        .collect();
    assert!(bucket_accts.iter().any(|p| p.account_id == crash_acct.id));

    topo.active_migration = Some(InFlightBucketMigration {
        migration_epoch: crash_epoch,
        bucket: b,
        source_shard: old_owner as u32,
        target_shard: 3,
        started_at_ns: 1,
        plans: bucket_accts,
    });
    topo.save(&coord_dir).unwrap();
    let loaded_topo = ClusterTopology::load(&coord_dir).unwrap().unwrap();
    assert!(loaded_topo.active_migration.is_some());

    // Reopen cluster after simulated router crash & recover!
    let recovered_cluster = ShardedCluster::new(
        vec![
            ShardEndpoint::local(svc0.client()),
            ShardEndpoint::local(svc1.client()),
            ShardEndpoint::local(svc2.client()),
            ShardEndpoint::local(svc3.client()),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 32 },
        Some(coord_dir.clone()),
        true,
    )
    .unwrap();
    let (_, _, mig_rep) = recovered_cluster.recover_all().unwrap();
    assert!(mig_rep.is_some());
    assert_eq!(recovered_cluster.shard_of(moved_acct_id), 3);
    assert_eq!(
        recovered_cluster
            .get_account(moved_acct_id)
            .unwrap()
            .posted_balance()
            .unwrap(),
        50_000
    );

    let tb_after = recovered_cluster.consolidated_trial_balance().unwrap();
    assert!(tb_after.all_shards_locally_balanced);
    assert!(tb_after.all_globally_balanced);
    assert_eq!(tb_after.ledgers[0].transit_gl_posted_net, 0);

    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    svc2.shutdown(false).unwrap();
    svc3.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&coord_dir);
    let _ = fs::remove_dir_all(&d0);
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
    let _ = fs::remove_dir_all(&d3);
}

// ============================================================================
// Test 3 (Point 2): Dedicated `RouterServer` (`anvil-router`), RBAC Plane
// Separation, Automatic Primary->Follower SyncQuorum Failover, & Admin API
// ============================================================================

#[test]
fn test_dedicated_router_auto_failover_and_admin_scaling() {
    let dir_s0p = tmp_dir("r_s0p");
    let dir_s0f = tmp_dir("r_s0f");
    let dir_s1p = tmp_dir("r_s1p");
    let dir_s2p = tmp_dir("r_s2p");
    let coord_dir = tmp_dir("r_coord");

    let shard_auth = AuthConfig {
        api_token: Some("internal-shard-api".to_string()),
        admin_token: Some("internal-shard-admin".to_string()),
        replication_token: Some("internal-repl-tok".to_string()),
    };

    // Shard 0 Primary (SyncQuorum RPO=0 requiring 1 follower!)
    let mut c0p = EngineConfig::durable(&dir_s0p);
    c0p.sync_policy = SyncPolicy::None;
    c0p.role = NodeRole::Primary { term: 1 };
    c0p.replication_policy = ReplicationPolicy {
        min_sync_replicas: 1,
        quorum_timeout: Duration::from_secs(5),
    };
    let svc_s0p = BankService::start(CoreBankEngine::open(c0p).unwrap(), 1024, 32).unwrap();
    let stop_s0p = Arc::new(AtomicBool::new(false));
    let mut bcfg_s0p = BinaryServerConfig::default();
    bcfg_s0p.auth = shard_auth.clone();
    let srv_s0p = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s0p.client(),
        Arc::clone(&stop_s0p),
        bcfg_s0p,
    )
    .unwrap();

    // Shard 0 Standby Follower streaming WAL from Primary via FollowerReplicator!
    let mut c0f = EngineConfig::durable(&dir_s0f);
    c0f.sync_policy = SyncPolicy::None;
    c0f.role = NodeRole::Follower { term: 1 };
    let svc_s0f = BankService::start(CoreBankEngine::open(c0f).unwrap(), 1024, 32).unwrap();
    let stop_s0f = Arc::new(AtomicBool::new(false));
    let mut bcfg_s0f = BinaryServerConfig::default();
    bcfg_s0f.auth = shard_auth.clone();
    let srv_s0f = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s0f.client(),
        Arc::clone(&stop_s0f),
        bcfg_s0f,
    )
    .unwrap();

    let repl_stop = Arc::new(AtomicBool::new(false));
    let repl_s0 = FollowerReplicator::start_with_auth(
        11,
        srv_s0p.local_addr(),
        svc_s0f.client(),
        Arc::clone(&repl_stop),
        None,
        None,
        Some("internal-repl-tok".to_string()),
    )
    .unwrap();

    // Shard 1 Primary
    let mut c1p = EngineConfig::durable(&dir_s1p);
    c1p.sync_policy = SyncPolicy::None;
    let svc_s1p = BankService::start(CoreBankEngine::open(c1p).unwrap(), 1024, 32).unwrap();
    let stop_s1p = Arc::new(AtomicBool::new(false));
    let mut bcfg_s1p = BinaryServerConfig::default();
    bcfg_s1p.auth = shard_auth.clone();
    let srv_s1p = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s1p.client(),
        Arc::clone(&stop_s1p),
        bcfg_s1p,
    )
    .unwrap();

    // Shard 2 Primary (standalone, added dynamically via HTTP Admin API later!)
    let mut c2p = EngineConfig::durable(&dir_s2p);
    c2p.sync_policy = SyncPolicy::None;
    let svc_s2p = BankService::start(CoreBankEngine::open(c2p).unwrap(), 1024, 32).unwrap();
    let stop_s2p = Arc::new(AtomicBool::new(false));
    let mut bcfg_s2p = BinaryServerConfig::default();
    bcfg_s2p.auth = shard_auth;
    let srv_s2p = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc_s2p.client(),
        Arc::clone(&stop_s2p),
        bcfg_s2p,
    )
    .unwrap();

    // Build ShardedCluster where Shard 0 has HA replicas `[s0p, s0f]`
    let cluster = Arc::new(
        ShardedCluster::new(
            vec![
                ShardEndpoint::remote_with_config(
                    RemoteShardConfig::ha(vec![srv_s0p.local_addr(), srv_s0f.local_addr()])
                        .with_auth_token("internal-shard-admin"),
                )
                .unwrap(),
                ShardEndpoint::remote_with_config(
                    RemoteShardConfig::single(srv_s1p.local_addr())
                        .with_auth_token("internal-shard-admin"),
                )
                .unwrap(),
            ],
            ShardStrategy::VirtualBuckets { num_buckets: 16 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );

    // Start dedicated `RouterServer` (`anvil-router`) with SEPARATE client RBAC tokens!
    let router_stop = Arc::new(AtomicBool::new(false));
    let router_cfg = RouterServerConfig {
        auth: AuthConfig {
            api_token: Some("external-client-tok".to_string()),
            admin_token: Some("cluster-admin-tok".to_string()),
            replication_token: None,
        },
        allow_admin_routes: true,
        recovery_interval: Some(Duration::from_millis(200)),
        health_check_interval: Some(Duration::from_millis(100)),
        shard_auth_token: Some("internal-shard-admin".to_string()),
        ..RouterServerConfig::default()
    };
    let router = RouterServer::start(
        "127.0.0.1:0",
        Arc::clone(&cluster),
        Arc::clone(&router_stop),
        router_cfg,
    )
    .unwrap();
    let raddr = router.local_addr();

    // 1. Public /health works; protected endpoints enforce RBAC!
    let (st, _) = send_http(raddr, "GET", "/health", None, None);
    assert_eq!(st, 200);
    let (st, _) = send_http(raddr, "GET", "/v1/cluster/topology", None, None);
    assert_eq!(st, 401);
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/admin/rebalance",
        Some("external-client-tok"),
        Some("{}"),
    );
    assert_eq!(st, 403);

    // 2. Admin sets up ledger & Vault GL (regular API client MUST be 403 on both!),
    // then external client creates regular accounts & executes cross-shard transfers!
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/ledgers",
        Some("external-client-tok"),
        Some(r#"{"ledger_id":1,"currency":"IDR"}"#),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/ledgers",
        Some("cluster-admin-tok"),
        Some(r#"{"ledger_id":1,"currency":"IDR"}"#),
    );
    assert_eq!(st, 201);

    // Pick one account that lands on Shard 0 and one that lands on Shard 1!
    let mut acct_s0 = None;
    let mut acct_s1 = None;
    for candidate in 1000u128..1200 {
        match cluster.shard_of(candidate) {
            0 if acct_s0.is_none() => acct_s0 = Some(candidate),
            1 if acct_s1.is_none() => acct_s1 = Some(candidate),
            _ => {}
        }
        if acct_s0.is_some() && acct_s1.is_some() {
            break;
        }
    }
    let alice = acct_s0.unwrap();
    let bob = acct_s1.unwrap();

    // Create Vault GL on Shard 0: MUST be 403 for API client, 201 for Admin!
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/accounts",
        Some("external-client-tok"),
        Some(&format!(
            r#"{{"id":100,"ledger_id":1,"account_type":"ASSET","flags":{},"shard_id":0,"name":"VAULT0"}}"#,
            AccountFlags::IS_SYSTEM_GL.bits()
        )),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/accounts",
        Some("cluster-admin-tok"),
        Some(&format!(
            r#"{{"id":100,"ledger_id":1,"account_type":"ASSET","flags":{},"shard_id":0,"name":"VAULT0"}}"#,
            AccountFlags::IS_SYSTEM_GL.bits()
        )),
    );
    assert_eq!(st, 201);
    for (aid, name) in [(alice, "ALICE"), (bob, "BOB")] {
        let (st, _) = send_http(
            raddr,
            "POST",
            "/v1/accounts",
            Some("external-client-tok"),
            Some(&format!(
                r#"{{"id":"{aid}","ledger_id":1,"account_type":"LIABILITY","name":"{name}"}}"#
            )),
        );
        assert_eq!(st, 201);
    }

    // Seed Alice with 100_000 (on Shard 0, SyncQuorum replicated to Follower s0f!)
    cluster
        .shard(0)
        .submit_transfers(&[TransferInput {
            id: 10,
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

    // Cross-shard 2PC transfer via Router HTTP using ONLY external client token!
    let (st, body) = send_http(
        raddr,
        "POST",
        "/v1/transfers",
        Some("external-client-tok"),
        Some(&format!(
            r#"{{"id":"20","debit_account_id":"{alice}","credit_account_id":"{bob}","ledger_id":1,"amount":"30000"}}"#
        )),
    );
    assert_eq!(st, 200, "got: {body}");
    assert!(body.contains("cross_shard_committed"), "got: {body}");

    // Client still CANNOT directly touch TRANSIT_GL via router!
    let transit = transit_gl_account_id(1);
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/transfers",
        Some("external-client-tok"),
        Some(&format!(
            r#"{{"id":"21","debit_account_id":"{transit}","credit_account_id":"{alice}","ledger_id":1,"amount":"999"}}"#
        )),
    );
    assert_eq!(st, 403);

    // 3. CHAOS FAILURE: KILL Shard 0 Primary (`srv_s0p` + `svc_s0p`)!
    srv_s0p.stop();
    svc_s0p.shutdown(false).unwrap();
    repl_s0.stop();

    // Wait for RouterServer's background health monitor to automatically promote Follower s0f!
    // Also verify `GET /v1/cluster/topology` is now Admin-only (R2-P2-01).
    let (st_client_topo, _) = send_http(
        raddr,
        "GET",
        "/v1/cluster/topology",
        Some("external-client-tok"),
        None,
    );
    assert_eq!(st_client_topo, 403);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut failed_over = false;
    while Instant::now() < deadline {
        let (st, topo_body) = send_http(
            raddr,
            "GET",
            "/v1/cluster/topology",
            Some("cluster-admin-tok"),
            None,
        );
        if st == 200 && topo_body.contains(r#""active_primary_idx":1"#) {
            failed_over = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        failed_over,
        "RouterServer did not automatically fail over Shard 0 Primary -> Follower!"
    );

    // 4. Verify ZERO data loss & live cross-shard 2PC succeeds on the newly promoted Shard 0!
    let (st, alice_json) = send_http(
        raddr,
        "GET",
        &format!("/v1/accounts/{alice}"),
        Some("external-client-tok"),
        None,
    );
    assert_eq!(st, 200);
    assert!(
        alice_json.contains(r#""posted_balance":"70000""#),
        "expected Alice balance 70000 after RPO=0 failover, got: {alice_json}"
    );

    let (st, body2) = send_http(
        raddr,
        "POST",
        "/v1/transfers",
        Some("external-client-tok"),
        Some(&format!(
            r#"{{"id":"30","debit_account_id":"{alice}","credit_account_id":"{bob}","ledger_id":1,"amount":"25000"}}"#
        )),
    );
    assert_eq!(st, 200, "post-failover 2PC failed: {body2}");
    assert!(body2.contains("cross_shard_committed"), "got: {body2}");

    // 5. Online cluster expansion + rebalance via Router Admin HTTP API!
    let (st, add_body) = send_http(
        raddr,
        "POST",
        "/v1/admin/shards",
        Some("cluster-admin-tok"),
        Some(&format!(r#"{{"addr":"{}"}}"#, srv_s2p.local_addr())),
    );
    assert_eq!(st, 201, "add shard failed: {add_body}");
    assert!(add_body.contains(r#""shard_id":2"#), "got: {add_body}");

    let (st, reb_body) = send_http(
        raddr,
        "POST",
        "/v1/admin/rebalance",
        Some("cluster-admin-tok"),
        Some("{}"),
    );
    assert_eq!(st, 200, "rebalance failed: {reb_body}");
    assert!(
        reb_body.contains(r#""per_shard_bucket_counts":[6,5,5]"#),
        "got: {reb_body}"
    );

    // 6. Verify final Consolidated Global Trial Balance across all 3 shards!
    let (st, tb_body) = send_http(
        raddr,
        "GET",
        "/v1/trial-balance",
        Some("external-client-tok"),
        None,
    );
    assert_eq!(st, 200, "trial balance failed: {tb_body}");
    assert!(tb_body.contains(r#""shard_count":3"#), "got: {tb_body}");
    assert!(
        tb_body.contains(r#""all_shards_locally_balanced":true"#),
        "got: {tb_body}"
    );
    assert!(
        tb_body.contains(r#""all_globally_balanced":true"#),
        "got: {tb_body}"
    );
    assert!(
        tb_body.contains(r#""transit_gl_posted_net":"0""#),
        "got: {tb_body}"
    );

    // Verify exact final balances of Alice (45_000) & Bob (55_000) wherever they migrated!
    let (st, a_final) = send_http(
        raddr,
        "GET",
        &format!("/v1/accounts/{alice}"),
        Some("external-client-tok"),
        None,
    );
    assert_eq!(st, 200);
    assert!(
        a_final.contains(r#""posted_balance":"45000""#),
        "got: {a_final}"
    );

    let (st, b_final) = send_http(
        raddr,
        "GET",
        &format!("/v1/accounts/{bob}"),
        Some("external-client-tok"),
        None,
    );
    assert_eq!(st, 200);
    assert!(
        b_final.contains(r#""posted_balance":"55000""#),
        "got: {b_final}"
    );

    router.stop();
    srv_s0f.stop();
    srv_s1p.stop();
    srv_s2p.stop();
    svc_s0f.shutdown(false).unwrap();
    svc_s1p.shutdown(false).unwrap();
    svc_s2p.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir_s0p);
    let _ = fs::remove_dir_all(&dir_s0f);
    let _ = fs::remove_dir_all(&dir_s1p);
    let _ = fs::remove_dir_all(&dir_s2p);
    let _ = fs::remove_dir_all(&coord_dir);
}
