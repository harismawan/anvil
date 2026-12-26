//! Anvil Core Banking CLI — live binary client & offline cryptographic WAL auditor.

use anvil::storage::snapshot::load_latest_snapshot;
use anvil::storage::wal::{GENESIS_HASH, Wal};
use anvil::{
    AccountFlags, AccountType, BinaryClient, CreateAccountInput, CreateCustomerInput,
    CreateProductInput, Currency, CustomerType, DayCountConvention, EodOptions, FixedStr, KycTier,
    NetEndpoint, ProductCategory, TransferFlags, TransferInput, build_client_tls_config,
    hex_encode, transfer_code,
};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Duration;

fn print_help() {
    eprintln!(
        "Anvil Core Banking CLI\n\
         \n\
         Usage: anvil-cli [--addr HOST:PORT] [--tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--tls-server-name NAME] <COMMAND> [ARGS...]\n\
         Default --addr: 127.0.0.1:7000 (Binary TCP)\n\
         \n\
         Commands:\n\
           ping\n\
           metrics\n\
           trial-balance\n\
           snapshot\n\
           register-ledger <ledger_id> <IDR|USD|EUR|SGD|JPY|GBP>\n\
           create-customer <id> <name> [BASIC|FULL|ENHANCED] [daily_limit]\n\
           get-customer <id>\n\
           create-account <id> <ledger_id> <ASSET|LIABILITY|EQUITY|REVENUE|EXPENSE> [customer_id] [product_id] [name]\n\
           get-account <id>\n\
           transfer <tx_id> <debit_id> <credit_id> <ledger_id> <amount> [memo]\n\
           eod <business_day> [--capitalize] [--fees] [--no-snapshot]\n\
           spill [retain_recent]\n\
           compact\n\
           prune-wal\n\
           promote <new_term>\n\
           demo-seed\n\
           audit <data_dir>     (offline cryptographic verification of snapshot + WAL hash chain)\n\
         \n\
         Environment Variables:\n\
           ANVIL_AUTH_TOKEN     Optional Binary TCP RBAC token (client or admin)"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }

    let mut addr = String::from("127.0.0.1:7000");
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_sni: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--addr" => {
                addr = args
                    .get(idx + 1)
                    .unwrap_or_else(|| die("--addr requires HOST:PORT"))
                    .clone();
                idx += 2;
            }
            "--tls-ca" => {
                tls_ca = Some(PathBuf::from(
                    args.get(idx + 1)
                        .unwrap_or_else(|| die("--tls-ca requires PEM path")),
                ));
                idx += 2;
            }
            "--tls-cert" => {
                tls_cert = Some(PathBuf::from(
                    args.get(idx + 1)
                        .unwrap_or_else(|| die("--tls-cert requires PEM path")),
                ));
                idx += 2;
            }
            "--tls-key" => {
                tls_key = Some(PathBuf::from(
                    args.get(idx + 1)
                        .unwrap_or_else(|| die("--tls-key requires PEM path")),
                ));
                idx += 2;
            }
            "--tls-server-name" => {
                tls_sni = Some(
                    args.get(idx + 1)
                        .unwrap_or_else(|| die("--tls-server-name requires value"))
                        .clone(),
                );
                idx += 2;
            }
            _ => break,
        }
    }

    let Some(cmd) = args.get(idx).map(|s| s.as_str()) else {
        print_help();
        process::exit(2);
    };
    let rest = &args[idx + 1..];

    if cmd == "audit" {
        let dir = rest.first().unwrap_or_else(|| {
            eprintln!("usage: anvil-cli audit <data_dir>");
            process::exit(2);
        });
        run_offline_audit(Path::new(dir));
        return;
    }

    let client_id = match (tls_cert.as_deref(), tls_key.as_deref()) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => die("--tls-cert and --tls-key must be set together"),
    };
    if (client_id.is_some() || tls_sni.is_some()) && tls_ca.is_none() {
        die::<_, ()>("--tls-ca is required when specifying --tls-cert or --tls-server-name");
    }

    let endpoint = NetEndpoint::parse(&addr).unwrap_or_else(die);
    let mut client = if let Some(ca) = tls_ca.as_deref() {
        let tls_cfg = build_client_tls_config(Some(ca), client_id).unwrap_or_else(die);
        BinaryClient::connect_tls_endpoint(
            &endpoint,
            tls_sni.as_deref(),
            tls_cfg,
            Duration::from_secs(5),
            Duration::from_secs(30),
            None,
        )
        .unwrap_or_else(|e| {
            eprintln!("error: failed to connect via TLS to {endpoint}: {e}");
            process::exit(1);
        })
    } else {
        BinaryClient::connect_endpoint(
            &endpoint,
            Duration::from_secs(5),
            Duration::from_secs(30),
            None,
        )
        .unwrap_or_else(|e| {
            eprintln!("error: failed to connect to {endpoint}: {e}");
            process::exit(1);
        })
    };
    if let Ok(tok) = env::var("ANVIL_AUTH_TOKEN")
        && !tok.is_empty()
    {
        client.authenticate(&tok).unwrap_or_else(die);
    }

    match cmd {
        "ping" => {
            client.ping().unwrap_or_else(die);
            println!("PONG ({addr})");
        }
        "metrics" => {
            let m = client.metrics().unwrap_or_else(die);
            println!(
                "role:                    {} (term={})",
                if m.role_is_primary {
                    "PRIMARY"
                } else {
                    "FOLLOWER"
                },
                m.term
            );
            println!("last_lsn:                {}", m.last_lsn);
            println!("head_hash:               {}", hex_encode(&m.head_hash));
            println!("ledgers:                 {}", m.ledger_count);
            println!("customers:               {}", m.customer_count);
            println!("products:                {}", m.product_count);
            println!("accounts:                {}", m.account_count);
            println!(
                "transfers_total:         {} (hot={} cold={} evicted_cdc={})",
                m.transfer_count,
                m.hot_transfer_count,
                m.cold_transfer_count,
                m.evicted_transfer_count
            );
            println!(
                "cold_sstables:           {} (index_ram={} bytes)",
                m.cold_table_count, m.cold_index_memory_bytes
            );
            println!(
                "cdc_checkpoint:          acked_lsn={} evicted_through_lsn={}",
                m.cdc_acked_lsn, m.evicted_through_lsn
            );
            println!("open_pending:            {}", m.open_pending_count);
            println!("wal_batches_committed:   {}", m.wal_batches_committed);
            println!("group_commits_merged:    {}", m.group_commits_merged);
            println!("snapshots_created:       {}", m.snapshots_created);
        }
        "trial-balance" => {
            let tb = client.trial_balance().unwrap_or_else(die);
            println!(
                "Trial Balance as_of_lsn={} all_balanced={}",
                tb.as_of_lsn, tb.all_balanced
            );
            for l in tb.ledgers {
                println!(
                    "  Ledger {} ({}): accounts={} posted_D={} posted_C={} pending_D={} pending_C={} | A+E={} == L+Eq+R={} [{}]",
                    l.ledger_id,
                    l.currency,
                    l.account_count,
                    l.currency.format_amount(l.total_debits_posted),
                    l.currency.format_amount(l.total_credits_posted),
                    l.currency.format_amount(l.total_debits_pending),
                    l.currency.format_amount(l.total_credits_pending),
                    l.currency
                        .format_signed(l.assets_net.saturating_add(l.expenses_net)),
                    l.currency.format_signed(
                        l.liabilities_net
                            .saturating_add(l.equity_net)
                            .saturating_add(l.revenue_net),
                    ),
                    if l.is_balanced() {
                        "BALANCED"
                    } else {
                        "IMBALANCED!"
                    }
                );
            }
        }
        "snapshot" => {
            let path = client.create_snapshot().unwrap_or_else(die);
            println!("Snapshot created: {path}");
        }
        "register-ledger" => {
            if rest.len() < 2 {
                eprintln!("usage: register-ledger <ledger_id> <currency>");
                process::exit(2);
            }
            let lid: u32 = rest[0].parse().unwrap_or_else(|_| die("invalid ledger_id"));
            let cur = Currency::from_code(&rest[1]).unwrap_or_else(die);
            client.register_ledger(lid, cur).unwrap_or_else(die);
            println!("Registered ledger {lid} ({cur})");
        }
        "create-customer" => {
            if rest.len() < 2 {
                eprintln!("usage: create-customer <id> <name> [kyc_tier] [daily_limit]");
                process::exit(2);
            }
            let id: u128 = rest[0]
                .parse()
                .unwrap_or_else(|_| die("invalid customer id"));
            let name = FixedStr::from_str_checked(&rest[1]).unwrap_or_else(die);
            let kyc = rest
                .get(2)
                .map(|s| KycTier::from_str(s).unwrap_or_else(die))
                .unwrap_or(KycTier::Basic);
            let daily_limit: u128 = rest
                .get(3)
                .map(|s| s.parse().unwrap_or_else(|_| die("invalid daily_limit")))
                .unwrap_or(0);
            let c = client
                .create_customer(&CreateCustomerInput {
                    id,
                    customer_type: CustomerType::Individual,
                    kyc_tier: kyc,
                    name,
                    external_ref: FixedStr::empty(),
                    daily_debit_limit: daily_limit,
                })
                .unwrap_or_else(die);
            println!(
                "Created customer {} ({}, kyc={:?})",
                c.id, c.name, c.kyc_tier
            );
        }
        "get-customer" => {
            let id: u128 = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("usage: get-customer <id>"));
            let c = client.get_customer(id).unwrap_or_else(die);
            println!("{c:#?}");
        }
        "create-account" => {
            if rest.len() < 3 {
                eprintln!(
                    "usage: create-account <id> <ledger_id> <ASSET|LIABILITY|EQUITY|REVENUE|EXPENSE> [customer_id] [product_id] [name]"
                );
                process::exit(2);
            }
            let id: u128 = rest[0]
                .parse()
                .unwrap_or_else(|_| die("invalid account id"));
            let ledger_id: u32 = rest[1].parse().unwrap_or_else(|_| die("invalid ledger_id"));
            let account_type = AccountType::from_str(&rest[2]).unwrap_or_else(die);
            let customer_id: u128 = match rest.get(3) {
                Some(s) => s
                    .parse()
                    .unwrap_or_else(|_| die(format!("invalid customer_id '{s}'"))),
                None => 0,
            };
            let product_id: u32 = match rest.get(4) {
                Some(s) => s
                    .parse()
                    .unwrap_or_else(|_| die(format!("invalid product_id '{s}'"))),
                None => 0,
            };
            let name = FixedStr::from_str_trunc(rest.get(5).map(|s| s.as_str()).unwrap_or(""));
            let flags = match account_type {
                AccountType::Liability if customer_id != 0 => {
                    AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS
                }
                _ => AccountFlags::NONE,
            };
            let a = client
                .create_account(&CreateAccountInput {
                    id,
                    customer_id,
                    ledger_id,
                    product_id,
                    account_type,
                    flags,
                    overdraft_limit: None,
                    min_balance: None,
                    max_single_debit: None,
                    code: 0,
                    name,
                })
                .unwrap_or_else(die);
            println!(
                "Created account {} ({:?}, ledger={})",
                a.id, a.account_type, a.ledger_id
            );
        }
        "get-account" => {
            let id: u128 = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("usage: get-account <id>"));
            let a = client.get_account(id).unwrap_or_else(die);
            println!("Account {} ({}):", a.id, a.name);
            println!(
                "  type={:?} ledger={} customer={} product={}",
                a.account_type, a.ledger_id, a.customer_id, a.product_id
            );
            println!(
                "  posted_balance={} available_balance={}",
                a.posted_balance().unwrap_or(0),
                a.available_balance().unwrap_or(0)
            );
            println!(
                "  debits_posted={} credits_posted={} debits_pending={} credits_pending={}",
                a.balances.debits_posted,
                a.balances.credits_posted,
                a.balances.debits_pending,
                a.balances.credits_pending
            );
            println!(
                "  accrued_interest_nano={} last_accrual_day={}",
                a.accrued_interest_nano, a.last_accrual_day
            );
        }
        "transfer" => {
            if rest.len() < 5 {
                eprintln!(
                    "usage: transfer <tx_id> <debit_id> <credit_id> <ledger_id> <amount> [memo]"
                );
                process::exit(2);
            }
            let input = TransferInput {
                id: rest[0].parse().unwrap_or_else(|_| die("invalid tx_id")),
                debit_account_id: rest[1].parse().unwrap_or_else(|_| die("invalid debit_id")),
                credit_account_id: rest[2].parse().unwrap_or_else(|_| die("invalid credit_id")),
                ledger_id: rest[3].parse().unwrap_or_else(|_| die("invalid ledger_id")),
                amount: rest[4].parse().unwrap_or_else(|_| die("invalid amount")),
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::STANDARD,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc(rest.get(5).map(|s| s.as_str()).unwrap_or("")),
            };
            let out = client.submit_transfers(&[input]).unwrap_or_else(die);
            println!("{out:#?}");
        }
        "eod" => {
            let day: u32 = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| {
                    die("usage: eod <business_day> [--capitalize] [--fees] [--no-snapshot]")
                });
            let mut opts = EodOptions::standard_daily(day);
            for flag in &rest[1..] {
                match flag.as_str() {
                    "--capitalize" => opts.capitalize_interest = true,
                    "--fees" => opts.collect_maintenance_fees = true,
                    "--no-snapshot" => opts.create_snapshot = false,
                    other => die(format!("unknown eod flag '{other}'")),
                }
            }
            let rep = client.run_eod(opts).unwrap_or_else(die);
            println!("{rep:#?}");
        }
        "spill" => {
            let retain: u64 = match rest.first() {
                Some(s) => s
                    .parse()
                    .unwrap_or_else(|_| die(format!("invalid retain_recent '{s}'"))),
                None => 0,
            };
            let spilled = client.spill_cold_storage(retain).unwrap_or_else(die);
            println!(
                "Spilled {spilled} settled transfers to Cold SSTable (retained {retain} hot)."
            );
        }
        "compact" => match client.compact_cold_storage().unwrap_or_else(die) {
            Some(id) => println!("Compacted all Cold SSTables into cold-{id:08}.sst"),
            None => println!("No compaction needed (<= 1 Cold SSTable)."),
        },
        "prune-wal" => {
            let pruned = client.prune_wal().unwrap_or_else(die);
            println!("Pruned {pruned} superseded WAL segments.");
        }
        "promote" => {
            let term: u64 = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("usage: promote <new_term>"));
            client.promote_to_primary(term).unwrap_or_else(die);
            println!("Promoted node to PRIMARY at term={term}.");
        }
        "demo-seed" => run_demo_seed(&mut client),
        other => {
            eprintln!("error: unknown command '{other}'");
            print_help();
            process::exit(2);
        }
    }
}

fn run_offline_audit(dir: &Path) {
    println!("=== Anvil Offline Cryptographic Audit ===");
    println!("Data dir: {}", dir.display());

    let (anchor_lsn, anchor_hash) = match load_latest_snapshot(dir) {
        Ok(Some(snap)) => {
            println!(
                "Snapshot: VERIFIED (lsn={}, accounts={}, transfers={}, chain_hash={})",
                snap.lsn,
                snap.accounts.len(),
                snap.transfers.len(),
                hex_encode(&snap.chain_hash)
            );
            (snap.lsn, snap.chain_hash)
        }
        Ok(None) => {
            println!("Snapshot: none (auditing WAL from Genesis)");
            (0, GENESIS_HASH)
        }
        Err(e) => {
            eprintln!("AUDIT FAILED — corrupt snapshot: {e}");
            process::exit(1);
        }
    };

    match Wal::verify_directory(dir, anchor_lsn, anchor_hash) {
        Ok(rep) => {
            println!(
                "WAL:      VERIFIED ({} segments, {} post-anchor records, LSN {}..={}, head_hash={})",
                rep.segments_checked,
                rep.records_verified,
                rep.first_lsn,
                rep.last_lsn,
                hex_encode(&rep.head_hash)
            );
            println!("AUDIT RESULT: PASS (CRC32C + SHA-256 chain unbroken)");
        }
        Err(e) => {
            eprintln!("AUDIT FAILED — WAL tamper/corruption detected: {e}");
            process::exit(1);
        }
    }
}

fn run_demo_seed(client: &mut BinaryClient) {
    println!("Seeding retail bank demo in IDR (Ledger 1)...");
    client.register_ledger(1, Currency::IDR).unwrap_or_else(die);

    // Bank GL accounts
    for (id, ty, code, name) in [
        (1001u128, AccountType::Asset, 1001u16, "GL Cash Vault IDR"),
        (4001u128, AccountType::Revenue, 4001u16, "GL Fee Income IDR"),
        (
            5001u128,
            AccountType::Expense,
            5001u16,
            "GL Interest Expense IDR",
        ),
    ] {
        client
            .create_account(&CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: ty,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap_or_else(die);
    }

    // Retail Savings Product (3.65% p.a. ACT/365, Rp 2,500 transfer fee)
    client
        .create_product(&CreateProductInput {
            id: 100,
            code: FixedStr::from_str_trunc("SAV-IDR-STD"),
            name: FixedStr::from_str_trunc("Tabungan Anvil IDR"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            annual_interest_rate_ppm: 36_500, // 3.65% p.a.
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 1_000_000, // Rp 10,000.00
            monthly_maintenance_fee: 1_000_000,  // Rp 10,000.00
            transfer_fee_flat: 250_000,          // Rp 2,500.00
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            default_overdraft_limit: 0,
            min_balance: 5_000_000,          // Rp 50,000.00
            max_single_debit: 5_000_000_000, // Rp 50,000,000.00
            interest_gl_account_id: 5001,
            fee_income_gl_account_id: 4001,
        })
        .unwrap_or_else(die);

    for (cid, name, ext) in [
        (10_001u128, "Budi Santoso", "NIK-3171010101900001"),
        (10_002u128, "Siti Rahma", "NIK-3171020202920002"),
    ] {
        client
            .create_customer(&CreateCustomerInput {
                id: cid,
                customer_type: CustomerType::Individual,
                kyc_tier: KycTier::Full,
                name: FixedStr::from_str_trunc(name),
                external_ref: FixedStr::from_str_trunc(ext),
                daily_debit_limit: 10_000_000_000, // Rp 100,000,000.00
            })
            .unwrap_or_else(die);
    }

    for (aid, cid, name) in [
        (200_001u128, 10_001u128, "Tabungan Budi"),
        (200_002u128, 10_002u128, "Tabungan Siti"),
    ] {
        client
            .create_account(&CreateAccountInput {
                id: aid,
                customer_id: cid,
                ledger_id: 1,
                product_id: 100,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap_or_else(die);
    }

    // Cash deposit Rp 10,000,000.00 to Budi + Rp 1,500,000.00 transfer Budi -> Siti
    let txs = vec![
        TransferInput {
            id: 900_001,
            debit_account_id: 1001,
            credit_account_id: 200_001,
            ledger_id: 1,
            amount: 1_000_000_000, // Rp 10,000,000.00
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Initial cash deposit"),
        },
        TransferInput {
            id: 900_002,
            debit_account_id: 200_001,
            credit_account_id: 200_002,
            ledger_id: 1,
            amount: 150_000_000, // Rp 1,500,000.00
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Transfer ke Siti"),
        },
    ];
    let outcomes = client.submit_transfers(&txs).unwrap_or_else(die);
    println!("Committed {} demo transfers.", outcomes.len());

    let budi = client.get_account(200_001).unwrap_or_else(die);
    let siti = client.get_account(200_002).unwrap_or_else(die);
    let tb = client.trial_balance().unwrap_or_else(die);
    println!(
        "  Budi balance: IDR {} | Siti balance: IDR {} | Trial Balance: {}",
        Currency::IDR.format_signed(budi.posted_balance().unwrap()),
        Currency::IDR.format_signed(siti.posted_balance().unwrap()),
        if tb.all_balanced {
            "BALANCED"
        } else {
            "IMBALANCED!"
        }
    );
}

fn die<T: std::fmt::Display, R>(msg: T) -> R {
    eprintln!("error: {msg}");
    process::exit(1);
}
