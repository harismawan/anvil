//! Anvil Elastic Sharded Cluster Coordinator CLI (`anvil-cluster`).
//!
//! Routes accounts across N independent (optionally HA-replicated, TLS 1.3 + RBAC secured)
//! `anvil-server` shards, supports Virtual-Bucket online `add-shard` / `rebalance` /
//! `migrate-bucket` / `failover`, executes 1-hop intra-shard OR crash-safe ACID 2PC
//! cross-shard transfers, and audits the Consolidated Global Trial Balance.

use anvil::{
    AccountFlags, AccountType, CreateAccountInput, Currency, DEFAULT_VIRTUAL_BUCKETS, FixedStr,
    NetEndpoint, RemoteShardConfig, RemoteShardTemplate, ShardEndpoint, ShardStrategy,
    ShardedCluster, TransferFlags, TransferInput, build_client_tls_config, transfer_code,
};
use std::env;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;

fn print_help() {
    eprintln!(
        "Anvil Elastic Sharded Cluster Coordinator CLI\n\
         \n\
         Usage: anvil-cluster --shards GROUP0,GROUP1,... [OPTIONS] <COMMAND>\n\
         \n\
         Shard Group Format: HOST:PORT[+FOLLOWER_HOST:PORT,...] (comma-separated per shard)\n\
         \n\
         Options:\n\
           --coord-dir PATH              Coordinator WAL & topology dir (default ./anvil-coord)\n\
           --strategy STR                virtual-buckets | modulo | hash (default modulo)\n\
           --virtual-buckets N           Bucket count for virtual-buckets (default 1024)\n\
           --tls-ca PATH                 Verify backend shard TLS 1.3 certs against CA PEM\n\
           --tls-cert PATH               Optional client cert PEM for backend shard mTLS\n\
           --tls-key PATH                Optional client key PEM for backend shard mTLS\n\
           --tls-server-name NAME        TLS SNI server name (default localhost)\n\
           (Auth token read from env ANVIL_SHARD_ADMIN_TOKEN or ANVIL_ADMIN_TOKEN)\n\
         \n\
         Commands:\n\
           register-ledger <ledger_id> <IDR|USD|EUR|SGD|JPY|GBP>\n\
           create-account <id> <ledger_id> <ASSET|LIABILITY|EQUITY|REVENUE|EXPENSE> [name]\n\
           get-account <id>\n\
           transfer <tx_id> <debit_id> <credit_id> <ledger_id> <amount> [memo]\n\
           trial-balance          (Consolidated Global Trial Balance proving ∑TransitGL == 0)\n\
           topology               (Inspect epoch, shards, active primary & virtual bucket counts)\n\
           add-shard <HOST:PORT[+FOLLOWER,...]>\n\
           rebalance              (Online zero-downtime virtual-bucket rebalancing)\n\
           migrate-bucket <bucket> <target_shard>\n\
           failover <shard_id> [--force]\n\
           recover                (Resolve interrupted 2PC & bucket migrations)"
    );
}

fn parse_shard_group(
    raw: &str,
    tls: &Option<Arc<rustls::ClientConfig>>,
    sni: &Option<String>,
    token: &Option<String>,
) -> ShardEndpoint {
    let mut eps: Vec<NetEndpoint> = Vec::new();
    for tok in raw.split('+') {
        let ep = NetEndpoint::parse(tok.trim()).unwrap_or_else(die);
        eps.push(ep);
    }
    let mut cfg = RemoteShardConfig::ha_endpoints(eps);
    if let Some(t) = tls {
        cfg = cfg.with_tls_opt_sni(Arc::clone(t), sni.clone());
    }
    if let Some(tok) = token {
        cfg = cfg.with_auth_token(tok.clone());
    }
    ShardEndpoint::remote_with_config(cfg).unwrap_or_else(die)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }

    let mut shard_groups_raw: Vec<String> = Vec::new();
    let mut coord_dir: Option<PathBuf> = Some(PathBuf::from("./anvil-coord"));
    let mut strategy_name = "modulo".to_string();
    let mut virtual_buckets: u16 = DEFAULT_VIRTUAL_BUCKETS;
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_sni: Option<String> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--shards" => {
                i += 1;
                let raw = args
                    .get(i)
                    .unwrap_or_else(|| die("--shards requires comma-separated shard group list"));
                for group in raw.split(',') {
                    shard_groups_raw.push(group.trim().to_string());
                }
                i += 1;
            }
            "--coord-dir" => {
                i += 1;
                coord_dir = Some(PathBuf::from(
                    args.get(i)
                        .unwrap_or_else(|| die("--coord-dir requires path")),
                ));
                i += 1;
            }
            "--strategy" => {
                i += 1;
                strategy_name = args
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| die("--strategy requires value"));
                i += 1;
            }
            "--virtual-buckets" => {
                i += 1;
                virtual_buckets = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("invalid --virtual-buckets"));
                i += 1;
            }
            "--tls-ca" => {
                i += 1;
                tls_ca = Some(PathBuf::from(
                    args.get(i).unwrap_or_else(|| die("--tls-ca requires path")),
                ));
                i += 1;
            }
            "--tls-cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(
                    args.get(i)
                        .unwrap_or_else(|| die("--tls-cert requires path")),
                ));
                i += 1;
            }
            "--tls-key" => {
                i += 1;
                tls_key = Some(PathBuf::from(
                    args.get(i)
                        .unwrap_or_else(|| die("--tls-key requires path")),
                ));
                i += 1;
            }
            "--tls-server-name" => {
                i += 1;
                tls_sni = Some(
                    args.get(i)
                        .cloned()
                        .unwrap_or_else(|| die("--tls-server-name requires value")),
                );
                i += 1;
            }
            _ => break,
        }
    }

    if shard_groups_raw.is_empty() {
        eprintln!("error: --shards is required");
        print_help();
        process::exit(2);
    }
    let Some(cmd) = args.get(i).map(|s| s.as_str()) else {
        print_help();
        process::exit(2);
    };
    let rest = &args[i + 1..];

    let strategy = match strategy_name.as_str() {
        "modulo" => ShardStrategy::Modulo,
        "hash" => ShardStrategy::Hash,
        "virtual-buckets" | "virtual_buckets" | "vbucket" => ShardStrategy::VirtualBuckets {
            num_buckets: virtual_buckets,
        },
        other => die(format!("unknown strategy '{other}'")),
    };

    let client_id = match (tls_cert.as_deref(), tls_key.as_deref()) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => die("--tls-cert and --tls-key must be specified together"),
    };
    if (client_id.is_some() || tls_sni.is_some()) && tls_ca.is_none() {
        die::<_, ()>("--tls-ca is required whenever --tls-cert/--tls-server-name is specified");
    }
    let tls_cfg = tls_ca
        .as_deref()
        .map(|ca| build_client_tls_config(Some(ca), client_id).unwrap_or_else(die));
    let env_non_empty = |k: &str| env::var(k).ok().filter(|s| !s.is_empty());
    let auth_token =
        env_non_empty("ANVIL_SHARD_ADMIN_TOKEN").or_else(|| env_non_empty("ANVIL_ADMIN_TOKEN"));

    let endpoints: Vec<ShardEndpoint> = shard_groups_raw
        .iter()
        .map(|g| parse_shard_group(g, &tls_cfg, &tls_sni, &auth_token))
        .collect();
    let tmpl = RemoteShardTemplate {
        tls: tls_cfg.clone(),
        server_name: tls_sni.clone(),
        auth_token: auth_token.clone(),
        allowed_ips: None,
    };
    let cluster =
        ShardedCluster::open_with_remote_template(endpoints, strategy, coord_dir, true, Some(tmpl))
            .unwrap_or_else(die);

    match cmd {
        "register-ledger" => {
            if rest.len() < 2 {
                die("usage: register-ledger <ledger_id> <currency>")
            }
            let lid: u32 = rest[0].parse().unwrap_or_else(|_| die("invalid ledger_id"));
            let cur = Currency::from_code(&rest[1]).unwrap_or_else(die);
            cluster.register_ledger(lid, cur).unwrap_or_else(die);
            println!(
                "Registered ledger {lid} ({cur}) + Inter-Shard Transit GL across {} shards.",
                cluster.shard_count()
            );
        }
        "create-account" => {
            if rest.len() < 3 {
                die("usage: create-account <id> <ledger_id> <type> [name]")
            }
            let id: u128 = rest[0]
                .parse()
                .unwrap_or_else(|_| die("invalid account id"));
            let ledger_id: u32 = rest[1].parse().unwrap_or_else(|_| die("invalid ledger_id"));
            let account_type = AccountType::from_str(&rest[2]).unwrap_or_else(die);
            let name = FixedStr::from_str_trunc(rest.get(3).map(|s| s.as_str()).unwrap_or(""));
            let flags = match account_type {
                AccountType::Liability => AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                _ => AccountFlags::NONE,
            };
            let shard = cluster.shard_of(id);
            let acct = cluster
                .create_account(&CreateAccountInput {
                    id,
                    customer_id: 0,
                    ledger_id,
                    product_id: 0,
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
                "Created account {} on shard #{shard} ({:?}, bucket={:?})",
                acct.id,
                acct.account_type,
                cluster.bucket_of(id)
            );
        }
        "get-account" => {
            let id: u128 = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("usage: get-account <id>"));
            let shard = cluster.shard_of(id);
            let acct = cluster.get_account(id).unwrap_or_else(die);
            println!(
                "Account {} (shard #{shard}, bucket={:?}, {:?}): posted={} available={}",
                acct.id,
                cluster.bucket_of(id),
                acct.account_type,
                acct.posted_balance().unwrap_or(0),
                acct.available_balance().unwrap_or(0)
            );
        }
        "transfer" => {
            if rest.len() < 5 {
                die("usage: transfer <tx_id> <debit_id> <credit_id> <ledger_id> <amount> [memo]")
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
            let res = cluster.submit_transfer(input).unwrap_or_else(die);
            println!("{res:#?}");
        }
        "trial-balance" => {
            let tb = cluster.consolidated_trial_balance().unwrap_or_else(die);
            println!(
                "Consolidated Trial Balance across {} shards: local_balanced={} global_balanced={}",
                tb.shard_count, tb.all_shards_locally_balanced, tb.all_globally_balanced
            );
            for l in tb.ledgers {
                println!(
                    "  Ledger {} ({}): accounts={} D={} C={} | ∑TransitGL(posted={}, pending={}) | A+E={} == L+Eq+R={} [{}]",
                    l.ledger_id,
                    l.currency,
                    l.total_accounts,
                    l.currency.format_amount(l.total_debits_posted),
                    l.currency.format_amount(l.total_credits_posted),
                    l.transit_gl_posted_net,
                    l.transit_gl_pending_net,
                    l.currency
                        .format_signed(l.assets_net.saturating_add(l.expenses_net)),
                    l.currency.format_signed(
                        l.liabilities_net
                            .saturating_add(l.equity_net)
                            .saturating_add(l.revenue_net),
                    ),
                    if l.is_globally_balanced() {
                        "BALANCED"
                    } else {
                        "IMBALANCED!"
                    }
                );
            }
        }
        "topology" => {
            let topo = cluster.topology_snapshot();
            println!(
                "Cluster Topology: epoch={} strategy={:?} shards={} buckets={} per_shard={:?}",
                topo.epoch,
                cluster.strategy(),
                topo.shards.len(),
                topo.num_buckets,
                topo.bucket_counts()
            );
            for s in &topo.shards {
                println!(
                    "  Shard #{}: term={} active_primary_idx={} replicas={:?}",
                    s.shard_id, s.term, s.active_primary_idx, s.replicas
                );
            }
        }
        "add-shard" => {
            let group = rest
                .first()
                .unwrap_or_else(|| die("usage: add-shard <HOST:PORT[+FOLLOWER,...]>"));
            let ep = parse_shard_group(group, &tls_cfg, &tls_sni, &auth_token);
            let idx = cluster.add_shard(ep).unwrap_or_else(die);
            println!(
                "Added shard #{idx} online (total shards={}).",
                cluster.shard_count()
            );
        }
        "rebalance" => {
            let rep = cluster.rebalance().unwrap_or_else(die);
            println!(
                "Rebalance complete: moved_buckets={} migrated_accounts={} total_balance_moved={} epoch={} per_shard={:?}",
                rep.moved_buckets,
                rep.migrated_accounts,
                rep.total_balance_moved,
                rep.new_topology_epoch,
                rep.per_shard_bucket_counts
            );
        }
        "migrate-bucket" => {
            if rest.len() < 2 {
                die("usage: migrate-bucket <bucket> <target_shard>")
            }
            let bucket: u16 = rest[0].parse().unwrap_or_else(|_| die("invalid bucket"));
            let target: usize = rest[1]
                .parse()
                .unwrap_or_else(|_| die("invalid target_shard"));
            let rep = cluster.migrate_bucket(bucket, target).unwrap_or_else(die);
            println!("{rep:#?}");
        }
        "failover" => {
            let sid: usize = rest
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("usage: failover <shard_id> [--force]"));
            let force = rest.iter().any(|s| s == "--force");
            let ev = if force {
                Some(cluster.force_failover_shard(sid).unwrap_or_else(die))
            } else {
                cluster.check_and_failover_shard(sid).unwrap_or_else(die)
            };
            println!("{ev:#?}");
        }
        "recover" => {
            let (c, a, mig) = cluster.recover_all().unwrap_or_else(die);
            println!(
                "Coordinator recovery complete: 2pc_committed={c}, 2pc_aborted={a}, migration_recovered={}",
                mig.is_some()
            );
        }
        other => die(format!("unknown command '{other}'")),
    }
}

fn die<T: std::fmt::Display, R>(msg: T) -> R {
    eprintln!("error: {msg}");
    process::exit(1);
}
