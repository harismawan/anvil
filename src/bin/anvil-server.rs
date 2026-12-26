//! Anvil Core Banking Server Daemon (Binary TCP + HTTP/1.1 REST API +
//! Beyond-RAM Tiered Cold Storage + Leader/Follower WAL Replication).

use anvil::signal::{install_shutdown_handlers, is_shutdown_requested};
use anvil::{
    AnvilConfig, AuthConfig, BankService, BinaryServer, BinaryServerConfig, CoreBankEngine,
    EngineConfig, FollowerReplicator, HttpServer, HttpServerConfig, NetEndpoint, NodeRole,
    ReplicationPolicy, RetentionMode, SyncPolicy, build_client_tls_config, build_server_tls_config,
    hex_encode, load_persisted_leader_endpoint, read_secret_file,
};
use std::env;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

fn print_usage() {
    eprintln!(
        "Usage: anvil-server [OPTIONS]\n\
         \n\
         Config File:\n\
           --config <PATH>            Unified anvil.toml config file (also ANVIL_CONFIG; CLI > env > config > defaults)\n\
         \n\
         Storage Options:\n\
           --data-dir <PATH>          Durable WAL, Cold SSTable & Snapshot directory (default: ./anvil-data)\n\
           --in-memory                Run in volatile in-memory mode (no disk WAL)\n\
           --sync <POLICY>            WAL sync policy: fdatasync | fsync | none (default: fdatasync)\n\
           --max-hot-transfers <N>    Beyond-RAM hot ceiling (0 = unlimited)\n\
           --retention-mode <MODE>    cold-sstable | hybrid-cdc (default: cold-sstable)\n\
           --hot-retain <N>           Recent settled transfers kept in RAM in hybrid-cdc mode (default: 10000)\n\
           --auto-compact-tables <N>  Compact Cold SSTables once table count reaches N (default: 8)\n\
           --max-group-commit <N>     Max concurrent batches merged per fsync (default: 256)\n\
           --checkpoint-on-exit       Persist verified snapshot on SIGINT/SIGTERM (default; overrides config)\n\
           --no-checkpoint-on-exit    Skip writing final snapshot on SIGINT/SIGTERM\n\
         \n\
         Network, TLS, Auth & Cluster Replication Options:\n\
           --http-addr <HOST:PORT>    HTTP/1.1 REST API bind address (default: 127.0.0.1:8080)\n\
           --bin-addr <HOST:PORT>     Binary TCP wire bind address (default: 127.0.0.1:7000)\n\
           --admin-http-addr <H:P>    Optional dedicated admin HTTP listener (disables admin on public)\n\
           --tls-cert <PEM>           Enable native TLS 1.3 with PEM certificate chain\n\
           --tls-key <PEM>            PEM private key paired with --tls-cert\n\
           --tls-client-ca <PEM>      Optional CA bundle to require mutual TLS (mTLS)\n\
           --role <primary|follower>  Replication role (default: primary)\n\
           --term <N>                 Fencing term / epoch (default: 1)\n\
           --replica-id <N>           Unique non-zero Follower ID (default: 2, --role follower)\n\
           --leader-addr <HOST:PORT>  Primary Binary TCP addr to replicate from (required for follower)\n\
           --leader-tls-ca <PEM>      CA bundle to verify Primary TLS 1.3 cert (for follower replication)\n\
           --leader-tls-cert <PEM>    Optional Follower client cert PEM for mTLS replication\n\
           --leader-tls-key <PEM>     Optional Follower client key PEM for mTLS replication\n\
           --leader-tls-server-name <NAME> TLS SNI server name when connecting to Primary\n\
           --allowed-replicas <ID,..> Comma-separated Follower IDs allowed to count toward SyncQuorum\n\
           --min-sync-replicas <N>    SyncQuorum RPO=0 replicas required per Primary commit (default: 0)\n\
           -h, --help                 Show this help message\n\
         \n\
         Auth Environment Variables (kept out of /proc/cmdline; override [server.auth].*_file):\n\
           ANVIL_CONFIG               Optional path to unified anvil.toml config file\n\
           ANVIL_API_TOKEN            Bearer/wire token for client API routes\n\
           ANVIL_ADMIN_TOKEN          Bearer/wire token for admin routes (/v1/admin/*, EOD, snapshots)\n\
           ANVIL_REPLICATION_TOKEN    Wire token for replication & CDC WAL streaming"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    // Pre-scan `--config <PATH>` (or fallback `ANVIL_CONFIG`) so CLI flags always override config
    // regardless of flag ordering. Skips values of other value-taking flags and rejects duplicate `--config`.
    let mut config_path: Option<PathBuf> = None;
    {
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--config" => {
                    if config_path.is_some() {
                        eprintln!("error: --config may only be specified once");
                        process::exit(2);
                    }
                    idx += 1;
                    config_path = Some(PathBuf::from(req_arg(&args, idx, "--config")));
                    idx += 1;
                }
                "--data-dir"
                | "--http-addr"
                | "--bin-addr"
                | "--admin-http-addr"
                | "--tls-cert"
                | "--tls-key"
                | "--tls-client-ca"
                | "--sync"
                | "--max-group-commit"
                | "--max-hot-transfers"
                | "--retention-mode"
                | "--hot-retain"
                | "--auto-compact-tables"
                | "--role"
                | "--term"
                | "--replica-id"
                | "--leader-addr"
                | "--leader-tls-ca"
                | "--leader-tls-cert"
                | "--leader-tls-key"
                | "--leader-tls-server-name"
                | "--allowed-replicas"
                | "--min-sync-replicas" => {
                    idx += 2;
                }
                _ => {
                    idx += 1;
                }
            }
        }
    }
    let config_path = config_path.or_else(|| {
        env::var("ANVIL_CONFIG")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    let s_cfg = match config_path.as_deref() {
        Some(path) => {
            AnvilConfig::load_file(path)
                .unwrap_or_else(|e| {
                    eprintln!("error: failed to load config '{}': {e}", path.display());
                    process::exit(2);
                })
                .server
        }
        None => Default::default(),
    };

    let mut data_dir: Option<PathBuf> = if s_cfg.storage.in_memory.unwrap_or(false) {
        None
    } else {
        Some(
            s_cfg
                .storage
                .data_dir
                .unwrap_or_else(|| PathBuf::from("./anvil-data")),
        )
    };
    let mut http_addr = s_cfg
        .network
        .http_addr
        .unwrap_or_else(|| String::from("127.0.0.1:8080"));
    let mut bin_addr = s_cfg
        .network
        .bin_addr
        .unwrap_or_else(|| String::from("127.0.0.1:7000"));
    let mut admin_http_addr: Option<String> = s_cfg.network.admin_http_addr;
    let mut tls_cert: Option<PathBuf> = s_cfg.tls.cert;
    let mut tls_key: Option<PathBuf> = s_cfg.tls.key;
    let mut tls_client_ca: Option<PathBuf> = s_cfg.tls.client_ca;
    let mut sync_policy = match s_cfg
        .storage
        .sync
        .as_deref()
        .unwrap_or("fdatasync")
        .to_ascii_lowercase()
        .as_str()
    {
        "fdatasync" => SyncPolicy::Fdatasync,
        "fsync" => SyncPolicy::Fsync,
        "none" => SyncPolicy::None,
        other => {
            eprintln!("error: unknown sync policy '{other}'");
            process::exit(2);
        }
    };
    let mut max_group_commit: usize = s_cfg.storage.max_group_commit.unwrap_or(256);
    let mut max_hot_transfers: usize = s_cfg.storage.max_hot_transfers.unwrap_or(0);
    let mut retention_mode_str = s_cfg
        .storage
        .retention_mode
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| String::from("cold-sstable"));
    let mut hot_retain: usize = s_cfg.storage.hot_retain.unwrap_or(10_000);
    let mut auto_compact_tables: usize = s_cfg.storage.auto_compact_tables.unwrap_or(8);
    let mut checkpoint_on_exit = s_cfg.storage.checkpoint_on_exit.unwrap_or(true);
    let mut role_str = s_cfg
        .replication
        .role
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| String::from("primary"));
    let mut term: u64 = s_cfg.replication.term.unwrap_or(1);
    let mut replica_id_opt: Option<u64> = s_cfg.replication.replica_id;
    let mut leader_addr_raw: Option<String> = s_cfg.replication.leader_addr;
    let mut leader_tls_ca: Option<PathBuf> = s_cfg.replication.leader_tls_ca;
    let mut leader_tls_cert: Option<PathBuf> = s_cfg.replication.leader_tls_cert;
    let mut leader_tls_key: Option<PathBuf> = s_cfg.replication.leader_tls_key;
    let mut leader_tls_sni: Option<String> = s_cfg.replication.leader_tls_server_name;
    let mut allowed_replicas: Option<Vec<u64>> = s_cfg.replication.allowed_replicas;
    let mut min_sync_replicas: usize = s_cfg.replication.min_sync_replicas.unwrap_or(0);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--config" => {
                i += 2;
            }
            "--in-memory" => {
                data_dir = None;
                i += 1;
            }
            "--checkpoint-on-exit" => {
                checkpoint_on_exit = true;
                i += 1;
            }
            "--no-checkpoint-on-exit" => {
                checkpoint_on_exit = false;
                i += 1;
            }
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(req_arg(&args, i, "--data-dir")));
                i += 1;
            }
            "--http-addr" => {
                i += 1;
                http_addr = req_arg(&args, i, "--http-addr").to_string();
                i += 1;
            }
            "--bin-addr" => {
                i += 1;
                bin_addr = req_arg(&args, i, "--bin-addr").to_string();
                i += 1;
            }
            "--admin-http-addr" => {
                i += 1;
                admin_http_addr = Some(req_arg(&args, i, "--admin-http-addr").to_string());
                i += 1;
            }
            "--tls-cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(req_arg(&args, i, "--tls-cert")));
                i += 1;
            }
            "--tls-key" => {
                i += 1;
                tls_key = Some(PathBuf::from(req_arg(&args, i, "--tls-key")));
                i += 1;
            }
            "--tls-client-ca" => {
                i += 1;
                tls_client_ca = Some(PathBuf::from(req_arg(&args, i, "--tls-client-ca")));
                i += 1;
            }
            "--sync" => {
                i += 1;
                sync_policy = match req_arg(&args, i, "--sync") {
                    "fdatasync" => SyncPolicy::Fdatasync,
                    "fsync" => SyncPolicy::Fsync,
                    "none" => SyncPolicy::None,
                    other => {
                        eprintln!("error: unknown sync policy '{other}'");
                        process::exit(2);
                    }
                };
                i += 1;
            }
            "--max-group-commit" => {
                i += 1;
                max_group_commit = parse_arg(&args, i, "--max-group-commit");
                i += 1;
            }
            "--max-hot-transfers" => {
                i += 1;
                max_hot_transfers = parse_arg(&args, i, "--max-hot-transfers");
                i += 1;
            }
            "--retention-mode" => {
                i += 1;
                retention_mode_str = req_arg(&args, i, "--retention-mode").to_ascii_lowercase();
                i += 1;
            }
            "--hot-retain" => {
                i += 1;
                hot_retain = parse_arg(&args, i, "--hot-retain");
                i += 1;
            }
            "--auto-compact-tables" => {
                i += 1;
                auto_compact_tables = parse_arg(&args, i, "--auto-compact-tables");
                i += 1;
            }
            "--role" => {
                i += 1;
                role_str = req_arg(&args, i, "--role").to_ascii_lowercase();
                i += 1;
            }
            "--term" => {
                i += 1;
                term = parse_arg(&args, i, "--term");
                i += 1;
            }
            "--replica-id" => {
                i += 1;
                replica_id_opt = Some(parse_arg(&args, i, "--replica-id"));
                i += 1;
            }
            "--leader-addr" => {
                i += 1;
                leader_addr_raw = Some(req_arg(&args, i, "--leader-addr").to_string());
                i += 1;
            }
            "--leader-tls-ca" => {
                i += 1;
                leader_tls_ca = Some(PathBuf::from(req_arg(&args, i, "--leader-tls-ca")));
                i += 1;
            }
            "--leader-tls-cert" => {
                i += 1;
                leader_tls_cert = Some(PathBuf::from(req_arg(&args, i, "--leader-tls-cert")));
                i += 1;
            }
            "--leader-tls-key" => {
                i += 1;
                leader_tls_key = Some(PathBuf::from(req_arg(&args, i, "--leader-tls-key")));
                i += 1;
            }
            "--leader-tls-server-name" => {
                i += 1;
                leader_tls_sni = Some(req_arg(&args, i, "--leader-tls-server-name").to_string());
                i += 1;
            }
            "--allowed-replicas" => {
                i += 1;
                let raw = req_arg(&args, i, "--allowed-replicas");
                let mut ids = Vec::new();
                for tok in raw.split(',') {
                    let trimmed = tok.trim();
                    let id: u64 = trimmed.parse().unwrap_or_else(|_| {
                        eprintln!("error: invalid replica id '{tok}' in --allowed-replicas");
                        process::exit(2);
                    });
                    if id == 0 {
                        eprintln!("error: --allowed-replicas must not contain 0");
                        process::exit(2);
                    }
                    ids.push(id);
                }
                if ids.is_empty() {
                    eprintln!("error: --allowed-replicas requires at least one replica ID");
                    process::exit(2);
                }
                allowed_replicas = Some(ids);
                i += 1;
            }
            "--min-sync-replicas" => {
                i += 1;
                min_sync_replicas = parse_arg(&args, i, "--min-sync-replicas");
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                print_usage();
                process::exit(2);
            }
        }
    }

    if replica_id_opt == Some(0) {
        eprintln!("error: --replica-id must be non-zero (0 is ignored by SyncQuorum)");
        process::exit(2);
    }
    if max_group_commit == 0 {
        eprintln!("error: --max-group-commit must be >= 1");
        process::exit(2);
    }
    if term == u64::MAX {
        eprintln!("error: --term must be < u64::MAX to preserve failover promotion headroom");
        process::exit(2);
    }
    if data_dir.is_none() && min_sync_replicas > 0 {
        eprintln!("error: --min-sync-replicas > 0 requires durable WAL (--data-dir)");
        process::exit(2);
    }
    let is_follower_role = matches!(role_str.as_str(), "follower" | "replica");
    let effective_self_id = replica_id_opt.or_else(|| is_follower_role.then_some(2));
    if let Some(ref ids) = allowed_replicas {
        let mut unique = std::collections::HashSet::with_capacity(ids.len());
        for &id in ids {
            if !unique.insert(id) {
                eprintln!("error: --allowed-replicas contains duplicate replica ID {id}");
                process::exit(2);
            }
        }
        if min_sync_replicas > 0 {
            let effective_peers = match effective_self_id {
                Some(self_id) => unique.iter().filter(|&&id| id != self_id).count(),
                None => unique.len(),
            };
            if effective_peers < min_sync_replicas {
                eprintln!(
                    "error: --min-sync-replicas ({min_sync_replicas}) exceeds available peer count ({effective_peers}) in --allowed-replicas"
                );
                process::exit(2);
            }
        }
    }
    let replica_id: u64 = replica_id_opt.unwrap_or(2);

    let role = match role_str.as_str() {
        "primary" | "leader" => NodeRole::Primary { term },
        "follower" | "replica" => {
            if leader_addr_raw.is_none() {
                eprintln!("error: --role follower requires --leader-addr <HOST:PORT>");
                process::exit(2);
            }
            if data_dir.is_none() {
                eprintln!("error: --role follower requires durable WAL (--data-dir)");
                process::exit(2);
            }
            NodeRole::Follower { term }
        }
        other => {
            eprintln!("error: --role must be 'primary' or 'follower', got '{other}'");
            process::exit(2);
        }
    };

    // Parse `--leader-addr` as a dynamic NetEndpoint (re-resolved per connect; preserves DNS hostname for TLS SNI).
    let leader_ep: Option<NetEndpoint> = leader_addr_raw.as_deref().map(|raw| {
        NetEndpoint::parse(raw).unwrap_or_else(|e| {
            eprintln!("error: --leader-addr {e}");
            process::exit(2);
        })
    });

    // Resolve all secrets and validate/build TLS configs BEFORE opening storage or locking `data_dir`.
    let resolve_secret = |env_name: &str, file_path: Option<&PathBuf>| -> Option<String> {
        env::var(env_name)
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                file_path.map(|p| {
                    read_secret_file(p).unwrap_or_else(|e| {
                        eprintln!("error: {e}");
                        process::exit(2);
                    })
                })
            })
    };
    let api_token = resolve_secret("ANVIL_API_TOKEN", s_cfg.auth.api_token_file.as_ref());
    let admin_token = resolve_secret("ANVIL_ADMIN_TOKEN", s_cfg.auth.admin_token_file.as_ref());
    let repl_tok = resolve_secret(
        "ANVIL_REPLICATION_TOKEN",
        s_cfg.auth.replication_token_file.as_ref(),
    );
    let leader_client_id = match (leader_tls_cert.as_deref(), leader_tls_key.as_deref()) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => {
            eprintln!("error: --leader-tls-cert and --leader-tls-key must be set together");
            process::exit(2);
        }
    };
    if (leader_client_id.is_some() || leader_tls_sni.is_some()) && leader_tls_ca.is_none() {
        eprintln!("error: --leader-tls-ca is required when configuring leader TLS/mTLS");
        process::exit(2);
    }
    if let Some(ref sni) = leader_tls_sni
        && let Err(e) = anvil::tls::parse_server_name(sni)
    {
        eprintln!("error: invalid --leader-tls-server-name '{sni}': {e}");
        process::exit(2);
    }
    let leader_tls = leader_tls_ca.as_deref().map(|ca| {
        build_client_tls_config(Some(ca), leader_client_id).unwrap_or_else(|e| {
            eprintln!("fatal: failed to load leader TLS config: {e}");
            process::exit(1);
        })
    });
    if tls_client_ca.is_some() && (tls_cert.is_none() || tls_key.is_none()) {
        eprintln!(
            "error: --tls-client-ca requires both --tls-cert and --tls-key (refusing cleartext fail-open)"
        );
        process::exit(2);
    }
    let tls_server_cfg = match (&tls_cert, &tls_key) {
        (Some(cert), Some(key)) => Some(
            build_server_tls_config(cert, key, tls_client_ca.as_deref()).unwrap_or_else(|e| {
                eprintln!("fatal: failed to load TLS configuration: {e}");
                process::exit(1);
            }),
        ),
        (None, None) => None,
        _ => {
            eprintln!("error: --tls-cert and --tls-key must be provided together");
            process::exit(2);
        }
    };

    let persist_data_dir = data_dir.clone();
    let mut cfg = match data_dir {
        Some(dir) => EngineConfig::durable(dir),
        None => EngineConfig::in_memory(),
    };
    cfg.sync_policy = sync_policy;
    cfg.max_hot_transfers = max_hot_transfers;
    cfg.retention_mode = match retention_mode_str.as_str() {
        "cold-sstable" | "sstable" => RetentionMode::ColdSstable,
        "hybrid-cdc" | "hybrid" => RetentionMode::HybridExternalCdc {
            retain_recent: hot_retain,
        },
        other => {
            eprintln!(
                "error: --retention-mode must be 'cold-sstable' or 'hybrid-cdc', got '{other}'"
            );
            process::exit(2);
        }
    };
    cfg.auto_compact_cold_tables = auto_compact_tables;
    cfg.role = role;
    cfg.replication_policy = ReplicationPolicy {
        min_sync_replicas,
        quorum_timeout: Duration::from_secs(5),
    };

    println!("=== Anvil Core Banking Server ===");
    println!(
        "Role:      {:?} (sync_replicas={})",
        cfg.role, cfg.replication_policy.min_sync_replicas
    );
    match &cfg.data_dir {
        Some(d) => println!(
            "Storage:   durable ({}, sync={:?}, max_hot_transfers={})",
            d.display(),
            cfg.sync_policy,
            cfg.max_hot_transfers
        ),
        None => println!("Storage:   in-memory (volatile)"),
    }

    install_shutdown_handlers();

    let engine = CoreBankEngine::open(cfg).unwrap_or_else(|e| {
        eprintln!("fatal: failed to open core banking engine: {e}");
        process::exit(1);
    });

    if let Some(audit) = engine.startup_audit() {
        println!(
            "Recovery:  {} WAL segments checked, {} records replayed (last_lsn={}, truncated_tail={}B)",
            audit.segments_checked,
            audit.records_verified,
            audit.last_lsn,
            audit.truncated_tail_bytes
        );
    }
    let m = engine.metrics();
    println!(
        "State:     lsn={} accounts={} transfers={} (hot={} cold={} sst={}) head_hash={}",
        m.last_lsn,
        m.account_count,
        m.transfer_count,
        m.hot_transfer_count,
        m.cold_transfer_count,
        m.cold_table_count,
        hex_encode(&m.head_hash)
    );

    let service = BankService::start(engine, 16_384, max_group_commit).unwrap_or_else(|e| {
        eprintln!("fatal: failed to start BankService: {e}");
        process::exit(1);
    });

    if let Some(ref ids) = allowed_replicas {
        service
            .replication_hub()
            .set_allowed_replicas(Some(ids.clone()));
    }

    let shutdown = Arc::new(AtomicBool::new(false));

    // Spawn lifecycle-managed replicator even on Primary nodes (sleeps dormant until
    // demoted + retargeted via `WireOpcode::FollowLeader`, D-P1-01).
    // - While running as Primary, keep initial leader `None` (a Primary follows no leader
    //   until explicitly demoted via `FollowLeader`).
    // - While running as Follower, any persisted `leader.addr` from a prior runtime failover
    //   overrides the static bootstrap `--leader-addr` so restarted demoted nodes (including
    //   StatefulSet ordinal -0) immediately stream from the active Primary!
    let mut effective_leader_ep = if m.role_is_primary { None } else { leader_ep };
    if !m.role_is_primary
        && let Some(ref dir) = persist_data_dir
    {
        match load_persisted_leader_endpoint(dir) {
            Ok(Some(persisted)) => {
                effective_leader_ep = Some(persisted);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!(
                    "warning: ignoring unreadable leader.addr in {}: {e}",
                    dir.display()
                );
            }
        }
    }
    if let Some(ref lep) = effective_leader_ep {
        println!("Replicate: configured leader endpoint {lep} (replica_id={replica_id})");
    }
    let replicator = Some(
        FollowerReplicator::start_managed_endpoint(
            replica_id,
            effective_leader_ep,
            persist_data_dir,
            service.client(),
            Arc::clone(&shutdown),
            leader_tls,
            leader_tls_sni,
            repl_tok.clone(),
        )
        .unwrap_or_else(|e| {
            eprintln!("fatal: failed to start FollowerReplicator: {e}");
            process::exit(1);
        }),
    );

    let auth = AuthConfig {
        api_token,
        admin_token,
        replication_token: repl_tok,
    };

    let bin_cfg = BinaryServerConfig {
        auth: auth.clone(),
        tls: tls_server_cfg.clone(),
        replicator: replicator.as_ref().map(|r| r.handle()),
        ..BinaryServerConfig::default()
    };

    let bin_server = BinaryServer::start_with_config(
        &bin_addr,
        service.client(),
        Arc::clone(&shutdown),
        bin_cfg,
    )
    .unwrap_or_else(|e| {
        eprintln!("fatal: failed to bind binary TCP server on {bin_addr}: {e}");
        process::exit(1);
    });

    // If a dedicated admin listener is configured, disable admin routes on the public HTTP port!
    let http_cfg = HttpServerConfig {
        auth: auth.clone(),
        tls: tls_server_cfg.clone(),
        allow_admin_routes: admin_http_addr.is_none(),
        ..HttpServerConfig::default()
    };

    let http_server = HttpServer::start_with_config(
        &http_addr,
        service.client(),
        Arc::clone(&shutdown),
        http_cfg,
    )
    .unwrap_or_else(|e| {
        eprintln!("fatal: failed to bind HTTP server on {http_addr}: {e}");
        process::exit(1);
    });

    let admin_http_server = admin_http_addr.as_deref().map(|addr| {
        let admin_cfg = HttpServerConfig {
            auth: auth.clone(),
            tls: tls_server_cfg.clone(),
            allow_admin_routes: true,
            ..HttpServerConfig::default()
        };
        HttpServer::start_with_config(addr, service.client(), Arc::clone(&shutdown), admin_cfg)
            .unwrap_or_else(|e| {
                eprintln!("fatal: failed to bind admin HTTP server on {addr}: {e}");
                process::exit(1);
            })
    });

    let scheme = if tls_server_cfg.is_some() {
        "https"
    } else {
        "http"
    };
    println!("BinaryTCP: {}", bin_server.local_addr());
    println!("HTTP REST: {scheme}://{}", http_server.local_addr());
    if let Some(ref admin_srv) = admin_http_server {
        println!("AdminHTTP: {scheme}://{}", admin_srv.local_addr());
    }
    println!(
        "Security:  tls={} auth_rbac={}",
        tls_server_cfg.is_some(),
        auth.is_enabled()
    );
    println!("Ready. Press Ctrl-C (SIGINT/SIGTERM) for graceful checkpoint shutdown.");

    while !is_shutdown_requested() {
        thread::sleep(Duration::from_millis(50));
    }

    println!("\nShutdown signal received — draining listeners and flushing ledger...");
    shutdown.store(true, Ordering::SeqCst);
    if let Some(rep) = replicator {
        rep.stop();
    }
    bin_server.stop();
    http_server.stop();
    if let Some(admin_srv) = admin_http_server {
        admin_srv.stop();
    }

    if let Err(e) = service.shutdown(checkpoint_on_exit) {
        eprintln!("warning: error during graceful engine shutdown: {e}");
        process::exit(1);
    }
    println!("Anvil Core Banking stopped cleanly.");
}

fn req_arg<'a>(args: &'a [String], i: usize, flag: &str) -> &'a str {
    args.get(i).map(|s| s.as_str()).unwrap_or_else(|| {
        eprintln!("error: {flag} requires a value");
        process::exit(2);
    })
}

fn parse_arg<T: std::str::FromStr>(args: &[String], i: usize, flag: &str) -> T {
    req_arg(args, i, flag).parse().unwrap_or_else(|_| {
        eprintln!("error: invalid value for {flag}");
        process::exit(2);
    })
}
