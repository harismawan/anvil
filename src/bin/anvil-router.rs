//! Anvil Dedicated Cluster Gateway & Elastic Sharding Router Daemon (`anvil-router`).
//!
//! Fronts N independent (optionally HA-replicated) `anvil-server` shards behind a
//! unified hardened HTTP/1.1 + TLS 1.3 + RBAC API with:
//! - Virtual-Bucket online resharding & zero-downtime rebalancing
//! - Internal mTLS + privileged shard token isolation (external clients never touch `TRANSIT_GL`)
//! - Automatic Primary -> Follower failover monitoring
//! - Persistent 2PC & bucket-migration crash recovery sweeper

use anvil::{
    AuthConfig, DEFAULT_PG_POOL_SIZE, DEFAULT_VIRTUAL_BUCKETS, RemoteShardTemplate, RouterServer,
    RouterServerConfig, ShardEndpoint, ShardStrategy, ShardedCluster,
    build_optional_private_client_tls, build_optional_server_tls, env_non_empty,
    load_cli_or_env_config, parse_ip_allowlist, parse_pg_pool_size, read_secret_file,
    resolve_pg_config, resolve_secret, signal,
};
use std::env;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

fn print_help() {
    eprintln!(
        "Anvil Dedicated Cluster Router Daemon (`anvil-router`)\n\
         \n\
         Usage:\n\
           anvil-router --shards GROUP0,GROUP1,... [OPTIONS]\n\
           anvil-router --config anvil.toml [OPTIONS]\n\
         \n\
         Shard Group Format:\n\
           --shards HOST:PORT[+FOLLOWER_HOST:PORT,...],HOST2:PORT[+FOLLOWER2:PORT,...]\n\
           Example (2 HA shards, each Primary+Follower):\n\
             --shards 127.0.0.1:7101+127.0.0.1:7102,127.0.0.1:7201+127.0.0.1:7202\n\
         \n\
         Options:\n\
           --config PATH                 Unified anvil.toml config file (also ANVIL_CONFIG; CLI > env > config > defaults)\n\
           --http-addr ADDR              Client-facing HTTP/HTTPS bind address (default 127.0.0.1:8080)\n\
           --admin-http-addr ADDR        Optional isolated Admin HTTP/HTTPS listener (disables admin on --http-addr)\n\
           --coord-dir PATH              Persistent directory for coord-2pc.log & cluster-topo.bin (default ./anvil-router-data)\n\
           --strategy STR                virtual-buckets | hash | modulo (default virtual-buckets)\n\
           --virtual-buckets N           Number of virtual buckets when strategy=virtual-buckets (default 1024)\n\
           --health-interval-ms MS       Shard Primary health/failover probe interval (default 500)\n\
           --recovery-interval-ms MS     Background 2PC & migration recovery interval (default 2000)\n\
           --tls-cert PATH               Server TLS certificate PEM for client-facing HTTPS\n\
           --tls-key PATH                Server TLS private key PEM for client-facing HTTPS\n\
           --tls-client-ca PATH          Optional client CA PEM enabling mTLS for client-facing HTTPS\n\
           --shard-tls-ca PATH           CA PEM to verify backend shard TLS 1.3 certificates\n\
           --shard-tls-cert PATH         Optional router client cert PEM for backend shard mTLS\n\
           --shard-tls-key PATH          Optional router client key PEM for backend shard mTLS\n\
           --shard-tls-server-name NAME  TLS SNI server name for backend shards (default IP)\n\
           --allowed-shard-ips IP,...    Comma-separated IP allowlist for POST /v1/admin/shards (anti-SSRF)\n\
           --pg-dsn URI                  Optional PostgreSQL DSN for RYOW hybrid statements & archived transfer lookup\n\
           --pg-dsn-file PATH            Read optional PostgreSQL DSN from file (keeps credentials out of argv)\n\
           --pg-pool-size N              PostgreSQL connection pool size when PG DSN is set (1..=256, default 16)\n\
         \n\
         Environment Variables:\n\
           ANVIL_CONFIG                  Optional path to unified anvil.toml config file\n\
           ANVIL_API_TOKEN               Client Bearer token accepted on --http-addr\n\
           ANVIL_ADMIN_TOKEN             Cluster Admin Bearer token for /v1/admin/*\n\
           ANVIL_SHARD_ADMIN_TOKEN       Internal privileged token used by router -> backend shards\n\
           ANVIL_PG_DSN                  Optional PostgreSQL DSN for RYOW hybrid statements\n\
           ANVIL_PG_POOL_SIZE            Optional PostgreSQL pool size override (1..=256, default 16)"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let env_config = env_non_empty("ANVIL_CONFIG");
    if (args.is_empty() && env_config.is_none()) || args.iter().any(|a| a == "-h" || a == "--help")
    {
        print_help();
        return;
    }

    const VALUE_FLAGS: &[&str] = &[
        "--shards",
        "--http-addr",
        "--admin-http-addr",
        "--coord-dir",
        "--strategy",
        "--virtual-buckets",
        "--health-interval-ms",
        "--recovery-interval-ms",
        "--tls-cert",
        "--tls-key",
        "--tls-client-ca",
        "--shard-tls-ca",
        "--shard-tls-cert",
        "--shard-tls-key",
        "--shard-tls-server-name",
        "--allowed-shard-ips",
        "--pg-dsn",
        "--pg-dsn-file",
        "--pg-pool-size",
    ];
    let r_cfg = load_cli_or_env_config(&args, VALUE_FLAGS)
        .unwrap_or_else(die)
        .router;

    let mut shard_groups: Option<Vec<String>> = r_cfg.shards;
    let mut http_addr = r_cfg
        .http_addr
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let mut admin_http_addr: Option<String> = r_cfg.admin_http_addr;
    let mut coord_dir = r_cfg
        .coord_dir
        .unwrap_or_else(|| PathBuf::from("./anvil-router-data"));
    let mut strategy_str = r_cfg
        .strategy
        .unwrap_or_else(|| "virtual-buckets".to_string());
    let mut virtual_buckets: u16 = r_cfg.virtual_buckets.unwrap_or(DEFAULT_VIRTUAL_BUCKETS);
    let mut health_ms: u64 = r_cfg.health_interval_ms.unwrap_or(500);
    let mut recovery_ms: u64 = r_cfg.recovery_interval_ms.unwrap_or(2000);

    let mut tls_cert: Option<PathBuf> = r_cfg.tls.cert;
    let mut tls_key: Option<PathBuf> = r_cfg.tls.key;
    let mut tls_client_ca: Option<PathBuf> = r_cfg.tls.client_ca;

    let mut shard_tls_ca: Option<PathBuf> = r_cfg.shard_tls.ca;
    let mut shard_tls_cert: Option<PathBuf> = r_cfg.shard_tls.cert;
    let mut shard_tls_key: Option<PathBuf> = r_cfg.shard_tls.key;
    let mut shard_tls_sni: Option<String> = r_cfg.shard_tls.server_name;
    let mut allowed_shard_ips: Option<Vec<std::net::IpAddr>> = r_cfg.allowed_shard_ips;
    let mut pg_dsn: Option<String> = None;
    let mut pg_pool_size_arg: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
            }
            "--shards" => {
                i += 1;
                let raw = next_arg(&args, i, "--shards");
                shard_groups = Some(raw.split(',').map(|s| s.to_string()).collect());
            }
            "--http-addr" => {
                i += 1;
                http_addr = next_arg(&args, i, "--http-addr");
            }
            "--admin-http-addr" => {
                i += 1;
                admin_http_addr = Some(next_arg(&args, i, "--admin-http-addr"));
            }
            "--coord-dir" => {
                i += 1;
                coord_dir = PathBuf::from(next_arg(&args, i, "--coord-dir"));
            }
            "--strategy" => {
                i += 1;
                strategy_str = next_arg(&args, i, "--strategy");
            }
            "--virtual-buckets" => {
                i += 1;
                virtual_buckets = next_arg(&args, i, "--virtual-buckets")
                    .parse()
                    .unwrap_or_else(|_| die("invalid --virtual-buckets"));
            }
            "--health-interval-ms" => {
                i += 1;
                health_ms = next_arg(&args, i, "--health-interval-ms")
                    .parse()
                    .unwrap_or_else(|_| die("invalid --health-interval-ms"));
            }
            "--recovery-interval-ms" => {
                i += 1;
                recovery_ms = next_arg(&args, i, "--recovery-interval-ms")
                    .parse()
                    .unwrap_or_else(|_| die("invalid --recovery-interval-ms"));
            }
            "--tls-cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(next_arg(&args, i, "--tls-cert")));
            }
            "--tls-key" => {
                i += 1;
                tls_key = Some(PathBuf::from(next_arg(&args, i, "--tls-key")));
            }
            "--tls-client-ca" => {
                i += 1;
                tls_client_ca = Some(PathBuf::from(next_arg(&args, i, "--tls-client-ca")));
            }
            "--shard-tls-ca" => {
                i += 1;
                shard_tls_ca = Some(PathBuf::from(next_arg(&args, i, "--shard-tls-ca")));
            }
            "--shard-tls-cert" => {
                i += 1;
                shard_tls_cert = Some(PathBuf::from(next_arg(&args, i, "--shard-tls-cert")));
            }
            "--shard-tls-key" => {
                i += 1;
                shard_tls_key = Some(PathBuf::from(next_arg(&args, i, "--shard-tls-key")));
            }
            "--shard-tls-server-name" => {
                i += 1;
                shard_tls_sni = Some(next_arg(&args, i, "--shard-tls-server-name"));
            }
            "--allowed-shard-ips" => {
                i += 1;
                let raw = next_arg(&args, i, "--allowed-shard-ips");
                allowed_shard_ips = Some(
                    parse_ip_allowlist(raw.split(','), "--allowed-shard-ips").unwrap_or_else(die),
                );
            }
            "--pg-dsn" => {
                i += 1;
                pg_dsn = Some(next_arg(&args, i, "--pg-dsn"));
            }
            "--pg-dsn-file" => {
                i += 1;
                let path = next_arg(&args, i, "--pg-dsn-file");
                pg_dsn = Some(read_secret_file(std::path::Path::new(&path)).unwrap_or_else(die));
            }
            "--pg-pool-size" => {
                i += 1;
                let raw = next_arg(&args, i, "--pg-pool-size");
                pg_pool_size_arg =
                    Some(parse_pg_pool_size(&raw, "--pg-pool-size").unwrap_or_else(die));
            }
            other => die(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let shard_groups = shard_groups
        .unwrap_or_else(|| die("--shards (or [router].shards in anvil.toml) is required"));
    let strategy = ShardStrategy::parse(&strategy_str, virtual_buckets).unwrap_or_else(die);

    let srv_tls = build_optional_server_tls(
        tls_cert.as_deref(),
        tls_key.as_deref(),
        tls_client_ca.as_deref(),
        "--tls-",
    )
    .unwrap_or_else(die);
    let shard_tls = build_optional_private_client_tls(
        shard_tls_ca.as_deref(),
        shard_tls_cert.as_deref(),
        shard_tls_key.as_deref(),
        shard_tls_sni.as_deref(),
        "--shard-tls-",
    )
    .unwrap_or_else(die);

    // Resolve all auth tokens and optional PostgreSQL config BEFORE opening `coord_dir` storage!
    let load_sec = |env_name: &str, file_path: Option<&PathBuf>| -> Option<String> {
        resolve_secret(env_name, file_path.map(PathBuf::as_path)).unwrap_or_else(die)
    };
    let shard_auth_token = load_sec(
        "ANVIL_SHARD_ADMIN_TOKEN",
        r_cfg.auth.shard_admin_token_file.as_ref(),
    );
    let auth = AuthConfig {
        api_token: load_sec("ANVIL_API_TOKEN", r_cfg.auth.api_token_file.as_ref()),
        admin_token: load_sec("ANVIL_ADMIN_TOKEN", r_cfg.auth.admin_token_file.as_ref()),
        replication_token: None,
    };
    let pg_config =
        resolve_pg_config(pg_dsn, r_cfg.postgres.dsn_file.as_deref()).unwrap_or_else(die);

    let pg_pool_size = match pg_pool_size_arg {
        Some(n) => n,
        None => match env_non_empty("ANVIL_PG_POOL_SIZE") {
            Some(raw) => parse_pg_pool_size(&raw, "ANVIL_PG_POOL_SIZE").unwrap_or_else(die),
            None => r_cfg.postgres.pool_size.unwrap_or(DEFAULT_PG_POOL_SIZE),
        },
    };

    let remote_template = RemoteShardTemplate {
        tls: shard_tls.clone(),
        server_name: shard_tls_sni.clone(),
        auth_token: shard_auth_token.clone(),
        allowed_ips: allowed_shard_ips.clone(),
    };
    let endpoints: Vec<ShardEndpoint> = shard_groups
        .iter()
        .map(|g| remote_template.parse_endpoint(g).unwrap_or_else(die))
        .collect();
    let cluster = Arc::new(
        ShardedCluster::open_with_remote_template(
            endpoints,
            strategy,
            Some(coord_dir.clone()),
            true,
            Some(remote_template),
        )
        .unwrap_or_else(die),
    );

    signal::install_shutdown_handlers();
    let stop = Arc::new(AtomicBool::new(false));

    let mut client_cfg = RouterServerConfig {
        auth: auth.clone(),
        tls: srv_tls.clone(),
        allow_admin_routes: admin_http_addr.is_none(),
        recovery_interval: if recovery_ms > 0 {
            Some(Duration::from_millis(recovery_ms))
        } else {
            None
        },
        health_check_interval: if health_ms > 0 {
            Some(Duration::from_millis(health_ms))
        } else {
            None
        },
        shard_tls: shard_tls.clone(),
        shard_server_name: shard_tls_sni.clone(),
        shard_auth_token: shard_auth_token.clone(),
        allowed_shard_ips: allowed_shard_ips.clone(),
        pg_config: pg_config.clone(),
        pg_pool_size,
        ..RouterServerConfig::default()
    };

    let admin_srv = if let Some(ref a_addr) = admin_http_addr {
        let admin_cfg = RouterServerConfig {
            auth,
            tls: srv_tls,
            allow_admin_routes: true,
            recovery_interval: None,
            health_check_interval: None,
            shard_tls,
            shard_server_name: shard_tls_sni,
            shard_auth_token,
            allowed_shard_ips,
            pg_config,
            pg_pool_size,
            pg_pool_warm: 0,
            ..RouterServerConfig::default()
        };
        let srv = RouterServer::start(a_addr, Arc::clone(&cluster), Arc::clone(&stop), admin_cfg)
            .unwrap_or_else(die);
        eprintln!(
            "[anvil-router] Isolated Admin HTTP listening on {}",
            srv.local_addr()
        );
        Some(srv)
    } else {
        client_cfg.allow_admin_routes = true;
        None
    };

    let srv = RouterServer::start(
        &http_addr,
        Arc::clone(&cluster),
        Arc::clone(&stop),
        client_cfg,
    )
    .unwrap_or_else(die);

    eprintln!(
        "[anvil-router] Started on {} | shards={} | strategy={:?} | coord_dir={}",
        srv.local_addr(),
        cluster.shard_count(),
        cluster.strategy(),
        coord_dir.display()
    );

    while !signal::is_shutdown_requested() && !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::SeqCst);

    eprintln!("[anvil-router] Shutting down cleanly...");
    srv.stop();
    if let Some(a) = admin_srv {
        a.stop();
    }
}

fn next_arg(args: &[String], idx: usize, flag: &str) -> String {
    args.get(idx)
        .cloned()
        .unwrap_or_else(|| die(format!("{flag} requires a value")))
}

fn die<T: std::fmt::Display, R>(msg: T) -> R {
    eprintln!("error: {msg}");
    process::exit(1);
}
