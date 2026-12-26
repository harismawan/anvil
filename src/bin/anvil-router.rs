//! Anvil Dedicated Cluster Gateway & Elastic Sharding Router Daemon (`anvil-router`).
//!
//! Fronts N independent (optionally HA-replicated) `anvil-server` shards behind a
//! unified hardened HTTP/1.1 + TLS 1.3 + RBAC API with:
//! - Virtual-Bucket online resharding & zero-downtime rebalancing
//! - Internal mTLS + privileged shard token isolation (external clients never touch `TRANSIT_GL`)
//! - Automatic Primary -> Follower failover monitoring
//! - Persistent 2PC & bucket-migration crash recovery sweeper

use anvil::{
    AuthConfig, DEFAULT_VIRTUAL_BUCKETS, NetEndpoint, PgConfig, RemoteShardConfig,
    RemoteShardTemplate, RouterServer, RouterServerConfig, ShardEndpoint, ShardStrategy,
    ShardedCluster, build_client_tls_config, build_server_tls_config, signal,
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
         \n\
         Shard Group Format:\n\
           --shards HOST:PORT[+FOLLOWER_HOST:PORT,...],HOST2:PORT[+FOLLOWER2:PORT,...]\n\
           Example (2 HA shards, each Primary+Follower):\n\
             --shards 127.0.0.1:7101+127.0.0.1:7102,127.0.0.1:7201+127.0.0.1:7202\n\
         \n\
         Options:\n\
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
           ANVIL_API_TOKEN               Client Bearer token accepted on --http-addr\n\
           ANVIL_ADMIN_TOKEN             Cluster Admin Bearer token for /v1/admin/*\n\
           ANVIL_SHARD_ADMIN_TOKEN       Internal privileged token used by router -> backend shards\n\
           ANVIL_PG_DSN                  Optional PostgreSQL DSN for RYOW hybrid statements\n\
           ANVIL_PG_POOL_SIZE            Optional PostgreSQL pool size override (1..=256, default 16)"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let mut shard_groups_raw: Option<String> = None;
    let mut http_addr = "127.0.0.1:8080".to_string();
    let mut admin_http_addr: Option<String> = None;
    let mut coord_dir = PathBuf::from("./anvil-router-data");
    let mut strategy_str = "virtual-buckets".to_string();
    let mut virtual_buckets: u16 = DEFAULT_VIRTUAL_BUCKETS;
    let mut health_ms: u64 = 500;
    let mut recovery_ms: u64 = 2000;

    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_client_ca: Option<PathBuf> = None;

    let mut shard_tls_ca: Option<PathBuf> = None;
    let mut shard_tls_cert: Option<PathBuf> = None;
    let mut shard_tls_key: Option<PathBuf> = None;
    let mut shard_tls_sni: Option<String> = None;
    let mut allowed_shard_ips: Option<Vec<std::net::IpAddr>> = None;
    let mut pg_dsn: Option<String> = None;
    let mut pg_pool_size_arg: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--shards" => {
                i += 1;
                shard_groups_raw = Some(next_arg(&args, i, "--shards"));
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
                let mut ips = Vec::new();
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        die::<_, ()>("empty entry in --allowed-shard-ips");
                    }
                    let ip: std::net::IpAddr = trimmed.parse().unwrap_or_else(|_| {
                        die(format!("invalid IP '{trimmed}' in --allowed-shard-ips"))
                    });
                    ips.push(ip);
                }
                if ips.is_empty() {
                    die::<_, ()>("--allowed-shard-ips requires at least one IP address");
                }
                allowed_shard_ips = Some(ips);
            }
            "--pg-dsn" => {
                i += 1;
                pg_dsn = Some(next_arg(&args, i, "--pg-dsn"));
            }
            "--pg-dsn-file" => {
                i += 1;
                let path = next_arg(&args, i, "--pg-dsn-file");
                let content = std::fs::read_to_string(&path).unwrap_or_else(die);
                pg_dsn = Some(content.trim().to_string());
            }
            "--pg-pool-size" => {
                i += 1;
                let n: usize = next_arg(&args, i, "--pg-pool-size")
                    .parse()
                    .unwrap_or_else(|_| die("invalid --pg-pool-size (must be 1..=256)"));
                if !(1..=256).contains(&n) {
                    die::<_, ()>("--pg-pool-size must be in range 1..=256");
                }
                pg_pool_size_arg = Some(n);
            }
            other => die(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let raw_shards = shard_groups_raw.unwrap_or_else(|| die("--shards is required"));
    let strategy = match strategy_str.as_str() {
        "virtual-buckets" | "virtual_buckets" | "vbucket" => ShardStrategy::VirtualBuckets {
            num_buckets: virtual_buckets,
        },
        "hash" => ShardStrategy::Hash,
        "modulo" => ShardStrategy::Modulo,
        other => die(format!("unknown --strategy '{other}'")),
    };

    // Build optional client-facing TLS 1.3 / mTLS server config (fail-closed if --tls-client-ca set without cert/key, N-P2-11)
    if tls_client_ca.is_some() && (tls_cert.is_none() || tls_key.is_none()) {
        die::<_, ()>(
            "--tls-client-ca requires both --tls-cert and --tls-key (refusing cleartext fail-open)",
        );
    }
    let srv_tls = match (tls_cert.as_deref(), tls_key.as_deref()) {
        (Some(c), Some(k)) => {
            Some(build_server_tls_config(c, k, tls_client_ca.as_deref()).unwrap_or_else(die))
        }
        (None, None) => None,
        _ => die("--tls-cert and --tls-key must be specified together"),
    };

    // Build optional internal backend shard TLS 1.3 / mTLS client config (R2-P1-04: require --shard-tls-ca!)
    let shard_client_identity = match (shard_tls_cert.as_deref(), shard_tls_key.as_deref()) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => die("--shard-tls-cert and --shard-tls-key must be specified together"),
    };
    if (shard_client_identity.is_some() || shard_tls_sni.is_some()) && shard_tls_ca.is_none() {
        die::<_, ()>(
            "--shard-tls-ca is required whenever --shard-tls-cert/--shard-tls-server-name is specified (refusing public WebPKI fallback or silent plaintext)",
        );
    }
    let shard_tls = shard_tls_ca.as_deref().map(|ca_path| {
        build_client_tls_config(Some(ca_path), shard_client_identity).unwrap_or_else(die)
    });

    let shard_auth_token = env::var("ANVIL_SHARD_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    let mut endpoints = Vec::new();
    for group in raw_shards.split(',') {
        let mut group_eps: Vec<NetEndpoint> = Vec::new();
        for tok in group.split('+') {
            let ep = NetEndpoint::parse(tok.trim()).unwrap_or_else(die);
            group_eps.push(ep);
        }
        let mut rcfg =
            RemoteShardConfig::ha_endpoints(group_eps).with_allowed_ips(allowed_shard_ips.clone());
        if let Some(tls) = &shard_tls {
            rcfg = rcfg.with_tls_opt_sni(Arc::clone(tls), shard_tls_sni.clone());
        }
        if let Some(tok) = &shard_auth_token {
            rcfg = rcfg.with_auth_token(tok.clone());
        }
        endpoints.push(ShardEndpoint::remote_with_config(rcfg).unwrap_or_else(die));
    }

    let remote_template = RemoteShardTemplate {
        tls: shard_tls.clone(),
        server_name: shard_tls_sni.clone(),
        auth_token: shard_auth_token.clone(),
        allowed_ips: allowed_shard_ips.clone(),
    };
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
    let auth = AuthConfig {
        api_token: env::var("ANVIL_API_TOKEN").ok().filter(|s| !s.is_empty()),
        admin_token: env::var("ANVIL_ADMIN_TOKEN").ok().filter(|s| !s.is_empty()),
        replication_token: None,
    };

    let pg_config = pg_dsn
        .or_else(|| env::var("ANVIL_PG_DSN").ok().filter(|s| !s.is_empty()))
        .map(|dsn| PgConfig::parse_dsn(&dsn).unwrap_or_else(die));

    let pg_pool_size = match pg_pool_size_arg {
        Some(n) => n,
        None => match env::var("ANVIL_PG_POOL_SIZE")
            .ok()
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let n: usize = raw
                    .trim()
                    .parse()
                    .unwrap_or_else(|_| die("invalid ANVIL_PG_POOL_SIZE (must be 1..=256)"));
                if !(1..=256).contains(&n) {
                    die::<_, ()>("ANVIL_PG_POOL_SIZE must be in range 1..=256");
                }
                n
            }
            None => 16,
        },
    };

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
