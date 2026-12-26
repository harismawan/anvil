//! Anvil PostgreSQL CDC Projection Worker & Hybrid EOD Reconciler (`anvil-cdc`).
//!
//! Streams cryptographically verified raw WAL frames from an Anvil Hot Core node
//! into PostgreSQL over pure-Rust Wire Protocol v3.0 (with SCRAM-SHA-256 / MD5 /
//! Cleartext / Trust auth), maintains atomic `anvil_cdc_checkpoints`, feeds
//! `AckCdcLsn` back to Anvil so Hybrid RAM eviction & WAL pruning stay 100% safe,
//! and provides cross-system EOD reconciliation & RYOW Hybrid statements.

use anvil::signal::{install_shutdown_handlers, is_shutdown_requested};
use anvil::{
    BinaryClient, CdcSink, CdcWorker, NetEndpoint, PG_SCHEMA_SQL, PgConfig, PostgresSink,
    build_client_tls_config, reconcile_anvil_with_postgres,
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
        "Anvil PostgreSQL CDC Streamer & Reconciler (Pure Rust PG Wire v3)\n\
         \n\
         Usage: anvil-cdc [OPTIONS]\n\
         \n\
         Options:\n\
           --anvil-addr <H:P[+H2:P2,...]>   Anvil Binary TCP endpoint(s) (HA failover list; default: 127.0.0.1:7000)\n\
           --anvil-tls-ca <PEM>             Enable TLS 1.3 to Anvil Core with trusted CA bundle\n\
           --anvil-tls-cert <PEM>           Optional mTLS client certificate for Anvil Core\n\
           --anvil-tls-key <PEM>            Optional mTLS client private key for Anvil Core\n\
           --anvil-tls-server-name <NAME>   Optional TLS SNI / SAN server name (defaults to endpoint host)\n\
           --pg-dsn <DSN>                   PostgreSQL DSN (prefer ANVIL_PG_DSN env or --pg-dsn-file)\n\
           --pg-dsn-file <PATH>             Read PostgreSQL DSN from secret file (avoids /proc/cmdline)\n\
           --shard-id <N>                   Shard identifier stored in PostgreSQL tables (default: 0)\n\
           --consumer-id <N>                Unique CDC consumer ID (default: 9001)\n\
           --batch-frames <N>               Max WAL frames per atomic PG transaction (default: 256)\n\
           --init-schema                    Run idempotent CREATE TABLE IF NOT EXISTS on startup\n\
           --reconcile-once                 Run cross-system Anvil vs PostgreSQL audit and exit\n\
           --print-schema                   Print PostgreSQL DDL schema SQL and exit\n\
           -h, --help                       Show this help message\n\
         \n\
         Environment Variables:\n\
           ANVIL_PG_DSN                     PostgreSQL connection DSN (recommended over --pg-dsn)\n\
           ANVIL_REPLICATION_TOKEN          Replication/CDC token for WAL streaming\n\
           ANVIL_ADMIN_TOKEN                Admin token (used for --reconcile-once or streaming fallback)\n\
           ANVIL_API_TOKEN                  Client token fallback for --reconcile-once\n\
           ANVIL_AUTH_TOKEN                 Generic auth token override"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let mut anvil_addr_raw = String::from("127.0.0.1:7000");
    let mut anvil_tls_ca: Option<PathBuf> = None;
    let mut anvil_tls_cert: Option<PathBuf> = None;
    let mut anvil_tls_key: Option<PathBuf> = None;
    let mut anvil_tls_server_name: Option<String> = None;
    let mut pg_dsn: Option<String> = None;
    let mut shard_id: u32 = 0;
    let mut consumer_id: u64 = 9_001;
    let mut batch_frames: u32 = 256;
    let mut init_schema = false;
    let mut reconcile_once = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--print-schema" => {
                println!("{PG_SCHEMA_SQL}");
                return;
            }
            "--init-schema" => {
                init_schema = true;
                i += 1;
            }
            "--reconcile-once" => {
                reconcile_once = true;
                i += 1;
            }
            "--anvil-addr" => {
                i += 1;
                anvil_addr_raw = args
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| die("--anvil-addr requires HOST:PORT"));
                i += 1;
            }
            "--anvil-tls-ca" => {
                i += 1;
                anvil_tls_ca =
                    Some(PathBuf::from(args.get(i).unwrap_or_else(|| {
                        die("--anvil-tls-ca requires a PEM path")
                    })));
                i += 1;
            }
            "--anvil-tls-cert" => {
                i += 1;
                anvil_tls_cert =
                    Some(PathBuf::from(args.get(i).unwrap_or_else(|| {
                        die("--anvil-tls-cert requires a PEM path")
                    })));
                i += 1;
            }
            "--anvil-tls-key" => {
                i += 1;
                anvil_tls_key =
                    Some(PathBuf::from(args.get(i).unwrap_or_else(|| {
                        die("--anvil-tls-key requires a PEM path")
                    })));
                i += 1;
            }
            "--anvil-tls-server-name" => {
                i += 1;
                anvil_tls_server_name = Some(
                    args.get(i)
                        .unwrap_or_else(|| die("--anvil-tls-server-name requires a DNS name or IP"))
                        .clone(),
                );
                i += 1;
            }
            "--pg-dsn" => {
                i += 1;
                pg_dsn = Some(
                    args.get(i)
                        .unwrap_or_else(|| die("--pg-dsn requires postgres://..."))
                        .clone(),
                );
                i += 1;
            }
            "--pg-dsn-file" => {
                i += 1;
                let path = args
                    .get(i)
                    .unwrap_or_else(|| die("--pg-dsn-file requires a file path"));
                let content = std::fs::read_to_string(path).unwrap_or_else(die);
                pg_dsn = Some(content.trim().to_string());
                i += 1;
            }
            "--shard-id" => {
                i += 1;
                shard_id = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("invalid --shard-id"));
                i += 1;
            }
            "--consumer-id" => {
                i += 1;
                consumer_id = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("invalid --consumer-id"));
                i += 1;
            }
            "--batch-frames" => {
                i += 1;
                batch_frames = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("invalid --batch-frames"));
                i += 1;
            }
            other => die(format!("unknown argument '{other}'")),
        }
    }

    if (anvil_tls_cert.is_some() || anvil_tls_key.is_some() || anvil_tls_server_name.is_some())
        && anvil_tls_ca.is_none()
    {
        die::<_, ()>(
            "--anvil-tls-ca is required when using --anvil-tls-cert, --anvil-tls-key, or --anvil-tls-server-name",
        );
    }
    let anvil_client_id = match (anvil_tls_cert.as_deref(), anvil_tls_key.as_deref()) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => die("--anvil-tls-cert and --anvil-tls-key must be provided together"),
    };
    let anvil_tls = anvil_tls_ca
        .as_ref()
        .map(|ca| build_client_tls_config(Some(ca.as_path()), anvil_client_id).unwrap_or_else(die));

    let env_non_empty = |k: &str| env::var(k).ok().filter(|s| !s.is_empty());
    let mut anvil_endpoints: Vec<NetEndpoint> = Vec::new();
    for tok in anvil_addr_raw.split(['+', ',']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        anvil_endpoints.push(NetEndpoint::parse(trimmed).unwrap_or_else(die));
    }
    if anvil_endpoints.is_empty() {
        die::<_, ()>("--anvil-addr must specify at least one valid HOST:PORT endpoint");
    }
    let dsn = pg_dsn
        .or_else(|| env_non_empty("ANVIL_PG_DSN"))
        .unwrap_or_else(|| {
            die("PostgreSQL DSN required via ANVIL_PG_DSN, --pg-dsn-file, or --pg-dsn")
        });
    let pg_cfg = PgConfig::parse_dsn(&dsn).unwrap_or_else(die);
    // Reconcile calls `Metrics` + `TrialBalance` (Client/Admin scope), while CDC streaming
    // calls `FetchWalFrames` + `AckCdcLsn` (Replication/Admin scope) (N-P1-06).
    let auth_token = if reconcile_once {
        env_non_empty("ANVIL_AUTH_TOKEN")
            .or_else(|| env_non_empty("ANVIL_ADMIN_TOKEN"))
            .or_else(|| env_non_empty("ANVIL_API_TOKEN"))
            .or_else(|| env_non_empty("ANVIL_REPLICATION_TOKEN"))
    } else {
        env_non_empty("ANVIL_REPLICATION_TOKEN")
            .or_else(|| env_non_empty("ANVIL_AUTH_TOKEN"))
            .or_else(|| env_non_empty("ANVIL_ADMIN_TOKEN"))
    };

    install_shutdown_handlers();

    if reconcile_once {
        let mut pg =
            connect_pg_with_retry(&pg_cfg, 10, Duration::from_millis(500)).unwrap_or_else(die);
        if init_schema {
            pg.init_schema().unwrap_or_else(die);
        }
        let mut anvil = discover_reconcile_primary(
            &anvil_endpoints,
            anvil_tls.as_ref(),
            anvil_tls_server_name.as_deref(),
            auth_token.as_deref(),
        )
        .unwrap_or_else(die);
        let rep = reconcile_anvil_with_postgres(shard_id, &mut anvil, &mut pg).unwrap_or_else(die);
        println!(
            "=== Cross-System Reconciliation (Shard {}) ===",
            rep.shard_id
        );
        println!(
            "Anvil Hot Core: lsn={}  head_hash={}",
            rep.anvil_lsn, rep.anvil_head_hash
        );
        println!(
            "PostgreSQL CDC: lsn={}  head_hash={}",
            rep.pg_checkpoint_lsn, rep.pg_head_hash
        );
        println!("PG Double-Entry Balanced: {}", rep.pg_double_entry_balanced);
        println!(
            "Caught Up & Hash Match:   {}",
            rep.caught_up_and_hash_matched
        );
        println!("Balances Match Exactly:   {}", rep.balances_matched);
        println!(
            "OVERALL RECONCILE:        {}",
            if rep.ok { "PASS" } else { "MISMATCH" }
        );
        if !rep.ok {
            process::exit(1);
        }
        return;
    }

    let ep_list: Vec<&str> = anvil_endpoints.iter().map(|e| e.as_str()).collect();
    println!("=== Anvil PostgreSQL CDC Worker ===");
    println!(
        "Anvil Core: [{}] (shard={shard_id}, consumer_id={consumer_id}, tls={}, auth={})",
        ep_list.join(", "),
        anvil_tls.is_some(),
        auth_token.is_some()
    );
    println!(
        "PostgreSQL: {}:{}/{} (user={})",
        pg_cfg.host, pg_cfg.port, pg_cfg.database, pg_cfg.user
    );

    let sink = connect_pg_with_retry(&pg_cfg, 30, Duration::from_secs(1)).unwrap_or_else(die);
    let stop = Arc::new(AtomicBool::new(false));
    let worker = CdcWorker::start_ha_with_auth(
        shard_id,
        consumer_id,
        anvil_endpoints,
        sink,
        init_schema,
        batch_frames,
        Arc::clone(&stop),
        anvil_tls,
        anvil_tls_server_name,
        auth_token,
    )
    .unwrap_or_else(die);

    println!(
        "Streaming WAL -> PostgreSQL (initial checkpoint LSN={}). Press Ctrl-C to stop.",
        worker.last_projected_lsn()
    );

    let mut last_logged = worker.last_projected_lsn();
    while !is_shutdown_requested() {
        thread::sleep(Duration::from_millis(200));
        let cur = worker.last_projected_lsn();
        if cur != last_logged {
            println!("Projected & ACKed up to LSN {cur}");
            last_logged = cur;
        }
    }

    println!("\nStopping anvil-cdc worker cleanly...");
    stop.store(true, Ordering::SeqCst);
    worker.stop();
    println!("Stopped at LSN {last_logged}.");
}

fn connect_pg_with_retry(
    cfg: &PgConfig,
    max_attempts: u32,
    delay: Duration,
) -> anvil::BankResult<PostgresSink> {
    let mut last_err = None;
    for attempt in 1..=max_attempts.max(1) {
        if is_shutdown_requested() {
            return Err(anvil::BankError::new(
                anvil::ErrorCode::EngineShuttingDown,
                "shutdown requested while connecting to PostgreSQL",
            ));
        }
        match PostgresSink::connect(cfg.clone()) {
            Ok(sink) => return Ok(sink),
            Err(e) => {
                if attempt < max_attempts {
                    eprintln!(
                        "[anvil-cdc] PostgreSQL connect attempt {attempt}/{max_attempts} failed: {e}; retrying..."
                    );
                    thread::sleep(delay);
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anvil::BankError::new(
            anvil::ErrorCode::StorageIo,
            "failed to connect to PostgreSQL",
        )
    }))
}

fn discover_reconcile_primary(
    endpoints: &[NetEndpoint],
    tls: Option<&Arc<rustls::ClientConfig>>,
    server_name: Option<&str>,
    auth_token: Option<&str>,
) -> anvil::BankResult<BinaryClient> {
    let mut best: Option<(u64, u64, BinaryClient)> = None;
    let mut last_err = None;

    for ep in endpoints {
        let conn = match tls {
            Some(tls_cfg) => BinaryClient::connect_tls_endpoint(
                ep,
                server_name,
                Arc::clone(tls_cfg),
                Duration::from_secs(5),
                Duration::from_secs(30),
                None,
            ),
            None => BinaryClient::connect_endpoint(
                ep,
                Duration::from_secs(5),
                Duration::from_secs(30),
                None,
            ),
        };
        let mut client = match conn {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if let Some(tok) = auth_token
            && let Err(e) = client.authenticate(tok)
        {
            last_err = Some(e);
            continue;
        }
        match client.metrics() {
            Ok(m) if m.role_is_primary && !m.wal_poisoned => {
                let rank = (m.term, m.last_lsn);
                let better = best
                    .as_ref()
                    .map(|(bt, bl, _)| rank > (*bt, *bl))
                    .unwrap_or(true);
                if better {
                    best = Some((m.term, m.last_lsn, client));
                }
            }
            Ok(m) => {
                last_err = Some(anvil::BankError::new(
                    anvil::ErrorCode::NotLeader,
                    format!(
                        "endpoint {ep} is not a healthy Primary (role_is_primary={}, wal_poisoned={})",
                        m.role_is_primary, m.wal_poisoned
                    ),
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }

    best.map(|(_, _, c)| c).ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            anvil::BankError::new(
                anvil::ErrorCode::ShardUnavailable,
                "no healthy Primary found among configured --anvil-addr endpoints",
            )
        })
    })
}

fn die<T: std::fmt::Display, R>(msg: T) -> R {
    eprintln!("error: {msg}");
    process::exit(1);
}
