//! Integration tests for Anvil's pure-Rust unified `anvil.toml` configuration system,
//! secret-file loader hardening, `deploy/config/*.toml` example validation, and live
//! binary `--config` / `ANVIL_CONFIG` precedence (`CLI > Env > Config > Defaults`).

use anvil::{AnvilConfig, ErrorCode, read_secret_file};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn clean_anvil_cmd(bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    for var in [
        "ANVIL_CONFIG",
        "ANVIL_API_TOKEN",
        "ANVIL_ADMIN_TOKEN",
        "ANVIL_REPLICATION_TOKEN",
        "ANVIL_SHARD_ADMIN_TOKEN",
        "ANVIL_AUTH_TOKEN",
        "ANVIL_PG_DSN",
        "ANVIL_PG_POOL_SIZE",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn tmp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    p.push(format!("anvil_cfg_{tag}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_get(port: u16, path: &str, token: Option<&str>) -> std::io::Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(250),
    )?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp))
}

#[test]
fn test_all_deploy_config_toml_examples_parse_cleanly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deploy/config");
    let expected = [
        "anvil.recommended.toml",
        "single-node-cold-sstable.toml",
        "single-node-hybrid-cdc.toml",
        "ha-sync-quorum-primary.toml",
        "ha-sync-quorum-follower.toml",
        "cluster-elastic-virtual-buckets.toml",
        "cluster-static-high-tps.toml",
        "dev-in-memory.toml",
    ];
    for name in expected {
        let path = root.join(name);
        let cfg = AnvilConfig::load_file(&path)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        if name == "anvil.recommended.toml" {
            assert_eq!(
                cfg.server.storage.retention_mode.as_deref(),
                Some("hybrid-cdc")
            );
            assert_eq!(cfg.server.replication.min_sync_replicas, Some(1));
            assert_eq!(cfg.server.replication.allowed_replicas, Some(vec![1, 2, 3]));
            // Token-plane isolation: shards omit api_token_file and share shard_admin_token with router & CDC!
            assert_eq!(cfg.server.auth.api_token_file, None);
            assert_eq!(
                cfg.server.auth.admin_token_file,
                cfg.router.auth.shard_admin_token_file
            );
            assert_eq!(
                cfg.cdc.auth.admin_token_file,
                cfg.router.auth.shard_admin_token_file
            );
            // Aligned TLS SAN across replication, router->shard, and CDC->shard
            assert_eq!(
                cfg.server.replication.leader_tls_server_name.as_deref(),
                Some("anvil-shard.internal")
            );
            assert_eq!(
                cfg.router.shard_tls.server_name.as_deref(),
                Some("anvil-shard.internal")
            );
            assert_eq!(
                cfg.cdc.anvil_tls.server_name.as_deref(),
                Some("anvil-shard.internal")
            );
            assert_eq!(cfg.router.strategy.as_deref(), Some("virtual-buckets"));
            assert_eq!(cfg.router.postgres.pool_size, Some(32));
            assert_eq!(cfg.cdc.batch_frames, Some(512));
        }
        if name == "ha-sync-quorum-primary.toml" || name == "ha-sync-quorum-follower.toml" {
            assert_eq!(cfg.server.replication.min_sync_replicas, Some(1));
            assert_eq!(cfg.server.replication.allowed_replicas, Some(vec![1, 2, 3]));
        }
        if name == "cluster-static-high-tps.toml" {
            assert_eq!(cfg.router.strategy.as_deref(), Some("hash"));
            assert_eq!(cfg.router.shards.as_ref().unwrap().len(), 4);
        }
        if name == "dev-in-memory.toml" {
            assert_eq!(cfg.server.storage.in_memory, Some(true));
        }
    }
}

#[test]
fn test_toml_parser_edge_cases_and_secret_file_hardening() {
    let dir_guard = TempDirGuard(tmp_dir("hardening"));
    let dir = &dir_guard.0;

    // 1. Secret file: valid with trailing CRLF + UTF-8 BOM, empty, multiline, NUL, control char, dir, >64 KiB cap
    let good = dir.join("good_secret");
    fs::write(&good, "\u{FEFF}  s3cr3t-token \r\n").unwrap();
    assert_eq!(read_secret_file(&good).unwrap(), "s3cr3t-token");

    let empty = dir.join("empty_secret");
    fs::write(&empty, "   \n").unwrap();
    assert_eq!(
        read_secret_file(&empty).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    let multi = dir.join("multi_secret");
    fs::write(&multi, "line1\nline2\n").unwrap();
    assert_eq!(
        read_secret_file(&multi).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    let nul = dir.join("nul_secret");
    fs::write(&nul, b"abc\0def").unwrap();
    assert_eq!(
        read_secret_file(&nul).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    let ctrl = dir.join("ctrl_secret");
    fs::write(&ctrl, b"abc\x1bdef\n").unwrap();
    assert_eq!(
        read_secret_file(&ctrl).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Boundary control chars (VT 0x0B, FF 0x0C, U+0085 NEL) must NOT be silently stripped by trim
    for boundary_ctrl in [
        b"s3cr3t\x0c\n".as_slice(),
        b"\x0bs3cr3t\n".as_slice(),
        "s3cr3t\u{0085}\n".as_bytes(),
    ] {
        let p = dir.join("boundary_ctrl_secret");
        fs::write(&p, boundary_ctrl).unwrap();
        assert_eq!(
            read_secret_file(&p).unwrap_err().code,
            ErrorCode::InvalidInput,
            "boundary control bytes must be rejected: {boundary_ctrl:?}"
        );
    }

    // Directories (non-regular files) rejected before open
    assert_eq!(
        read_secret_file(dir).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    let huge = dir.join("huge_secret");
    fs::write(&huge, vec![b'a'; 70 * 1024]).unwrap();
    assert_eq!(
        read_secret_file(&huge).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // 2. TOML hardening: UTF-8 BOM, escapes, surrogates, escaped control chars, nested arrays,
    //    bare CR comment smuggling, exact line numbers, cross-field & TLS structural validation
    let bom_escaped = AnvilConfig::parse_toml(
        "\u{FEFF}[server.storage]\ndata_dir = \"/tmp/\\u0061nvil\\U00000031\"\n",
    )
    .unwrap();
    assert_eq!(
        bom_escaped
            .server
            .storage
            .data_dir
            .unwrap()
            .to_str()
            .unwrap(),
        "/tmp/anvil1"
    );
    assert!(
        AnvilConfig::parse_toml("[server.storage]\ndata_dir = \"\\uD800\"\n").is_err(),
        "UTF-16 surrogate in \\uXXXX must be rejected"
    );
    for ctrl_str in [
        "[server.storage]\ndata_dir = \"/tmp/\\u0000x\"\n",
        "[server.storage]\ndata_dir = \"/tmp/\\U0000001Bx\"\n",
        "[server.storage]\ndata_dir = \"/tmp/a\\nb\"\n",
        "[server.storage]\ndata_dir = \"/tmp/a\tb\"\n",
        "[server.storage]\ndata_dir = '/tmp/a\tb'\n",
    ] {
        assert!(
            AnvilConfig::parse_toml(ctrl_str).is_err(),
            "control char in string must be rejected: {ctrl_str:?}"
        );
    }
    assert!(
        AnvilConfig::parse_toml("[router]\nshards = [[\"a\"]]\n").is_err(),
        "nested arrays must be rejected"
    );
    for bare_cr in [
        "[server.storage]\r\nin_memory = true\r",
        "# comment\rin_memory = true\n",
        "[router]\nshards = [\r\"127.0.0.1:7000\"\r]\n",
    ] {
        assert!(
            AnvilConfig::parse_toml(bare_cr).is_err(),
            "bare CR must be rejected everywhere (comment smuggling / arrays / EOL): {bare_cr:?}"
        );
    }

    // Exact line numbers on duplicate section / duplicate key
    let dup_key_err =
        AnvilConfig::parse_toml("[server.storage]\nsync = \"none\"\nsync = \"fsync\"\n")
            .unwrap_err();
    assert!(
        dup_key_err.message.contains("TOML line 3:"),
        "expected exact line 3, got: {dup_key_err}"
    );
    let dup_sec_err =
        AnvilConfig::parse_toml("[server.storage]\nsync = \"none\"\n[server.storage]\n")
            .unwrap_err();
    assert!(
        dup_sec_err.message.contains("TOML line 3:"),
        "expected exact line 3, got: {dup_sec_err}"
    );

    // Cross-field structural checks: in_memory conflicts, partial TLS, quorum deadlock, delimiters, term max
    for invalid in [
        "[server.storage]\nin_memory = true\ndata_dir = \"/tmp/x\"\n",
        "[server.storage]\nin_memory = true\n[server.replication]\nmin_sync_replicas = 1\n",
        "[server.storage]\nin_memory = true\n[server.replication]\nrole = \"follower\"\n",
        "[server.tls]\ncert = \"/a.crt\"\n",
        "[server.tls]\nclient_ca = \"/ca.crt\"\n",
        "[router.shard_tls]\nserver_name = \"anvil.internal\"\n",
        "[cdc.anvil_tls]\ncert = \"/c.crt\"\nkey = \"/c.key\"\n",
        "[server.replication]\nleader_tls_server_name = \"anvil.internal\"\n",
        "[server.replication]\nterm = 18446744073709551615\n",
        "[server.replication]\nallowed_replicas = [1, 1]\n",
        "[server.replication]\nreplica_id = 1\nallowed_replicas = [1]\nmin_sync_replicas = 1\n",
        "[server.replication]\nrole = \"follower\"\nallowed_replicas = [2]\nmin_sync_replicas = 1\n",
        "[router.shard_tls]\nca = \"/ca.crt\"\nserver_name = \"anvil-shard.internal:7000\"\n",
        "[cdc.anvil_tls]\nca = \"/ca.crt\"\nserver_name = \"https://anvil-shard.internal\"\n",
        "[server.replication]\nleader_tls_ca = \"/ca.crt\"\nleader_tls_server_name = \"bad host\"\n",
        "[router]\nshards = [\"127.0.0.1:7000,127.0.0.1:7001\"]\n",
        "[router]\nshards = [\"127.0.0.1:7000+\"]\n",
        "[cdc]\nanvil_addrs = [\"127.0.0.1:7000+127.0.0.1:7001\"]\n",
    ] {
        assert!(
            AnvilConfig::parse_toml(invalid).is_err(),
            "expected structural validation failure for:\n{invalid}"
        );
    }

    // Valid 2-node Primary config omitting `replica_id` with `allowed_replicas = [2]` MUST pass!
    let two_node_primary = AnvilConfig::parse_toml(
        "[server.replication]\nrole = \"primary\"\nallowed_replicas = [2]\nmin_sync_replicas = 1\n",
    )
    .unwrap();
    assert_eq!(two_node_primary.server.replication.replica_id, None);
    assert_eq!(
        two_node_primary.server.replication.allowed_replicas,
        Some(vec![2])
    );

    for bad in [
        "[server.auth]\nadmin_token = \"x\"\n",
        "[server.auth]\nreplication_token = \"x\"\n",
        "[router.auth]\nshard_admin_token = \"x\"\n",
        "[cdc.auth]\nauth_token = \"x\"\n",
        "[cdc.postgres]\npg_dsn = \"postgres://u:p@h/d\"\n",
        "[router.postgres]\npassword = \"p\"\n",
    ] {
        let err = AnvilConfig::parse_toml(bad).unwrap_err();
        assert!(
            err.message.contains("plaintext secret"),
            "expected plaintext secret rejection for {bad:?}, got: {err}"
        );
    }
}

#[test]
fn test_live_server_and_router_unified_toml_and_cli_env_precedence() {
    let dir_guard = TempDirGuard(tmp_dir("live_e2e"));
    let dir = &dir_guard.0;
    let srv_bin_port = free_port();
    let srv_http_port = free_port();
    let rtr_http_port = free_port();
    let rtr_override_port = free_port();

    let api_tok_file = dir.join("api.tok");
    let adm_tok_file = dir.join("adm.tok");
    fs::write(&api_tok_file, "cfg-api-token\n").unwrap();
    fs::write(&adm_tok_file, "cfg-adm-token\n").unwrap();

    let toml_path = dir.join("anvil.toml");
    let srv_data = dir.join("srv-data");
    let rtr_coord = dir.join("rtr-coord");
    let toml = format!(
        r#"
[server.storage]
data_dir = "{srv_data}"
sync = "none"
retention_mode = "cold-sstable"

[server.network]
http_addr = "127.0.0.1:{srv_http_port}"
bin_addr = "127.0.0.1:{srv_bin_port}"

[server.auth]
api_token_file = "{api}"
admin_token_file = "{adm}"

[router]
shards = ["127.0.0.1:{srv_bin_port}"]
http_addr = "127.0.0.1:{rtr_http_port}"
coord_dir = "{rtr_coord}"
strategy = "hash"

[router.auth]
api_token_file = "{api}"
admin_token_file = "{adm}"
shard_admin_token_file = "{adm}"
"#,
        srv_data = srv_data.display(),
        rtr_coord = rtr_coord.display(),
        api = api_tok_file.display(),
        adm = adm_tok_file.display(),
    );
    fs::write(&toml_path, toml).unwrap();

    // 1. Start `anvil-server` via `--config anvil.toml`
    let _srv = ChildGuard(
        clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-server"))
            .arg("--config")
            .arg(&toml_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(http_get(srv_http_port, "/health", None), Ok((200, _))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(http_get(srv_http_port, "/health", None).unwrap().0, 200);
    // Secret file token enforced by `anvil-server`: missing token -> 401, file token -> 200!
    assert_eq!(http_get(srv_http_port, "/metrics", None).unwrap().0, 401);
    assert_eq!(
        http_get(srv_http_port, "/metrics", Some("cfg-api-token"))
            .unwrap()
            .0,
        200
    );

    // 2. Start `anvil-router` via `ANVIL_CONFIG` env + CLI `--http-addr` override + `ANVIL_API_TOKEN` env override!
    let _rtr = ChildGuard(
        clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-router"))
            .env("ANVIL_CONFIG", &toml_path)
            .env("ANVIL_API_TOKEN", "env-override-api-token")
            .arg("--http-addr")
            .arg(format!("127.0.0.1:{rtr_override_port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(http_get(rtr_override_port, "/health", None), Ok((200, _))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Proves CLI `--http-addr` overrode config's `rtr_http_port` AND `ANVIL_API_TOKEN` overrode `api_token_file`!
    assert_eq!(http_get(rtr_override_port, "/health", None).unwrap().0, 200);
    assert_eq!(
        http_get(rtr_override_port, "/metrics", None).unwrap().0,
        401
    );
    assert_eq!(
        http_get(rtr_override_port, "/metrics", Some("cfg-api-token"))
            .unwrap()
            .0,
        403
    );
    let (st, body) = http_get(
        rtr_override_port,
        "/metrics",
        Some("env-override-api-token"),
    )
    .unwrap();
    assert_eq!(st, 200);
    assert!(body.contains(r#""service":"anvil-router""#));
}

#[test]
fn test_binaries_fail_closed_on_invalid_config_and_cdc_config_cli() {
    let dir_guard = TempDirGuard(tmp_dir("fail_closed"));
    let dir = &dir_guard.0;

    let bad_secret = dir.join("bad_secret.toml");
    fs::write(
        &bad_secret,
        "[cdc.postgres]\ndsn = \"postgres://u:p@h/d\"\n",
    )
    .unwrap();

    let bad_unknown = dir.join("bad_unknown.toml");
    fs::write(&bad_unknown, "[server.storage]\nnot_a_real_key = 42\n").unwrap();

    let empty_cfg = dir.join("empty.toml");
    fs::write(&empty_cfg, "# valid empty config\n").unwrap();

    // 1. anvil-cdc rejects inline plaintext secret in config before connecting anywhere
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-cdc"))
        .arg("--config")
        .arg(&bad_secret)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("plaintext secret"),
        "expected plaintext secret error from anvil-cdc, got: {stderr}"
    );

    // 2. anvil-cdc --print-schema succeeds immediately
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-cdc"))
        .arg("--print-schema")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("CREATE TABLE IF NOT EXISTS anvil_transfers"));

    // 3. anvil-server rejects unknown config keys fail-closed
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-server"))
        .arg("--config")
        .arg(&bad_unknown)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown TOML key"),
        "expected unknown TOML key error from anvil-server, got: {stderr}"
    );

    // 4. anvil-router fails cleanly when config has no shards configured
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-router"))
        .arg("--config")
        .arg(&empty_cfg)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[router].shards"),
        "expected missing shards error mentioning [router].shards from anvil-router, got: {stderr}"
    );

    // 5. Duplicate `--config` rejected fail-closed across binaries
    for bin in [
        env!("CARGO_BIN_EXE_anvil-server"),
        env!("CARGO_BIN_EXE_anvil-router"),
        env!("CARGO_BIN_EXE_anvil-cdc"),
    ] {
        let out = clean_anvil_cmd(bin)
            .arg("--config")
            .arg(&empty_cfg)
            .arg("--config")
            .arg(&empty_cfg)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("only be specified once"),
            "expected duplicate --config rejection from {bin}, got: {stderr}"
        );
    }

    // 6. Pre-storage fail-closed: missing secret file aborts BEFORE creating data_dir / coord_dir!
    let untouched_srv_dir = dir.join("must-not-exist-srv");
    let bad_srv_secret_cfg = dir.join("missing_srv_secret.toml");
    fs::write(
        &bad_srv_secret_cfg,
        format!(
            "[server.storage]\ndata_dir = \"{}\"\n[server.auth]\nadmin_token_file = \"{}\"\n",
            untouched_srv_dir.display(),
            dir.join("nonexistent.tok").display()
        ),
    )
    .unwrap();
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-server"))
        .arg("--config")
        .arg(&bad_srv_secret_cfg)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !untouched_srv_dir.exists(),
        "anvil-server must abort BEFORE creating/locking data_dir when a secret file is missing"
    );

    let untouched_rtr_dir = dir.join("must-not-exist-rtr");
    let bad_rtr_secret_cfg = dir.join("missing_rtr_secret.toml");
    fs::write(
        &bad_rtr_secret_cfg,
        format!(
            "[router]\nshards = [\"127.0.0.1:7000\"]\ncoord_dir = \"{}\"\n[router.auth]\napi_token_file = \"{}\"\n",
            untouched_rtr_dir.display(),
            dir.join("nonexistent.tok").display()
        ),
    )
    .unwrap();
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-router"))
        .arg("--config")
        .arg(&bad_rtr_secret_cfg)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !untouched_rtr_dir.exists(),
        "anvil-router must abort BEFORE creating/locking coord_dir when a secret file is missing"
    );

    // 7. anvil-cdc Env > Config token precedence & `--no-init-schema`:
    //    - Without any ANVIL_* token env var, anvil-cdc falls back to `replication_token_file` and fails immediately.
    //    - With `ANVIL_AUTH_TOKEN` set, env chain wins BEFORE any config `*_file` (does NOT fail on missing file)
    //      and prints banner with `auth=true`, accepting `--no-init-schema`.
    let cdc_cfg = dir.join("cdc_env_wins.toml");
    fs::write(
        &cdc_cfg,
        format!(
            "[cdc]\nanvil_addrs = [\"127.0.0.1:1\"]\ninit_schema = true\n[cdc.auth]\nreplication_token_file = \"{}\"\n",
            dir.join("nonexistent_repl.tok").display()
        ),
    )
    .unwrap();
    let out = clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-cdc"))
        .env("ANVIL_PG_DSN", "postgres://user:pass@127.0.0.1:1/db")
        .arg("--config")
        .arg(&cdc_cfg)
        .arg("--no-init-schema")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nonexistent_repl.tok"),
        "without env token, anvil-cdc should try config replication_token_file"
    );

    let mut cdc_child = ChildGuard(
        clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-cdc"))
            .env("ANVIL_AUTH_TOKEN", "env-wins-token")
            .env("ANVIL_PG_DSN", "postgres://user:pass@127.0.0.1:1/db")
            .arg("--config")
            .arg(&cdc_cfg)
            .arg("--no-init-schema")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut reader = BufReader::new(cdc_child.0.stdout.take().unwrap());
    let mut text = String::new();
    for _ in 0..2 {
        let n = reader.read_line(&mut text).unwrap();
        assert!(n > 0, "expected at least 2 banner lines, got: {text:?}");
    }
    assert!(
        text.contains("Anvil PostgreSQL CDC Worker") && text.contains("auth=true"),
        "expected ANVIL_AUTH_TOKEN env to win over missing replication_token_file and print banner, got: {text:?}"
    );

    // 8. Valid 2-node Primary CLI without `--replica-id` and `--allowed-replicas 2 --min-sync-replicas 1`
    //    must NOT falsely subtract follower default ID 2 (boots cleanly)!
    let p_http = free_port();
    let p_bin = free_port();
    let _two_node_srv = ChildGuard(
        clean_anvil_cmd(env!("CARGO_BIN_EXE_anvil-server"))
            .arg("--data-dir")
            .arg(dir.join("two-node-primary"))
            .arg("--role")
            .arg("primary")
            .arg("--allowed-replicas")
            .arg("2")
            .arg("--min-sync-replicas")
            .arg("1")
            .arg("--http-addr")
            .arg(format!("127.0.0.1:{p_http}"))
            .arg("--bin-addr")
            .arg(format!("127.0.0.1:{p_bin}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(http_get(p_http, "/health", None), Ok((200, _))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        http_get(p_http, "/health", None).unwrap().0,
        200,
        "2-node Primary with --allowed-replicas 2 --min-sync-replicas 1 (no --replica-id) must boot cleanly"
    );
}
