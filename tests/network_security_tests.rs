#![allow(clippy::field_reassign_with_default)]

//! Network Security, TLS 1.3/mTLS, Slowloris, HTTP Smuggling, RBAC, SSRF & Parser Tests.

mod common;

use anvil::protocol::AuthScope;
use anvil::protocol::binary::WireOpcode;
use anvil::protocol::json::parse_json;
use anvil::{
    AccountFlags, AccountType, AuthConfig, BankService, BinaryClient, BinaryServer,
    BinaryServerConfig, ColdStore, CoreBankEngine, CreateAccountInput, CreateCustomerInput,
    CreateProductInput, Currency, CustomerType, DayCountConvention, EngineConfig, ErrorCode,
    FastMap, FixedStr, HttpServer, HttpServerConfig, KycTier, NetEndpoint, ProductCategory,
    RemoteShardConfig, RemoteShardTemplate, RouterServer, RouterServerConfig, ShardEndpoint,
    ShardStrategy, ShardedCluster, SyncPolicy, TransferFlags, TransferInput,
    build_client_tls_config, build_server_tls_config, ct_eq_token, resolve_socket_addr,
    transfer_code, transit_gl_account_id,
};
use common::{
    encode_wire_header_only, send_http, send_raw_http_full, send_raw_http_status,
    send_raw_http_text, tmp_dir,
};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[test]
fn test_http_smuggling_bounded_headers_rbac_and_binary_wire_error_codes() {
    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let svc = BankService::start(engine, 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let auth = AuthConfig {
        api_token: Some("client-secret-123".to_string()),
        admin_token: Some("admin-secret-999".to_string()),
        replication_token: Some("repl-secret-777".to_string()),
    };

    let mut http_cfg = HttpServerConfig::default();
    http_cfg.auth = auth.clone();
    let http_srv =
        HttpServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), http_cfg)
            .unwrap();
    let http_addr = http_srv.local_addr();

    let mut bin_cfg = BinaryServerConfig::default();
    bin_cfg.auth = auth;
    let bin_srv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bin_cfg)
            .unwrap();
    let bin_addr = bin_srv.local_addr();

    let send_raw_http = |payload: &[u8]| -> String {
        let mut s = TcpStream::connect(http_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(payload);
        let _ = s.flush();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    };

    // N-01: Unauthenticated request -> 401 Unauthorized; Client token on admin -> 403 Forbidden!
    let r_unauth =
        send_raw_http(b"GET /v1/ledgers HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r_unauth.starts_with("HTTP/1.1 401"), "got: {r_unauth}");

    let r_forbid = send_raw_http(
        b"POST /v1/admin/promote HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-123\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"term\":2}",
    );
    assert!(r_forbid.starts_with("HTTP/1.1 403"), "got: {r_forbid}");

    let r_ok = send_raw_http(
        b"GET /v1/ledgers HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-123\r\nConnection: close\r\n\r\n",
    );
    assert!(r_ok.starts_with("HTTP/1.1 200"), "got: {r_ok}");

    // N-02: Single-socket 90 KiB header line with NO newline MUST return 431 (not OOM crash!)
    let mut giant_line = b"GET /health HTTP/1.1\r\nX-Bomb: ".to_vec();
    giant_line.resize(90 * 1024, b'A');
    let r_431 = send_raw_http(&giant_line);
    assert!(r_431.starts_with("HTTP/1.1 431"), "got: {r_431}");

    // N-04: HTTP/1.1 Request Smuggling vectors MUST ALL be rejected!
    // (a) Transfer-Encoding -> 501
    let r_te = send_raw_http(
        b"POST /v1/ledgers HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert!(r_te.starts_with("HTTP/1.1 501"), "got: {r_te}");

    // (b) Duplicate Content-Length -> 400
    let r_dup_cl = send_raw_http(
        b"POST /v1/ledgers HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{}",
    );
    assert!(r_dup_cl.starts_with("HTTP/1.1 400"), "got: {r_dup_cl}");

    // (c) Leading `+` in Content-Length -> 400
    let r_plus_cl = send_raw_http(
        b"POST /v1/ledgers HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\nConnection: close\r\n\r\n{}",
    );
    assert!(r_plus_cl.starts_with("HTTP/1.1 400"), "got: {r_plus_cl}");

    // (d) Whitespace before `:` -> 400
    let r_ws_hdr =
        send_raw_http(b"GET /health HTTP/1.1\r\nHost : localhost\r\nConnection: close\r\n\r\n");
    assert!(r_ws_hdr.starts_with("HTTP/1.1 400"), "got: {r_ws_hdr}");

    // Server must still be alive & healthy after all DoS/smuggling attacks!
    let r_health =
        send_raw_http(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r_health.starts_with("HTTP/1.1 200"), "got: {r_health}");

    // N-01 & N-07 & NW-P1-02: BinaryServer RBAC + exact ErrorCode round-trip!
    let mut bcli = BinaryClient::connect(bin_addr).unwrap();
    // Unauthenticated protected opcode -> ErrorCode::Unauthorized immediately (pre-payload close!)
    assert_eq!(
        bcli.get_account(999).unwrap_err().code,
        ErrorCode::Unauthorized
    );
    // Reconnect and authenticate as client -> admin opcode returns Forbidden; missing account returns AccountNotFound!
    let mut bcli = BinaryClient::connect(bin_addr).unwrap();
    bcli.authenticate("client-secret-123").unwrap();
    assert_eq!(
        bcli.promote_to_primary(2).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        bcli.get_account(999).unwrap_err().code,
        ErrorCode::AccountNotFound
    );

    http_srv.stop();
    bin_srv.stop();
    svc.shutdown(false).unwrap();
}

#[test]
fn test_fastmap_hash_flooding_resistance_and_strict_json_parsing() {
    // N-05: 20,000 keys crafted with the old XOR-canceling formula `lo = hi * 0x9e3779b97f4a7c15`
    // MUST execute in O(N) (< 100 ms), proving per-instance OS-seeded nonlinear mixing works!
    let t0 = Instant::now();
    let mut map: FastMap<u128, u32> = FastMap::with_capacity(20_000);
    for hi in 1u64..=20_000 {
        let lo = hi.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let key = ((hi as u128) << 64) | (lo as u128);
        map.insert(key, hi as u32);
    }
    for hi in 1u64..=20_000 {
        let lo = hi.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let key = ((hi as u128) << 64) | (lo as u128);
        assert_eq!(map.get(&key), Some(&(hi as u32)));
    }
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "FastMap XOR collision attack took {:?} (O(N^2) regression!)",
        t0.elapsed()
    );

    // N-06: Strict JSON parser rejects duplicate keys, leading zeros, `\u+041`, and decodes surrogates!
    assert!(parse_json(r#"{"amount":100,"amount":999999}"#).is_err());
    assert!(parse_json(r#"{"n":01}"#).is_err());
    assert!(parse_json(r#"{"s":"\u+041"}"#).is_err());
    assert!(parse_json(r#"{"s":"\uD83D"}"#).is_err()); // Unpaired surrogate rejected!
    let rocket = parse_json(r#"{"emoji":"\uD83D\uDE80"}"#).unwrap();
    assert_eq!(rocket.get_str("emoji").unwrap(), "🚀");
    // Reject "+100" numeric string in get_u128
    let plus = parse_json(r#"{"amount":"+100"}"#).unwrap();
    assert!(plus.get_u128("amount").is_err());
}

#[test]
fn test_native_tls13_binary_server_and_client_e2e() {
    let dir = tmp_dir("tls13_e2e");
    fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let srv_key = dir.join("server.key");
    let srv_csr = dir.join("server.csr");
    let srv_cert = dir.join("server.crt");
    let ext_cfg = dir.join("server.ext");
    fs::write(
        &ext_cfg,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    // 1. Generate ephemeral Root CA (CA:TRUE)
    let Ok(ca_out) = std::process::Command::new("openssl")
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
            "/CN=AnvilTestRootCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
    else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        ca_out.status.success(),
        "openssl CA gen failed: {}",
        String::from_utf8_lossy(&ca_out.stderr)
    );

    // 2. Generate leaf server key + CSR + sign with Root CA (CA:FALSE + SAN)
    let csr_out = std::process::Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=localhost",
        ])
        .output()
        .unwrap();
    assert!(
        csr_out.status.success(),
        "openssl CSR failed: {}",
        String::from_utf8_lossy(&csr_out.stderr)
    );

    let sign_out = std::process::Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "openssl leaf sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let srv_tls = build_server_tls_config(&srv_cert, &srv_key, None).unwrap();
    let cli_tls = build_client_tls_config(Some(&ca_cert), None).unwrap();

    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let svc = BankService::start(engine, 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut cfg = BinaryServerConfig::default();
    cfg.tls = Some(srv_tls);
    cfg.auth = AuthConfig {
        api_token: Some("tls-api-tok".to_string()),
        admin_token: Some("tls-admin-tok".to_string()),
        replication_token: None,
    };
    let srv = BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), cfg)
        .unwrap();
    let addr = srv.local_addr();

    // Plaintext client connecting to TLS 1.3 port MUST fail cleanly!
    let mut plain = BinaryClient::connect(addr).unwrap();
    assert!(plain.ping().is_err());

    // Authentic TLS 1.3 client + RBAC authentication succeeds end-to-end!
    let mut tls_cli = BinaryClient::connect_tls(addr, "localhost", Arc::clone(&cli_tls)).unwrap();
    tls_cli.ping().unwrap();
    assert_eq!(
        tls_cli.register_ledger(1, Currency::IDR).unwrap_err().code,
        ErrorCode::Unauthorized
    );
    // Pre-payload unauth rejection closes the socket immediately (NW-P1-02); reconnect cleanly!
    let mut tls_cli = BinaryClient::connect_tls(addr, "localhost", cli_tls).unwrap();
    tls_cli.authenticate("tls-api-tok").unwrap();
    // R2-P0-04: `register_ledger` requires Admin scope (api-only token MUST be Forbidden!)
    assert_eq!(
        tls_cli.register_ledger(1, Currency::IDR).unwrap_err().code,
        ErrorCode::Forbidden
    );
    tls_cli.authenticate("tls-admin-tok").unwrap();
    tls_cli.register_ledger(1, Currency::IDR).unwrap();
    assert_eq!(tls_cli.metrics().unwrap().ledger_count, 1);

    srv.stop();
    svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_auth_config_fail_closed_and_constant_time_token_comparison() {
    // (a) Replication-only config MUST NEVER accept arbitrary tokens or replication token on Client/Admin!
    let repl_only = AuthConfig {
        api_token: None,
        admin_token: None,
        replication_token: Some("repl-only-secret".to_string()),
    };
    assert_eq!(
        repl_only
            .authorize(AuthScope::Client, Some("random-attacker-token"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        repl_only
            .authorize(AuthScope::Client, Some("repl-only-secret"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        repl_only
            .authorize(AuthScope::Admin, Some("repl-only-secret"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert!(
        repl_only
            .authorize(AuthScope::Replication, Some("repl-only-secret"))
            .is_ok()
    );

    // (b) API-only config MUST NEVER escalate API clients to Admin or Replication!
    let api_only = AuthConfig {
        api_token: Some("api-only-secret".to_string()),
        admin_token: None,
        replication_token: None,
    };
    assert!(
        api_only
            .authorize(AuthScope::Client, Some("api-only-secret"))
            .is_ok()
    );
    assert_eq!(
        api_only
            .authorize(AuthScope::Admin, Some("api-only-secret"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        api_only
            .authorize(AuthScope::Replication, Some("api-only-secret"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // (c) Admin satisfies all scopes; missing token returns Unauthorized.
    let admin_only = AuthConfig {
        api_token: None,
        admin_token: Some("admin-root-secret".to_string()),
        replication_token: None,
    };
    assert!(
        admin_only
            .authorize(AuthScope::Client, Some("admin-root-secret"))
            .is_ok()
    );
    assert!(
        admin_only
            .authorize(AuthScope::Admin, Some("admin-root-secret"))
            .is_ok()
    );
    assert!(
        admin_only
            .authorize(AuthScope::Replication, Some("admin-root-secret"))
            .is_ok()
    );
    assert_eq!(
        admin_only
            .authorize(AuthScope::Client, None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );

    // (d) Constant-length SHA-256 token equality helper (R2-P2-05).
    assert!(ct_eq_token(b"super-secret-token", b"super-secret-token"));
    assert!(!ct_eq_token(b"super-secret-token", b"super-secret-toke"));
    assert!(!ct_eq_token(b"short", b"much-longer-token"));
}

// ============================================================================
// 2. R2-P0-02, R2-P0-03, R2-P0-04, R2-P2-01, R2-P2-05:
//    AccountFlags Immutability, Loan Disbursement Guard, Product GL/Rate Cap,
//    Admin Isolation & Strict HTTP/1.1 Parsing
// ============================================================================

#[test]
fn test_rbac_route_isolation_account_flags_loan_disburse_and_product_gl() {
    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let svc = BankService::start(engine, 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let auth = AuthConfig {
        api_token: Some("client-tok".to_string()),
        admin_token: Some("admin-tok".to_string()),
        replication_token: Some("repl-tok".to_string()),
    };

    let mut http_cfg = HttpServerConfig::default();
    http_cfg.auth = auth.clone();
    let http_srv =
        HttpServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), http_cfg)
            .unwrap();
    let haddr = http_srv.local_addr();

    let mut bin_cfg = BinaryServerConfig::default();
    bin_cfg.auth = auth;
    let bin_srv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bin_cfg)
            .unwrap();
    let baddr = bin_srv.local_addr();

    // Admin sets up Ledger 1, Vault GL, Transit GL, Interest GL, Fee GL, Customer 1, Alice
    let mut admin_cli = BinaryClient::connect(baddr).unwrap();
    admin_cli.authenticate("admin-tok").unwrap();
    admin_cli.register_ledger(1, Currency::IDR).unwrap();
    let transit_id = transit_gl_account_id(1);
    for (id, ty, flags, name) in [
        (100, AccountType::Asset, AccountFlags::IS_SYSTEM_GL, "VAULT"),
        (
            transit_id,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL.union(AccountFlags::SYSTEM_TRANSIT),
            "TRANSIT_1",
        ),
        (
            101,
            AccountType::Expense,
            AccountFlags::IS_SYSTEM_GL,
            "INT_EXP",
        ),
        (
            102,
            AccountType::Revenue,
            AccountFlags::IS_SYSTEM_GL,
            "FEE_REV",
        ),
        (
            103,
            AccountType::Revenue,
            AccountFlags::IS_SYSTEM_GL,
            "LOAN_INT_REV",
        ),
    ] {
        admin_cli
            .create_account(&CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: ty,
                flags,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: (id & 0xFFFF) as u16,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }
    admin_cli
        .create_customer(&CreateCustomerInput {
            id: 1,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Alice"),
            external_ref: FixedStr::from_str_trunc("CIF-1"),
            daily_debit_limit: 1_000_000,
        })
        .unwrap();
    admin_cli
        .create_account(&CreateAccountInput {
            id: 2001,
            customer_id: 1,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2001,
            name: FixedStr::from_str_trunc("ALICE"),
        })
        .unwrap();
    admin_cli
        .submit_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 100,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 10_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }])
        .unwrap();
    admin_cli
        .update_account(
            2001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::FROZEN)),
            None,
            None,
            None,
        )
        .unwrap();

    // --- R2-P0-02: Client CANNOT strip TRANSIT/FROZEN or create privileged GL/MIGRATED accounts ---
    let (st, _) = send_http(
        haddr,
        "PATCH",
        &format!("/v1/accounts/{transit_id}"),
        Some("client-tok"),
        Some(r#"{"flags":0}"#),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        haddr,
        "PATCH",
        "/v1/accounts/2001",
        Some("client-tok"),
        Some(r#"{"flags":1}"#),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        haddr,
        "PATCH",
        "/v1/customers/1",
        Some("client-tok"),
        Some(r#"{"status":"ACTIVE"}"#),
    );
    assert_eq!(st, 403);

    // Client POST /v1/accounts with IS_SYSTEM_GL, SYSTEM_TRANSIT, MIGRATED, or unknown bits -> REJECTED!
    for bad_flags in [
        AccountFlags::IS_SYSTEM_GL.bits(),
        AccountFlags::SYSTEM_TRANSIT.bits(),
        AccountFlags::MIGRATED.bits(),
        0x8000_0000u32,
    ] {
        let (st, _) = send_http(
            haddr,
            "POST",
            "/v1/accounts",
            Some("client-tok"),
            Some(&format!(
                r#"{{"id":3001,"ledger_id":1,"account_type":"LIABILITY","flags":{bad_flags},"name":"BAD"}}"#
            )),
        );
        assert!(
            st == 400 || st == 403,
            "expected 400/403 for flags {bad_flags:#x}, got {st}"
        );
    }

    // Binary client also cannot plant IS_SYSTEM_GL or use transit_gl_account_id!
    let mut client_cli = BinaryClient::connect(baddr).unwrap();
    client_cli.authenticate("client-tok").unwrap();
    assert_eq!(
        client_cli
            .create_account(&CreateAccountInput {
                id: 3002,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 3002,
                name: FixedStr::from_str_trunc("ROGUE"),
            })
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        client_cli
            .create_account(&CreateAccountInput {
                id: transit_gl_account_id(99),
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: AccountType::Asset,
                flags: AccountFlags::NONE,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 99,
                name: FixedStr::from_str_trunc("FAKE_TRANSIT"),
            })
            .unwrap_err()
            .code,
        ErrorCode::ReservedSystemAccount
    );

    // Even Admin CANNOT strip SYSTEM_TRANSIT / IS_SYSTEM_GL or set MIGRATED with non-zero balance!
    assert_eq!(
        admin_cli
            .update_account(
                transit_id,
                Some(AccountFlags::IS_SYSTEM_GL),
                None,
                None,
                None
            )
            .unwrap_err()
            .code,
        ErrorCode::ReservedSystemAccount
    );
    assert_eq!(
        admin_cli
            .update_account(100, Some(AccountFlags::NONE), None, None, None)
            .unwrap_err()
            .code,
        ErrorCode::ReservedSystemAccount
    );
    assert_eq!(
        admin_cli
            .update_account(
                2001,
                Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS.union(AccountFlags::MIGRATED)),
                None,
                None,
                None,
            )
            .unwrap_err()
            .code,
        ErrorCode::AccountHasNonZeroBalance
    );

    // --- R2-P0-03: Loan disbursement Admin-only & cannot drain TRANSIT_GL / Vault / non-Loan accounts ---
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/loans/disburse",
        Some("client-tok"),
        Some(&format!(
            r#"{{"transfer_id":99,"loan_account_id":"{transit_id}","target_account_id":2001,"amount":500000}}"#
        )),
    );
    assert_eq!(st, 403);
    // Unfreeze Alice so we test engine-level disburse_loan guard under Admin too
    admin_cli
        .update_account(
            2001,
            Some(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS),
            None,
            None,
            None,
        )
        .unwrap();
    // Admin trying to disburse from TRANSIT_GL or Vault GL MUST fail!
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/loans/disburse",
        Some("admin-tok"),
        Some(&format!(
            r#"{{"transfer_id":100,"loan_account_id":"{transit_id}","target_account_id":2001,"amount":500000}}"#
        )),
    );
    assert!(
        st == 400 || st == 403 || st == 422,
        "expected 400/403/422, got {st}"
    );
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/loans/disburse",
        Some("admin-tok"),
        Some(
            r#"{"transfer_id":101,"loan_account_id":100,"target_account_id":2001,"amount":500000}"#,
        ),
    );
    assert!(
        st == 400 || st == 403 || st == 422,
        "expected 400/403/422, got {st}"
    );

    // Legitimate Loan Product + Loan Asset Account disbursement succeeds under Admin!
    admin_cli
        .create_product(&CreateProductInput {
            id: 50,
            code: FixedStr::from_str_trunc("LOAN12"),
            name: FixedStr::from_str_trunc("Personal Loan"),
            category: ProductCategory::Loan,
            ledger_id: 1,
            annual_interest_rate_ppm: 120_000,
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 0,
            monthly_maintenance_fee: 0,
            transfer_fee_flat: 0,
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            default_overdraft_limit: 0,
            min_balance: 0,
            max_single_debit: 0,
            interest_gl_account_id: 103,
            fee_income_gl_account_id: 102,
        })
        .unwrap();
    admin_cli
        .create_account(&CreateAccountInput {
            id: 2500,
            customer_id: 1,
            ledger_id: 1,
            product_id: 50,
            account_type: AccountType::Asset,
            flags: AccountFlags::NONE,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 2500,
            name: FixedStr::from_str_trunc("ALICE_LOAN"),
        })
        .unwrap();
    let (st, body) = send_http(
        haddr,
        "POST",
        "/v1/loans/disburse",
        Some("admin-tok"),
        Some(
            r#"{"transfer_id":102,"loan_account_id":2500,"target_account_id":2001,"amount":50000}"#,
        ),
    );
    assert_eq!(st, 200, "legit loan disburse failed: {body}");

    // --- R2-P0-04 & R2-P2-01: Products, Ledgers, Integrity are Admin-only + GL/rate validation ---
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/products",
        Some("client-tok"),
        Some(r#"{"id":99,"code":"BAD","name":"Bad","category":"SAVINGS","ledger_id":1}"#),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        haddr,
        "POST",
        "/v1/ledgers",
        Some("client-tok"),
        Some(r#"{"ledger_id":2,"currency":"USD"}"#),
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(haddr, "GET", "/v1/integrity", Some("client-tok"), None);
    assert_eq!(st, 403);
    assert_eq!(
        client_cli
            .register_ledger(2, Currency::USD)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        client_cli.demote_to_follower(2).unwrap_err().code,
        ErrorCode::Forbidden
    );

    // Admin product pointing `interest_gl_account_id` at non-GL Alice (2001) or TRANSIT_GL -> REJECTED!
    assert!(
        admin_cli
            .create_product(&CreateProductInput {
                id: 51,
                code: FixedStr::from_str_trunc("ROGUE1"),
                name: FixedStr::from_str_trunc("Rogue GL"),
                category: ProductCategory::Savings,
                ledger_id: 1,
                annual_interest_rate_ppm: 50_000,
                day_count: DayCountConvention::Act365Fixed,
                min_balance_for_interest: 0,
                monthly_maintenance_fee: 0,
                transfer_fee_flat: 0,
                transfer_fee_bps: 0,
                transfer_fee_min: 0,
                transfer_fee_max: 0,
                default_overdraft_limit: 0,
                min_balance: 0,
                max_single_debit: 0,
                interest_gl_account_id: 2001, // NOT a system GL!
                fee_income_gl_account_id: 0,
            })
            .is_err()
    );
    assert!(
        admin_cli
            .create_product(&CreateProductInput {
                id: 52,
                code: FixedStr::from_str_trunc("ROGUE2"),
                name: FixedStr::from_str_trunc("Transit GL"),
                category: ProductCategory::Savings,
                ledger_id: 1,
                annual_interest_rate_ppm: 50_000,
                day_count: DayCountConvention::Act365Fixed,
                min_balance_for_interest: 0,
                monthly_maintenance_fee: 0,
                transfer_fee_flat: 0,
                transfer_fee_bps: 0,
                transfer_fee_min: 0,
                transfer_fee_max: 0,
                default_overdraft_limit: 0,
                min_balance: 0,
                max_single_debit: 0,
                interest_gl_account_id: transit_id, // SYSTEM_TRANSIT forbidden!
                fee_income_gl_account_id: 0,
            })
            .is_err()
    );
    // Rate > 1_000_000 ppm (100% APR) rejected!
    assert_eq!(
        admin_cli
            .create_product(&CreateProductInput {
                id: 53,
                code: FixedStr::from_str_trunc("HUGE"),
                name: FixedStr::from_str_trunc("Huge APR"),
                category: ProductCategory::Savings,
                ledger_id: 1,
                annual_interest_rate_ppm: 2_000_000,
                day_count: DayCountConvention::Act365Fixed,
                min_balance_for_interest: 0,
                monthly_maintenance_fee: 0,
                transfer_fee_flat: 0,
                transfer_fee_bps: 0,
                transfer_fee_min: 0,
                transfer_fee_max: 0,
                default_overdraft_limit: 0,
                min_balance: 0,
                max_single_debit: 0,
                interest_gl_account_id: 101,
                fee_income_gl_account_id: 0,
            })
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // --- R2-P2-05: Strict HTTP/1.1 duplicate Authorization, bare CR, and `//` path collapse ---
    assert_eq!(
        send_raw_http_status(
            haddr,
            b"GET /v1/metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer admin-tok\r\nAuthorization: Bearer client-tok\r\nConnection: close\r\n\r\n",
        ),
        400
    );
    assert_eq!(
        send_raw_http_status(
            haddr,
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nX-Evil: foo\rbar\r\nConnection: close\r\n\r\n",
        ),
        400
    );
    assert_eq!(
        send_raw_http_status(
            haddr,
            b"GET //v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ),
        400
    );

    http_srv.stop();
    bin_srv.stop();
    svc.shutdown(false).unwrap();
}

// ============================================================================
// 3. R2-P0-05 & R2-P1-14: Linked-Chain Fee-Evasion Attack & Reversal/Post Compliance
// ============================================================================

#[test]
fn test_router_ssrf_ip_allowlist_and_invalid_shard_id_rejection() {
    let svc0 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        1024,
        32,
    )
    .unwrap();
    let cluster = Arc::new(
        ShardedCluster::new(
            vec![ShardEndpoint::local(svc0.client())],
            ShardStrategy::VirtualBuckets { num_buckets: 8 },
            None,
            false,
        )
        .unwrap(),
    );
    cluster.register_ledger(1, Currency::IDR).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut rcfg = RouterServerConfig::default();
    rcfg.auth = AuthConfig {
        api_token: Some("api-tok".to_string()),
        admin_token: Some("adm-tok".to_string()),
        replication_token: None,
    };
    rcfg.allowed_shard_ips = Some(vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    rcfg.recovery_interval = None;
    rcfg.health_check_interval = None;

    let router =
        RouterServer::start("127.0.0.1:0", Arc::clone(&cluster), Arc::clone(&stop), rcfg).unwrap();
    let raddr = router.local_addr();

    // (a) R2-P1-03: Client passing `shard_id: 99999` -> 403 (MUST NOT panic!)
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/accounts",
        Some("api-tok"),
        Some(r#"{"id":1001,"ledger_id":1,"account_type":"LIABILITY","shard_id":99999,"name":"A"}"#),
    );
    assert_eq!(st, 403);

    // Admin passing out-of-bounds `shard_id: 99999` -> 400 InvalidInput (MUST NOT panic!)
    let (st, _) = send_http(
        raddr,
        "POST",
        "/v1/accounts",
        Some("adm-tok"),
        Some(r#"{"id":1001,"ledger_id":1,"account_type":"LIABILITY","shard_id":99999,"name":"A"}"#),
    );
    assert_eq!(st, 400);

    // (b) R2-P1-04: SSRF to non-allowlisted IP `10.255.255.1:7000` -> blocked immediately with 403!
    let (st, body) = send_http(
        raddr,
        "POST",
        "/v1/admin/shards",
        Some("adm-tok"),
        Some(r#"{"addr":"10.255.255.1:7000"}"#),
    );
    assert_eq!(st, 403, "expected SSRF allowlist 403, got {st}: {body}");

    // (c) R2-P1-04: Request-supplied `tls_server_name` override MUST be rejected with 400!
    let (st, body) = send_http(
        raddr,
        "POST",
        "/v1/admin/shards",
        Some("adm-tok"),
        Some(r#"{"addr":"127.0.0.1:7000","tls_server_name":"evil.example.com"}"#),
    );
    assert_eq!(
        st, 400,
        "expected SNI override rejection 400, got {st}: {body}"
    );

    router.stop();
    svc0.shutdown(false).unwrap();
}

#[test]
fn test_http_parser_hardening_binary_unauth_eviction_and_wal_pruning_checks() {
    let dir = tmp_dir("net_store");
    let mut cfg = EngineConfig::durable(&dir);
    cfg.sync_policy = SyncPolicy::None;
    cfg.segment_max_bytes = 256; // force multi-segment WAL rotation!
    let svc = BankService::start(CoreBankEngine::open(cfg).unwrap(), 1024, 32).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let auth = AuthConfig {
        api_token: Some("client-tok".to_string()),
        admin_token: Some("admin-tok".to_string()),
        replication_token: None,
    };

    let mut bcfg = BinaryServerConfig::default();
    bcfg.auth = auth.clone();
    let bsrv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bcfg)
            .unwrap();

    let mut hcfg = HttpServerConfig::default();
    hcfg.auth = auth;
    let hsrv = HttpServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), hcfg)
        .unwrap();

    // N-P1-01: Failed `Authenticate` MUST immediately disconnect the socket (no brute-force loop!)
    let mut bad_cli = BinaryClient::connect(bsrv.local_addr()).unwrap();
    assert_eq!(
        bad_cli.authenticate("wrong-token").unwrap_err().code,
        ErrorCode::Unauthorized
    );
    // Subsequent call on the same socket MUST fail (server closed connection) -> ShardUnavailable & desynced!
    let err2 = bad_cli.ping().unwrap_err();
    assert_eq!(err2.code, ErrorCode::ShardUnavailable);
    assert!(bad_cli.is_desynced());
    // N-P1-03: Once `desynced == true`, subsequent calls refuse immediately without touching socket!
    assert_eq!(
        bad_cli.ping().unwrap_err().code,
        ErrorCode::ShardUnavailable
    );

    // N-P2-07: Duplicate Authorization where first header is non-Bearer MUST return 400!
    let (st, _) = send_raw_http_full(
        hsrv.local_addr(),
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNz\r\nAuthorization: Bearer client-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 400);

    // N-P2-08: Request line with trailing `\r\r\n` or embedded CTL MUST return 400!
    let (st, _) = send_raw_http_full(
        hsrv.local_addr(),
        b"GET /health HTTP/1.1\r\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 400);

    // N-P2-10: Sticky `Connection: close` MUST NOT be overridden by later `Connection: keep-alive`!
    let (st, full_resp) = send_raw_http_full(
        hsrv.local_addr(),
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(
        full_resp.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close response header, got:\n{full_resp}"
    );

    // S-P1-01: ColdStore::open rejects anchored table_id == 0!
    let cdir = tmp_dir("cold_zero");
    assert_eq!(
        ColdStore::open(&cdir, &[0]).err().unwrap().code,
        ErrorCode::CorruptSnapshot
    );
    let _ = fs::remove_dir_all(&cdir);

    // S-P2-04: Corrupting SHA-256 `record_hash` inside a closed WAL segment MUST abort `prune_wal()`!
    svc.client().register_ledger(1, Currency::IDR).unwrap();
    svc.client().register_ledger(2, Currency::USD).unwrap();
    svc.client().register_ledger(3, Currency::EUR).unwrap();
    svc.client().register_ledger(4, Currency::SGD).unwrap(); // rotates active segment -> wal-00000001.log is now closed!
    svc.client().create_snapshot().unwrap();

    // Flip 1 byte in the SHA-256 `record_hash` [64..96] of closed `wal-00000001.log`
    // (NOTE: CRC32C covers only [0..28] + payload, NOT [64..96], so ONLY SHA-256 catches this!)
    let seg1 = dir.join("wal-00000001.log");
    let mut raw = fs::read(&seg1).unwrap();
    raw[64] ^= 0xFF;
    fs::write(&seg1, &raw).unwrap();

    // `prune_wal()` MUST return `HashChainBroken` instead of deleting the tampered segment!
    assert_eq!(
        svc.client().prune_wal().unwrap_err().code,
        ErrorCode::HashChainBroken
    );
    assert!(
        seg1.exists(),
        "corrupted WAL segment MUST NOT be deleted by prune_wal!"
    );

    hsrv.stop();
    bsrv.stop();
    svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tls_slowloris_preauth_payload_caps_prebody_rbac_and_router_tchar_headers() {
    let dir = tmp_dir("net_p4");
    let auth = AuthConfig {
        api_token: Some("p4-api-tok".to_string()),
        admin_token: Some("p4-admin-tok".to_string()),
        replication_token: None,
    };

    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let svc = BankService::start(engine, 256, 16).unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    // 1. BinaryServer: NW-P1-02 pre-payload rejection of unauth protected opcode & oversized payload!
    let mut bin_cfg = BinaryServerConfig::default();
    bin_cfg.auth = auth.clone();
    let bin_srv =
        BinaryServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), bin_cfg)
            .unwrap();
    let bin_addr = bin_srv.local_addr();

    // Send 24-byte header declaring SubmitTransfers + 16 MiB payload, sending ZERO payload bytes!
    {
        let mut s = TcpStream::connect(bin_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let hdr = encode_wire_header_only(WireOpcode::SubmitTransfers, 42, 16 * 1024 * 1024);
        let t0 = Instant::now();
        s.write_all(&hdr).unwrap();
        s.flush().unwrap();
        let mut resp_hdr = [0u8; 24];
        s.read_exact(&mut resp_hdr).unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "server must reject unauth 16 MiB frame IMMEDIATELY without waiting for payload"
        );
        let status = u16::from_le_bytes([resp_hdr[6], resp_hdr[7]]);
        let req_id = u64::from_le_bytes(resp_hdr[8..16].try_into().unwrap());
        assert_eq!(req_id, 42);
        assert_eq!(status, ErrorCode::Unauthorized.as_u16());
    }

    // Send 24-byte header declaring Authenticate + 1 MiB payload (> 4 KiB unauth cap), ZERO payload bytes!
    {
        let mut s = TcpStream::connect(bin_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let hdr = encode_wire_header_only(WireOpcode::Authenticate, 43, 1024 * 1024);
        let t0 = Instant::now();
        s.write_all(&hdr).unwrap();
        s.flush().unwrap();
        let mut resp_hdr = [0u8; 24];
        s.read_exact(&mut resp_hdr).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
        let status = u16::from_le_bytes([resp_hdr[6], resp_hdr[7]]);
        let req_id = u64::from_le_bytes(resp_hdr[8..16].try_into().unwrap());
        assert_eq!(req_id, 43);
        assert_eq!(status, ErrorCode::ProtocolError.as_u16());
    }

    // 2. HttpServer: NW-P1-03 pre-body RBAC rejection & GET-with-body rejection!
    let mut http_cfg = HttpServerConfig::default();
    http_cfg.auth = auth.clone();
    let http_srv =
        HttpServer::start_with_config("127.0.0.1:0", svc.client(), Arc::clone(&stop), http_cfg)
            .unwrap();
    let http_addr = http_srv.local_addr();

    // Unauth POST /v1/transfers declaring Content-Length: 4_000_000, sending ZERO body bytes -> immediate 401!
    let t0 = Instant::now();
    let r_unauth_body = send_raw_http_text(
        http_addr,
        b"POST /v1/transfers HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4000000\r\n\r\n",
    );
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert!(
        r_unauth_body.starts_with("HTTP/1.1 401"),
        "got: {r_unauth_body}"
    );

    // Public GET /health declaring Content-Length: 4_000_000, sending ZERO body bytes -> immediate 400!
    let t1 = Instant::now();
    let r_get_body = send_raw_http_text(
        http_addr,
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4000000\r\n\r\n",
    );
    assert!(t1.elapsed() < Duration::from_secs(1));
    assert!(r_get_body.starts_with("HTTP/1.1 400"), "got: {r_get_body}");

    // 3. RouterServer: NW-P1-03 pre-body RBAC & GET-body + NW-P2-01 RFC 9110 tchar delimiter rejection!
    let cluster = Arc::new(
        ShardedCluster::new(
            vec![ShardEndpoint::local(svc.client())],
            ShardStrategy::VirtualBuckets { num_buckets: 8 },
            None,
            false,
        )
        .unwrap(),
    );
    let mut r_cfg = RouterServerConfig::default();
    r_cfg.auth = auth.clone();
    let router_srv = RouterServer::start("127.0.0.1:0", cluster, Arc::clone(&stop), r_cfg).unwrap();
    let router_addr = router_srv.local_addr();

    let t2 = Instant::now();
    let rr_unauth = send_raw_http_text(
        router_addr,
        b"POST /v1/transfers HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n\r\n",
    );
    assert!(t2.elapsed() < Duration::from_secs(1));
    assert!(rr_unauth.starts_with("HTTP/1.1 401"), "got: {rr_unauth}");

    let t3 = Instant::now();
    let rr_get_body = send_raw_http_text(
        router_addr,
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n\r\n",
    );
    assert!(t3.elapsed() < Duration::from_secs(1));
    assert!(
        rr_get_body.starts_with("HTTP/1.1 400"),
        "got: {rr_get_body}"
    );

    // NW-P2-01: RFC 9110 delimiter bytes in RouterServer header names MUST return 400!
    for bad_hdr in [
        "Transfer-Encoding;x: chunked",
        "\"Content-Length\": 5",
        "Authorization=x: Bearer p4-api-tok",
    ] {
        let req = format!(
            "GET /health HTTP/1.1\r\nHost: localhost\r\n{bad_hdr}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_text(router_addr, req.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "RouterServer must reject RFC 9110 delimiter header '{bad_hdr}', got: {resp}"
        );
    }

    // 4. NW-P1-01: Post-Handshake TLS 1.3 Record Slowloris MUST respect `request_deadline`!
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_cert = dir.join("srv.crt");
    let ext_cfg = dir.join("srv.ext");
    fs::write(
        &ext_cfg,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    if let Ok(ca_out) = std::process::Command::new("openssl")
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
            "/CN=AnvilP4CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        && ca_out.status.success()
    {
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "req",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    srv_key.to_str().unwrap(),
                    "-out",
                    srv_csr.to_str().unwrap(),
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-in",
                    srv_csr.to_str().unwrap(),
                    "-CA",
                    ca_cert.to_str().unwrap(),
                    "-CAkey",
                    ca_key.to_str().unwrap(),
                    "-CAcreateserial",
                    "-out",
                    srv_cert.to_str().unwrap(),
                    "-days",
                    "1",
                    "-extfile",
                    ext_cfg.to_str().unwrap(),
                ])
                .output()
                .unwrap()
                .status
                .success()
        );

        let srv_tls = build_server_tls_config(&srv_cert, &srv_key, None).unwrap();
        let cli_tls = build_client_tls_config(Some(&ca_cert), None).unwrap();

        let mut tls_http_cfg = HttpServerConfig::default();
        tls_http_cfg.tls = Some(srv_tls);
        tls_http_cfg.read_timeout = Duration::from_secs(15); // deliberately long SO_RCVTIMEO!
        tls_http_cfg.request_deadline = Duration::from_millis(600); // short wall-clock deadline!
        let tls_http = HttpServer::start_with_config(
            "127.0.0.1:0",
            svc.client(),
            Arc::clone(&stop),
            tls_http_cfg,
        )
        .unwrap();
        let tls_addr = tls_http.local_addr();

        // Complete a real TLS 1.3 handshake, then drip 1 byte every 50 ms of a fake
        // 8 KiB TLS Application Data record (0x17 0x03 0x03 0x20 0x00 ...).
        // Old `StreamOwned::read` -> `complete_io` would hang for minutes;
        // our step-by-step `NetStream::read` MUST sever the socket right around ~600 ms!
        let mut sock = TcpStream::connect(tls_addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let mut cli_conn = rustls::ClientConnection::new(cli_tls, sni).unwrap();
        while cli_conn.is_handshaking() || cli_conn.wants_write() {
            let _ = cli_conn.complete_io(&mut sock).unwrap();
        }
        // Now drip raw ciphertext bytes directly on `sock` (bypassing `cli_conn` framing):
        // TLS record header: ApplicationData(0x17), TLS 1.2 legacy ver(0x03, 0x03), len=0x2000 (8192 bytes)
        let record_hdr = [0x17u8, 0x03, 0x03, 0x20, 0x00];
        sock.write_all(&record_hdr).unwrap();
        sock.flush().unwrap();

        let t_drip = Instant::now();
        let mut severed = false;
        sock.set_nonblocking(false).unwrap();
        for _ in 0..40 {
            // 40 * 60 ms = 2.4 s max budget; server MUST sever around ~0.6 s!
            std::thread::sleep(Duration::from_millis(60));
            if sock.write_all(&[0xAA]).is_err() {
                severed = true;
                break;
            }
            // Also peek with short timeout to detect server FIN even before kernel triggers EPIPE
            sock.set_read_timeout(Some(Duration::from_millis(1)))
                .unwrap();
            let mut probe = [0u8; 16];
            match sock.read(&mut probe) {
                Ok(0) => {
                    severed = true;
                    break;
                }
                Err(e)
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    severed = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(
            severed && t_drip.elapsed() < Duration::from_millis(1800),
            "post-handshake TLS record Slowloris MUST be severed near request_deadline (600ms), elapsed={:?}, severed={severed}",
            t_drip.elapsed()
        );

        tls_http.stop();
    }

    router_srv.stop();
    http_srv.stop();
    bin_srv.stop();
    svc.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_net_endpoint_ssrf_dns_sni_and_dynamic_router_shards() {
    let dir = tmp_dir("dns_ssrf_sni");
    let coord_dir = dir.join("coord");
    let stop = Arc::new(AtomicBool::new(false));

    // 1. Fail-fast syntax/unspecified/port-0 validation in resolve_socket_addr (ZERO 10s spin!)
    let t_bad = Instant::now();
    for bad in [
        "0.0.0.0:7000",
        "[::]:7000",
        "127.0.0.1:0",
        "localhost:0",
        "0:7000",
        "not-an-endpoint",
    ] {
        assert_eq!(
            resolve_socket_addr(bad, 20, Duration::from_millis(500))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput,
            "expected fast InvalidInput for '{bad}'"
        );
    }
    assert!(
        t_bad.elapsed() < Duration::from_millis(250),
        "invalid syntax must fail fast without retrying; took {:?}",
        t_bad.elapsed()
    );

    // 2. Start 2 remote shard servers + HTTP server to verify /health, per-connect SSRF allowlist,
    //    DNS SAN TLS SNI preservation, and POST /v1/admin/shards DNS + alias deduplication!
    let svc0 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        256,
        16,
    )
    .unwrap();
    let svc1 = BankService::start(
        CoreBankEngine::open(EngineConfig::in_memory()).unwrap(),
        256,
        16,
    )
    .unwrap();
    let srv0 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc0.client(),
        Arc::clone(&stop),
        BinaryServerConfig::default(),
    )
    .unwrap();
    let srv1 = BinaryServer::start_with_config(
        "127.0.0.1:0",
        svc1.client(),
        Arc::clone(&stop),
        BinaryServerConfig::default(),
    )
    .unwrap();
    let http0 = HttpServer::start_with_config(
        "127.0.0.1:0",
        svc0.client(),
        Arc::clone(&stop),
        HttpServerConfig::default(),
    )
    .unwrap();

    // GET /health reports healthy JSON with wal_poisoned:false
    let (h_st, h_body) = send_http(http0.local_addr(), "GET", "/health", None, None);
    assert_eq!(h_st, 200);
    assert!(h_body.contains(r#""status":"ok""#), "body={h_body}");
    assert!(h_body.contains(r#""wal_poisoned":false"#), "body={h_body}");

    // Per-connect anti-SSRF IP allowlist blocks `localhost:<port>` when loopback isn't allowlisted!
    let localhost_ep0 =
        NetEndpoint::parse(&format!("localhost:{}", srv0.local_addr().port())).unwrap();
    let deny_allowlist = [IpAddr::from([10, 20, 30, 40])];
    let ssrf_err = BinaryClient::connect_endpoint(
        &localhost_ep0,
        Duration::from_secs(2),
        Duration::from_secs(2),
        Some(&deny_allowlist),
    )
    .err()
    .expect("must reject resolved IP outside allowlist");
    assert_eq!(ssrf_err.code, ErrorCode::Forbidden);

    // DNS-only SAN certificate (NO IP SAN!) succeeds with `server_name = None` via `ep.host()`!
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let srv_key = dir.join("dns.key");
    let srv_csr = dir.join("dns.csr");
    let srv_cert = dir.join("dns.crt");
    let ext_cfg = dir.join("dns.ext");
    fs::write(
        &ext_cfg,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
    )
    .unwrap();
    if let Ok(ca_out) = std::process::Command::new("openssl")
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
            "/CN=AnvilDnsSniCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        && ca_out.status.success()
    {
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "req",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    srv_key.to_str().unwrap(),
                    "-out",
                    srv_csr.to_str().unwrap(),
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-in",
                    srv_csr.to_str().unwrap(),
                    "-CA",
                    ca_cert.to_str().unwrap(),
                    "-CAkey",
                    ca_key.to_str().unwrap(),
                    "-CAcreateserial",
                    "-out",
                    srv_cert.to_str().unwrap(),
                    "-days",
                    "1",
                    "-extfile",
                    ext_cfg.to_str().unwrap(),
                ])
                .output()
                .unwrap()
                .status
                .success()
        );

        let srv_tls = build_server_tls_config(&srv_cert, &srv_key, None).unwrap();
        let cli_tls = build_client_tls_config(Some(&ca_cert), None).unwrap();
        let mut tls_bcfg = BinaryServerConfig::default();
        tls_bcfg.tls = Some(srv_tls);
        let tls_stop = Arc::new(AtomicBool::new(false));
        let tls_srv = BinaryServer::start_with_config(
            "127.0.0.1:0",
            svc0.client(),
            Arc::clone(&tls_stop),
            tls_bcfg,
        )
        .unwrap();
        let dns_tls_ep =
            NetEndpoint::parse(&format!("localhost:{}", tls_srv.local_addr().port())).unwrap();
        let mut tls_cli = BinaryClient::connect_tls_endpoint(
            &dns_tls_ep,
            None, // Must derive SNI = "localhost" from NetEndpoint::host(), NOT resolved IP!
            Arc::clone(&cli_tls),
            Duration::from_secs(3),
            Duration::from_secs(5),
            None,
        )
        .expect("TLS 1.3 handshake must succeed against DNS-only SAN cert using endpoint.host()");
        tls_cli.ping().unwrap();
        tls_srv.stop();
    }

    // 3. Router POST /v1/admin/shards:
    //    - Rejects 0.0.0.0:<shard0_port> (400)
    //    - Rejects localhost:<shard0_port> as resolved-IP duplicate of Shard 0 (409)
    //    - Accepts localhost:<shard1_port> (DNS hostname!) and reloads cleanly from cluster-topo.bin!
    let cluster = Arc::new(
        ShardedCluster::new(
            vec![
                ShardEndpoint::remote_with_config(RemoteShardConfig::single(srv0.local_addr()))
                    .unwrap(),
            ],
            ShardStrategy::VirtualBuckets { num_buckets: 16 },
            Some(coord_dir.clone()),
            true,
        )
        .unwrap(),
    );
    cluster.register_ledger(1, Currency::IDR).unwrap();

    // First test with restrictive allowlist rejecting loopback
    let mut rcfg_deny = RouterServerConfig::default();
    rcfg_deny.allowed_shard_ips = Some(vec![IpAddr::from([10, 0, 0, 1])]);
    rcfg_deny.health_check_interval = None;
    rcfg_deny.recovery_interval = None;
    let router_deny_stop = Arc::new(AtomicBool::new(false));
    let router_deny = RouterServer::start(
        "127.0.0.1:0",
        Arc::clone(&cluster),
        router_deny_stop,
        rcfg_deny,
    )
    .unwrap();
    let (st_forbid, _) = send_http(
        router_deny.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"addr":"localhost:{}"}}"#,
            srv1.local_addr().port()
        )),
    );
    assert_eq!(
        st_forbid, 403,
        "DNS resolving outside allowed_shard_ips must return 403"
    );
    router_deny.stop();

    // Now start router allowing loopback IPs (both v4 & v6)
    let mut rcfg_ok = RouterServerConfig::default();
    rcfg_ok.allowed_shard_ips = Some(vec![
        IpAddr::from([127, 0, 0, 1]),
        "::1".parse::<IpAddr>().unwrap(),
    ]);
    rcfg_ok.health_check_interval = None;
    rcfg_ok.recovery_interval = None;
    let router_ok_stop = Arc::new(AtomicBool::new(false));
    let router_ok =
        RouterServer::start("127.0.0.1:0", Arc::clone(&cluster), router_ok_stop, rcfg_ok).unwrap();

    let (st_unspec, _) = send_http(
        router_ok.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"addr":"0.0.0.0:{}"}}"#,
            srv0.local_addr().port()
        )),
    );
    assert_eq!(
        st_unspec, 400,
        "0.0.0.0:<port> must be rejected as InvalidInput (400)"
    );

    for bad_addr in [
        format!("[::ffff:0.0.0.0]:{}", srv0.local_addr().port()),
        format!("0x0:{}", srv0.local_addr().port()),
        format!("0x7f000001:{}", srv0.local_addr().port()),
    ] {
        let (st_bad, _) = send_http(
            router_ok.local_addr(),
            "POST",
            "/v1/admin/shards",
            None,
            Some(&format!(r#"{{"addr":"{bad_addr}"}}"#)),
        );
        assert_eq!(
            st_bad, 400,
            "bypass endpoint '{bad_addr}' must be rejected (400)"
        );
    }

    let (st_mapped_dup, _) = send_http(
        router_ok.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"addr":"[::ffff:127.0.0.1]:{}"}}"#,
            srv0.local_addr().port()
        )),
    );
    assert_eq!(
        st_mapped_dup, 409,
        "IPv4-mapped IPv6 alias of Shard 0 must be rejected as duplicate (409)"
    );

    let (st_intra_alias, _) = send_http(
        router_ok.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"replicas":["127.0.0.1:{}","localhost:{}"]}}"#,
            srv1.local_addr().port(),
            srv1.local_addr().port()
        )),
    );
    assert_eq!(
        st_intra_alias, 400,
        "intra-shard duplicate alias replicas must be rejected (400)"
    );

    let (st_dup_alias, _) = send_http(
        router_ok.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"addr":"localhost:{}"}}"#,
            srv0.local_addr().port()
        )),
    );
    assert_eq!(
        st_dup_alias, 409,
        "localhost:<shard0_port> must be rejected as duplicate of 127.0.0.1:<shard0_port> (409)"
    );

    let (st_added, body_added) = send_http(
        router_ok.local_addr(),
        "POST",
        "/v1/admin/shards",
        None,
        Some(&format!(
            r#"{{"addr":"localhost:{}"}}"#,
            srv1.local_addr().port()
        )),
    );
    assert_eq!(st_added, 201, "DNS shard add failed: {body_added}");
    assert_eq!(cluster.shard_count(), 2);
    let topo = cluster.topology_snapshot();
    assert_eq!(
        topo.shards[1].replicas,
        vec![format!("localhost:{}", srv1.local_addr().port())],
        "cluster-topo.bin must persist DNS hostname, NOT ephemeral IP"
    );

    router_ok.stop();
    drop(cluster);

    // Reopen cluster from `coord_dir` with RemoteShardTemplate: must reconstruct DNS shard cleanly!
    let reopened = ShardedCluster::open_with_remote_template(
        vec![
            ShardEndpoint::remote_with_config(RemoteShardConfig::single(srv0.local_addr()))
                .unwrap(),
        ],
        ShardStrategy::VirtualBuckets { num_buckets: 16 },
        Some(coord_dir.clone()),
        true,
        Some(RemoteShardTemplate {
            tls: None,
            server_name: None,
            auth_token: None,
            allowed_ips: Some(vec![
                IpAddr::from([127, 0, 0, 1]),
                "::1".parse::<IpAddr>().unwrap(),
            ]),
        }),
    )
    .expect("reopen must reconstruct persisted DNS shard from cluster-topo.bin");
    assert_eq!(reopened.shard_count(), 2);
    assert!(
        reopened
            .consolidated_trial_balance()
            .unwrap()
            .all_globally_balanced
    );

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    http0.stop();
    srv0.stop();
    srv1.stop();
    svc0.shutdown(false).unwrap();
    svc1.shutdown(false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}
