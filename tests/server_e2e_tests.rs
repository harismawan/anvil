//! End-to-End Integration Tests for live Binary TCP (`BinaryServer`/`BinaryClient`)
//! and HTTP/1.1 REST API (`HttpServer`) running concurrently on the same `BankService`.

use anvil::protocol::json::parse_json;
use anvil::{
    AccountFlags, AccountType, BankService, BinaryClient, BinaryServer, CoreBankEngine,
    CreateAccountInput, Currency, EngineConfig, EodOptions, FixedStr, HttpServer, TransferFlags,
    TransferInput, transfer_code,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn http_request(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let payload = body.unwrap_or("");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body_part) = resp.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body_part.to_string())
}

#[test]
fn test_binary_tcp_and_http_rest_e2e() {
    let engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    let service = BankService::start(engine, 4096, 64).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));

    let bin_server =
        BinaryServer::start("127.0.0.1:0", service.client(), Arc::clone(&shutdown)).unwrap();
    let http_server =
        HttpServer::start("127.0.0.1:0", service.client(), Arc::clone(&shutdown)).unwrap();

    let bin_addr = bin_server.local_addr();
    let http_addr = http_server.local_addr();

    // 1. Binary TCP: ping, register ledger, create Vault GL & 2 accounts
    let mut bin = BinaryClient::connect(bin_addr).unwrap();
    bin.ping().unwrap();
    bin.register_ledger(1, Currency::IDR).unwrap();

    for (id, ty, flags, name) in [
        (
            1001,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL,
            "GL_VAULT",
        ),
        (
            4001,
            AccountType::Revenue,
            AccountFlags::IS_SYSTEM_GL,
            "GL_FEE",
        ),
        (
            5001,
            AccountType::Expense,
            AccountFlags::IS_SYSTEM_GL,
            "GL_INT_EXP",
        ),
    ] {
        bin.create_account(&CreateAccountInput {
            id,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: ty,
            flags,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: id as u16,
            name: FixedStr::from_str_trunc(name),
        })
        .unwrap();
    }

    // 2. HTTP REST: health check + create product + create customer + create accounts
    let (st, body) = http_request(http_addr, "GET", "/health", None);
    assert_eq!(st, 200);
    assert_eq!(parse_json(&body).unwrap().get_str("status").unwrap(), "ok");

    let (st, _) = http_request(
        http_addr,
        "POST",
        "/v1/products",
        Some(
            r#"{
                "id": 100,
                "code": "SAV-E2E",
                "name": "E2E Savings",
                "category": "SAVINGS",
                "ledger_id": 1,
                "annual_interest_rate_ppm": 36500,
                "day_count": "ACT_365",
                "transfer_fee_flat": 1000,
                "interest_gl_account_id": "5001",
                "fee_income_gl_account_id": "4001"
            }"#,
        ),
    );
    assert_eq!(st, 201);

    let (st, _) = http_request(
        http_addr,
        "POST",
        "/v1/customers",
        Some(r#"{"id":"7001","name":"Rina","kyc_tier":"FULL","daily_debit_limit":"50000000"}"#),
    );
    assert_eq!(st, 201);

    for (aid, name) in [("20001", "Rina Main"), ("20002", "Rina Vault")] {
        let payload = format!(
            r#"{{"id":"{aid}","customer_id":"7001","ledger_id":1,"product_id":100,"name":"{name}"}}"#
        );
        let (st, _) = http_request(http_addr, "POST", "/v1/accounts", Some(&payload));
        assert_eq!(st, 201);
    }

    // 3. Deposit via Binary TCP, then P2P transfer with automatic product fee via HTTP REST!
    let dep = bin
        .submit_transfers(&[TransferInput {
            id: 1000,
            debit_account_id: 1001,
            credit_account_id: 20001,
            ledger_id: 1,
            amount: 5_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Seed via Binary TCP"),
        }])
        .unwrap();
    assert!(dep[0].is_ok());

    let (st, body) = http_request(
        http_addr,
        "POST",
        "/v1/transfers",
        Some(
            r#"{
                "id": "1001",
                "fee_transfer_id": "1002",
                "apply_product_fee": true,
                "debit_account_id": "20001",
                "credit_account_id": "20002",
                "ledger_id": 1,
                "amount": "1000000",
                "memo": "Transfer w/ fee"
            }"#,
        ),
    );
    assert_eq!(st, 200);
    let parsed = parse_json(&body).unwrap();
    assert_eq!(parsed.get_u128("computed_fee").unwrap(), 1000);

    // 4. Verify balances via HTTP GET + Binary TCP GET match identically!
    let (st, body) = http_request(http_addr, "GET", "/v1/accounts/20001", None);
    assert_eq!(st, 200);
    assert_eq!(
        parse_json(&body)
            .unwrap()
            .get_str("posted_balance")
            .unwrap(),
        "3999000"
    );
    assert_eq!(
        bin.get_account(20001).unwrap().posted_balance().unwrap(),
        3_999_000
    );

    // 5. Run EOD via Binary TCP and check statement + integrity via HTTP REST
    let mut eod_opts = EodOptions::month_end(20_100);
    eod_opts.create_snapshot = false;
    let eod = bin.run_eod(eod_opts).unwrap();
    assert!(eod.trial_balance.all_balanced);

    let (st, stmt_body) = http_request(http_addr, "GET", "/v1/accounts/20001/statement", None);
    assert_eq!(st, 200);
    let stmt_json = parse_json(&stmt_body).unwrap();
    assert!(stmt_json.get_str("sha256_digest").unwrap().len() == 64);

    let (st, int_body) = http_request(http_addr, "GET", "/v1/integrity", None);
    assert_eq!(st, 200);
    assert!(
        parse_json(&int_body)
            .unwrap()
            .get_bool("ok", false)
            .unwrap()
    );

    // 6. Loan Schedule Preview via HTTP REST
    let (st, sched_body) = http_request(
        http_addr,
        "POST",
        "/v1/loans/schedule",
        Some(r#"{"principal":"12000000","annual_rate_ppm":120000,"term_months":12}"#),
    );
    assert_eq!(st, 200);
    assert_eq!(
        parse_json(&sched_body)
            .unwrap()
            .get("installments")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        12
    );

    bin_server.stop();
    http_server.stop();
    service.shutdown(false).unwrap();
}
