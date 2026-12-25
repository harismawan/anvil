//! Shared helpers for Anvil integration & security test suites.
#![allow(dead_code)]

use anvil::hash::crc32c_update;
use anvil::protocol::binary::WireOpcode;
use anvil::{
    AccountFlags, AccountType, Amount, CoreBankEngine, CreateAccountInput, CreateCustomerInput,
    Currency, EngineConfig, FixedStr, KycTier, LocalRoutedRecord, Lsn, TransferFlags,
    TransferId, TransferInput, TransferStatus, crc32c, CustomerType, transfer_code,
};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_test_{tag}_{}_{n}_{ts}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

pub fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body_bytes.is_empty() {
        s.write_all(body_bytes).unwrap();
    }
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

pub fn send_raw_http_text(addr: SocketAddr, raw_req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = s.write_all(raw_req);
    let _ = s.flush();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

pub fn send_raw_http_status(addr: SocketAddr, raw_req: &[u8]) -> u16 {
    send_raw_http_text(addr, raw_req)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0)
}

pub fn send_raw_http_full(addr: SocketAddr, raw_req: &[u8]) -> (u16, String) {
    let text = send_raw_http_text(addr, raw_req);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

pub fn generate_test_tls_certs(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_pem = dir.join("srv.pem");
    let ext = dir.join("ext.cnf");

    fs::write(
        &ext,
        "basicConstraints=CA:FALSE\n\
         keyUsage=digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth,clientAuth\n\
         subjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_pem.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=AnvilTestCA",
    ]);
    run(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_pem.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_pem.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    (ca_pem, srv_pem, srv_key)
}

pub fn encode_coord_aloc_v1_frame(
    tx_id: TransferId,
    fingerprint: [u8; 16],
    lsn: Lsn,
    amount: Amount,
    status: TransferStatus,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(57);
    payload.extend_from_slice(&tx_id.to_le_bytes());
    payload.extend_from_slice(&fingerprint);
    payload.extend_from_slice(&lsn.to_le_bytes());
    payload.extend_from_slice(&amount.to_le_bytes());
    payload.push(status as u8);
    assert_eq!(payload.len(), 57);

    let mut frame = Vec::with_capacity(13 + payload.len());
    frame.extend_from_slice(b"ALOC");
    frame.push(1u8); // COORD_VERSION
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32c_update(crc32c(&frame[0..9]), &payload);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

pub fn encode_coord_aloc_v2_frame(rec: &LocalRoutedRecord) -> Vec<u8> {
    let mut payload = Vec::with_capacity(62);
    payload.extend_from_slice(&rec.tx_id.to_le_bytes());
    payload.push(rec.state as u8);
    payload.extend_from_slice(&rec.origin_shard.to_le_bytes());
    payload.extend_from_slice(&rec.fingerprint);
    payload.extend_from_slice(&rec.lsn.to_le_bytes());
    payload.extend_from_slice(&rec.amount.to_le_bytes());
    payload.push(rec.status as u8);
    assert_eq!(payload.len(), 62);

    let mut frame = Vec::with_capacity(13 + payload.len());
    frame.extend_from_slice(b"ALOC");
    frame.push(1u8);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32c_update(crc32c(&frame[0..9]), &payload);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

pub fn encode_wire_header_only(
    opcode: WireOpcode,
    req_id: u64,
    declared_payload_len: u32,
) -> [u8; 24] {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(b"ANVL");
    hdr[4] = 1; // WIRE_VERSION
    hdr[5] = opcode as u8;
    hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
    hdr[8..16].copy_from_slice(&req_id.to_le_bytes());
    hdr[16..20].copy_from_slice(&declared_payload_len.to_le_bytes());
    let crc = crc32c(&hdr[0..20]);
    hdr[20..24].copy_from_slice(&crc.to_le_bytes());
    hdr
}

pub fn setup_basic_bank() -> CoreBankEngine {
    let mut engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();
    engine
        .create_customer(CreateCustomerInput {
            id: 1,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Basic,
            name: FixedStr::from_str_trunc("Alice"),
            external_ref: FixedStr::empty(),
            daily_debit_limit: 5_000,
        })
        .unwrap();
    engine
        .create_customer(CreateCustomerInput {
            id: 2,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Bob"),
            external_ref: FixedStr::empty(),
            daily_debit_limit: 100_000,
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 1001,
            customer_id: 0,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Asset,
            flags: AccountFlags::IS_SYSTEM_GL,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 1001,
            name: FixedStr::from_str_trunc("VAULT"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 2001,
            customer_id: 1,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(0),
            min_balance: Some(1_000),
            max_single_debit: Some(4_000),
            code: 2001,
            name: FixedStr::from_str_trunc("ALICE_1"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 2002,
            customer_id: 1,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(4_000),
            code: 2002,
            name: FixedStr::from_str_trunc("ALICE_2"),
        })
        .unwrap();
    engine
        .create_account(CreateAccountInput {
            id: 3001,
            customer_id: 2,
            ledger_id: 1,
            product_id: 0,
            account_type: AccountType::Liability,
            flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            overdraft_limit: Some(0),
            min_balance: Some(0),
            max_single_debit: Some(0),
            code: 3001,
            name: FixedStr::from_str_trunc("BOB"),
        })
        .unwrap();
    let seed = engine
        .submit_transfers(&[
            TransferInput {
                id: 1,
                debit_account_id: 1001,
                credit_account_id: 2001,
                ledger_id: 1,
                amount: 50_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
            TransferInput {
                id: 2,
                debit_account_id: 1001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 50_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::CASH_DEPOSIT,
                flags: TransferFlags::NONE,
                memo: FixedStr::empty(),
            },
        ])
        .unwrap();
    assert!(seed.iter().all(|o| o.is_ok()));
    engine
}
