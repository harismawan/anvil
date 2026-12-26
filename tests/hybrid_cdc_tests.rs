//! End-to-End Integration Tests for Anvil Hybrid Mode + PostgreSQL CDC:
//! 1. Authentic TCP PostgreSQL Wire Protocol v3.0 handshake for ALL 4 auth modes
//!    (`trust`, `cleartext`, `md5`, and RFC 7677 `SCRAM-SHA-256`!)
//! 2. Full Hybrid Core Banking pipeline:
//!    - `RetentionMode::HybridExternalCdc` (zero Cold SSTables!)
//!    - Strict WAL Pruning Guard (`prune_wal()` refuses deletion before `cdc_acked_lsn`!)
//!    - Live `CdcWorker` streaming WAL -> `PostgresSink` (SCRAM-SHA-256 over TCP)
//!    - Automatic `AckCdcLsn` feedback -> safe Hot RAM eviction (preserving `PENDING`)
//!    - Safe WAL pruning after CDC durability confirmation + cold restart recovery
//! 3. Read-Your-Own-Writes (RYOW) Hybrid Statement Merger across exact LSN cutover
//! 4. Cross-System EOD Reconciliation (`reconcile_anvil_with_postgres`)

use anvil::cdc::pg_wire::{
    base64_decode, base64_encode, hmac_sha256, pbkdf2_hmac_sha256, pg_md5_password,
};
use anvil::hash::Sha256;
use anvil::{
    AccountFlags, AccountType, BankService, BinaryClient, BinaryServer, CdcWorker, CoreBankEngine,
    CreateAccountInput, Currency, EngineConfig, FixedStr, PgConfig, PgConnection, PostgresSink,
    SyncPolicy, TransferFlags, TransferInput, build_hybrid_ryow_statement,
    reconcile_anvil_with_postgres, transfer_code,
};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn tmp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("anvil_hybrid_{tag}_{ts}"));
    let _ = fs::remove_dir_all(&p);
    p
}

// ============================================================================
// Authentic PostgreSQL Wire Protocol v3.0 Test Server (Trust/Cleartext/MD5/SCRAM)
// ============================================================================

#[derive(Clone, Copy)]
enum MockAuthMode {
    Trust,
    Cleartext,
    Md5,
    ScramSha256,
}

#[derive(Default)]
struct MockPgState {
    executed_sql: Vec<String>,
    checkpoint_lsn: u64,
    checkpoint_hash: String,
    reconcile_row: Option<(u32, u128, u128, u128, u128, u64)>,
}

struct MockPgServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockPgState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockPgServer {
    fn start(auth: MockAuthMode, expected_user: &str, expected_pass: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockPgState::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let st = Arc::clone(&state);
        let sp = Arc::clone(&stop);
        let user = expected_user.to_string();
        let pass = expected_pass.to_string();

        let handle = thread::spawn(move || {
            while !sp.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let st_c = Arc::clone(&st);
                        let u_c = user.clone();
                        let p_c = pass.clone();
                        thread::spawn(move || handle_mock_pg_conn(stream, auth, &u_c, &p_c, st_c));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn pg_send(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let len = (body.len() + 4) as i32;
    let _ = stream.write_all(&[tag]);
    let _ = stream.write_all(&len.to_be_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn pg_send_data_row(stream: &mut TcpStream, cols: &[Option<&str>]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for col in cols {
        match col {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(s) => {
                body.extend_from_slice(&(s.len() as i32).to_be_bytes());
                body.extend_from_slice(s.as_bytes());
            }
        }
    }
    pg_send(stream, b'D', &body);
}

fn handle_mock_pg_conn(
    mut stream: TcpStream,
    auth: MockAuthMode,
    expected_user: &str,
    expected_pass: &str,
    state: Arc<Mutex<MockPgState>>,
) {
    // 1. Read StartupMessage (answering optional PostgreSQL SSLRequest with 'N')
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return;
    }
    let mut startup_len = i32::from_be_bytes(len_buf) as usize;
    let mut startup_body = vec![0u8; startup_len.saturating_sub(4)];
    if stream.read_exact(&mut startup_body).is_err() {
        return;
    }
    if startup_len == 8 && startup_body == 80_877_103i32.to_be_bytes() {
        let _ = stream.write_all(b"N");
        let _ = stream.flush();
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        startup_len = i32::from_be_bytes(len_buf) as usize;
        startup_body = vec![0u8; startup_len.saturating_sub(4)];
        if stream.read_exact(&mut startup_body).is_err() {
            return;
        }
    }

    // 2. Run requested PostgreSQL Wire v3 authentication handshake
    match auth {
        MockAuthMode::Trust => {
            pg_send(&mut stream, b'R', &0i32.to_be_bytes());
        }
        MockAuthMode::Cleartext => {
            pg_send(&mut stream, b'R', &3i32.to_be_bytes());
            let (tag, body) = read_client_pg_msg(&mut stream).unwrap();
            assert_eq!(tag, b'p');
            let got = std::str::from_utf8(&body).unwrap().trim_end_matches('\0');
            assert_eq!(got, expected_pass);
            pg_send(&mut stream, b'R', &0i32.to_be_bytes());
        }
        MockAuthMode::Md5 => {
            let salt = [0x12u8, 0x34, 0x56, 0x78];
            let mut body = 5i32.to_be_bytes().to_vec();
            body.extend_from_slice(&salt);
            pg_send(&mut stream, b'R', &body);
            let (tag, resp) = read_client_pg_msg(&mut stream).unwrap();
            assert_eq!(tag, b'p');
            let got = std::str::from_utf8(&resp).unwrap().trim_end_matches('\0');
            assert_eq!(got, pg_md5_password(expected_user, expected_pass, salt));
            pg_send(&mut stream, b'R', &0i32.to_be_bytes());
        }
        MockAuthMode::ScramSha256 => {
            let mut sasl = 10i32.to_be_bytes().to_vec();
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            pg_send(&mut stream, b'R', &sasl);

            let (tag, init_resp) = read_client_pg_msg(&mut stream).unwrap();
            assert_eq!(tag, b'p');
            // Skip "SCRAM-SHA-256\0" + i32 len
            let nul = init_resp.iter().position(|&b| b == 0).unwrap();
            let client_first = std::str::from_utf8(&init_resp[nul + 5..]).unwrap();
            let client_first_bare = client_first.strip_prefix("n,,").unwrap();
            let c_nonce = client_first_bare.split("r=").nth(1).unwrap();

            let salt = b"AnvilPgSalt12345";
            let iters = 4096u32;
            let full_nonce = format!("{c_nonce}ServerNonceXYZ");
            let server_first = format!("r={full_nonce},s={},i={iters}", base64_encode(salt));

            let mut cont = 11i32.to_be_bytes().to_vec();
            cont.extend_from_slice(server_first.as_bytes());
            pg_send(&mut stream, b'R', &cont);

            let (tag2, final_resp) = read_client_pg_msg(&mut stream).unwrap();
            assert_eq!(tag2, b'p');
            let client_final = std::str::from_utf8(&final_resp).unwrap();
            let (no_proof, proof_b64) = client_final.rsplit_once(",p=").unwrap();

            let salted = pbkdf2_hmac_sha256(expected_pass.as_bytes(), salt, iters);
            let client_key = hmac_sha256(&salted, b"Client Key");
            let stored_key = Sha256::digest(&client_key);
            let auth_msg = format!("{client_first_bare},{server_first},{no_proof}");
            let expected_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
            let got_proof = base64_decode(proof_b64).unwrap();
            for i in 0..32 {
                assert_eq!(got_proof[i], client_key[i] ^ expected_sig[i]);
            }

            let server_key = hmac_sha256(&salted, b"Server Key");
            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
            let server_final = format!("v={}", base64_encode(&server_sig));
            let mut fin = 12i32.to_be_bytes().to_vec();
            fin.extend_from_slice(server_final.as_bytes());
            pg_send(&mut stream, b'R', &fin);
            pg_send(&mut stream, b'R', &0i32.to_be_bytes());
        }
    }

    // Confirm standard_conforming_strings = on (required by hardened pg_wire R2-P2-07)
    pg_send(&mut stream, b'S', b"standard_conforming_strings\0on\0");
    // Send ReadyForQuery ('Z', 'I' = idle)
    pg_send(&mut stream, b'Z', b"I");

    // 3. Query loop
    while let Some((tag, body)) = read_client_pg_msg(&mut stream) {
        if tag == b'X' {
            break;
        }
        if tag != b'Q' {
            continue;
        }
        let sql = std::str::from_utf8(&body)
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();

        if sql.contains("TRIGGER_ERROR") {
            let mut err = Vec::new();
            err.extend_from_slice(b"SERROR\0C42601\0Msimulated syntax error\0\0");
            pg_send(&mut stream, b'E', &err);
            pg_send(&mut stream, b'Z', b"I");
            continue;
        }

        let mut st = state.lock().unwrap();
        st.executed_sql.push(sql.clone());

        if sql.starts_with("SELECT last_lsn, head_hash FROM anvil_cdc_checkpoints") {
            if st.checkpoint_lsn > 0 {
                let lsn_s = st.checkpoint_lsn.to_string();
                let hash_s = st.checkpoint_hash.clone();
                pg_send_data_row(&mut stream, &[Some(&lsn_s), Some(&hash_s)]);
            }
        } else if sql.starts_with("SELECT ledger_id, COALESCE(SUM(debits_posted)") {
            if let Some((lid, dp, cp, dpend, cpend, cnt)) = st.reconcile_row {
                let s0 = lid.to_string();
                let s1 = dp.to_string();
                let s2 = cp.to_string();
                let s3 = dpend.to_string();
                let s4 = cpend.to_string();
                let s5 = cnt.to_string();
                pg_send_data_row(
                    &mut stream,
                    &[
                        Some(&s0),
                        Some(&s1),
                        Some(&s2),
                        Some(&s3),
                        Some(&s4),
                        Some(&s5),
                    ],
                );
            }
        } else if sql.starts_with("SELECT 1, NULL") {
            pg_send_data_row(&mut stream, &[Some("1"), None]);
        } else if sql.contains("INSERT INTO anvil_cdc_checkpoints") {
            // Parse `VALUES (shard, MAX_LSN, 'HEX_HASH', ...)` to advance mock checkpoint!
            if let Some(after_vals) = sql.split("INSERT INTO anvil_cdc_checkpoints").nth(1)
                && let Some(paren_start) = after_vals.find("VALUES (")
            {
                let inner = &after_vals[paren_start + 8..];
                let parts: Vec<&str> = inner.split(',').collect();
                if parts.len() >= 3 {
                    if let Ok(lsn) = parts[1].trim().parse::<u64>() {
                        st.checkpoint_lsn = lsn;
                    }
                    st.checkpoint_hash = parts[2].trim().trim_matches('\'').to_string();
                }
            }
        }
        drop(st);

        pg_send(&mut stream, b'C', b"OK\0");
        pg_send(&mut stream, b'Z', b"I");
    }
}

fn read_client_pg_msg(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).ok()?;
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body).ok()?;
    }
    Some((tag, body))
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn test_pg_wire_v3_all_auth_modes_and_error_recovery() {
    for mode in [
        MockAuthMode::Trust,
        MockAuthMode::Cleartext,
        MockAuthMode::Md5,
        MockAuthMode::ScramSha256,
    ] {
        let srv = MockPgServer::start(mode, "anvil_user", "s3cr3t-bank-pass!");
        let dsn = format!(
            "postgres://anvil_user:s3cr3t-bank-pass!@127.0.0.1:{}/anvil_db",
            srv.addr.port()
        );
        let cfg = PgConfig::parse_dsn(&dsn).unwrap();
        let mut conn = PgConnection::connect(&cfg).unwrap();

        let rows = conn.query_rows("SELECT 1, NULL;").unwrap();
        assert_eq!(rows, vec![vec![Some("1".to_string()), None]]);

        // SQL error must return Err yet leave protocol synchronized for next query!
        let err = conn.execute("TRIGGER_ERROR").unwrap_err();
        assert!(err.message.contains("42601"));
        let rows2 = conn.query_rows("SELECT 1, NULL;").unwrap();
        assert_eq!(rows2.len(), 1);

        conn.close();
        srv.stop();
    }
}

#[test]
fn test_hybrid_cdc_end_to_end_eviction_wal_guard_ryow_and_reconcile() {
    let dir = tmp_dir("e2e");
    let mut cfg = EngineConfig::hybrid_cdc(&dir, 150, 30);
    cfg.sync_policy = SyncPolicy::None;
    cfg.segment_max_bytes = 4_096; // force multiple WAL segments to prove WAL pruning guard!

    let engine = CoreBankEngine::open(cfg.clone()).unwrap();
    let service = BankService::start(engine, 4096, 64).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let bin_srv = BinaryServer::start("127.0.0.1:0", service.client(), Arc::clone(&stop)).unwrap();
    let anvil_addr = bin_srv.local_addr();

    let mut cli = BinaryClient::connect(anvil_addr).unwrap();
    cli.register_ledger(1, Currency::IDR).unwrap();
    for (id, ty, flags, name) in [
        (
            1001,
            AccountType::Asset,
            AccountFlags::IS_SYSTEM_GL,
            "VAULT",
        ),
        (
            2001,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "ALICE",
        ),
        (
            2002,
            AccountType::Liability,
            AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
            "BOB",
        ),
    ] {
        cli.create_account(&CreateAccountInput {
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

    // Seed Alice + 1 open PENDING hold + 250 settled transfers BEFORE PostgreSQL CDC is online!
    cli.submit_transfers(&[
        TransferInput {
            id: 1,
            debit_account_id: 1001,
            credit_account_id: 2001,
            ledger_id: 1,
            amount: 1_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Seed"),
        },
        TransferInput {
            id: 2,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            amount: 5_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            flags: TransferFlags::PENDING,
            memo: FixedStr::from_str_trunc("Open Pending Hold"),
        },
    ])
    .unwrap();

    for b in 0..5u128 {
        let mut batch = Vec::with_capacity(50);
        for j in 0..50u128 {
            batch.push(TransferInput {
                id: 10 + b * 50 + j,
                debit_account_id: 2001,
                credit_account_id: 2002,
                ledger_id: 1,
                amount: 100,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Hybrid tx"),
            });
        }
        assert!(
            cli.submit_transfers(&batch)
                .unwrap()
                .iter()
                .all(|o| o.is_ok())
        );
    }

    // Snapshot & attempt WAL prune WHILE PostgreSQL CDC has NOT acked yet (cdc_acked_lsn == 0):
    // 1. ZERO hot transfers may be evicted yet!
    // 2. ZERO WAL segments may be pruned yet (WAL Pruning Guard protects Postgres catch-up)!
    // 3. ZERO local Cold SSTables created in Hybrid mode!
    let _ = cli.create_snapshot().unwrap();
    assert_eq!(cli.prune_wal().unwrap(), 0);
    let m_before = cli.metrics().unwrap();
    assert_eq!(m_before.cdc_acked_lsn, 0);
    assert_eq!(m_before.evicted_transfer_count, 0);
    assert_eq!(m_before.cold_table_count, 0);
    assert_eq!(m_before.hot_transfer_count, 252);

    // Now start PostgreSQL Wire v3 server (SCRAM-SHA-256!) + live `CdcWorker`!
    let pg_srv = MockPgServer::start(MockAuthMode::ScramSha256, "anvil", "pg-secret");
    let pg_cfg = PgConfig::parse_dsn(&format!(
        "postgres://anvil:pg-secret@127.0.0.1:{}/anvil",
        pg_srv.addr.port()
    ))
    .unwrap();
    let pg_sink = PostgresSink::connect(pg_cfg.clone()).unwrap();
    let cdc_stop = Arc::new(AtomicBool::new(false));
    let worker = CdcWorker::start(
        0,
        9001,
        anvil_addr,
        pg_sink,
        true,
        64,
        Arc::clone(&cdc_stop),
    )
    .unwrap();

    // Wait for CdcWorker to stream ALL frames, commit atomically to PG, and ACK `cdc_acked_lsn`!
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if cli.metrics().unwrap().cdc_acked_lsn == m_before.last_lsn {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let m_after = cli.metrics().unwrap();
    assert_eq!(m_after.cdc_acked_lsn, m_before.last_lsn);
    // Hot RAM automatically evicted down to retain_recent(30) + 1 open PENDING = 31!
    assert_eq!(m_after.hot_transfer_count, 31);
    assert_eq!(m_after.evicted_transfer_count, 221);
    assert_eq!(m_after.transfer_count, 252);
    assert_eq!(m_after.cold_table_count, 0); // ZERO local Cold SSTables!
    // Open PENDING hold id=2 MUST still be live in hot RAM!
    assert!(cli.get_transfer(2).is_ok());

    // Now that PostgreSQL durably ACKed all LSNs, WAL pruning MUST safely reclaim old segments!
    let pruned = cli.prune_wal().unwrap();
    assert!(
        pruned >= 1,
        "expected superseded WAL segments to be pruned after CDC ACK"
    );

    // Verify PostgreSQL received valid atomic BEGIN..COMMIT SQL batches + schema DDL!
    {
        let st = pg_srv.state.lock().unwrap();
        assert_eq!(st.checkpoint_lsn, m_before.last_lsn);
        assert!(
            st.executed_sql
                .iter()
                .any(|s| s.contains("CREATE TABLE IF NOT EXISTS anvil_transfers"))
        );
        assert!(st.executed_sql.iter().any(|s| s.contains("BEGIN;")
            && s.contains("INSERT INTO anvil_transfers")
            && s.contains("COMMIT;")));
    }

    // Test Cross-System EOD Reconciliation (`reconcile_anvil_with_postgres`)!
    let tb = cli.trial_balance().unwrap();
    let l = &tb.ledgers[0];
    pg_srv.state.lock().unwrap().reconcile_row = Some((
        l.ledger_id,
        l.total_debits_posted,
        l.total_credits_posted,
        l.total_debits_pending,
        l.total_credits_pending,
        l.account_count,
    ));
    let mut pg_audit_conn = PostgresSink::connect(pg_cfg.clone()).unwrap();
    let rec_ok = reconcile_anvil_with_postgres(0, &mut cli, &mut pg_audit_conn).unwrap();
    assert!(rec_ok.ok);
    assert!(rec_ok.caught_up_and_hash_matched);
    assert!(rec_ok.balances_matched);

    // Inject 1-cent discrepancy in PG -> reconciler MUST catch it (`ok == false`)!
    pg_srv.state.lock().unwrap().reconcile_row = Some((
        l.ledger_id,
        l.total_debits_posted + 1,
        l.total_credits_posted,
        l.total_debits_pending,
        l.total_credits_pending,
        l.account_count,
    ));
    let rec_bad = reconcile_anvil_with_postgres(0, &mut cli, &mut pg_audit_conn).unwrap();
    assert!(!rec_bad.ok);
    assert!(!rec_bad.pg_double_entry_balanced);

    // Stop CDC worker BEFORE testing RYOW Hybrid Statement Merging across LSN cutover!
    worker.stop();

    // Commit 2 fresh transfers while CDC is paused (LSN > pg_checkpoint_lsn)
    let pg_cutoff_lsn = m_after.cdc_acked_lsn;
    cli.submit_transfers(&[TransferInput {
        id: 5_001,
        debit_account_id: 2001,
        credit_account_id: 2002,
        ledger_id: 1,
        amount: 7_777,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::INTERNAL_TRANSFER,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc("Fresh RYOW tx"),
    }])
    .unwrap();

    // Fetch ONLY hot transfers with `lsn > pg_cutoff_lsn` from Anvil Hot Core
    let hot_tail = cli
        .get_hot_transfers_after_lsn(2002, pg_cutoff_lsn)
        .unwrap();
    assert_eq!(hot_tail.len(), 1);
    assert_eq!(hot_tail[0].id, 5_001);

    // Stitch simulated PG history (`lsn <= pg_cutoff_lsn`) + `hot_tail` (`lsn > pg_cutoff_lsn`)
    let pg_hist: Vec<anvil::Transfer> = (0..250u128)
        .map(|k| anvil::Transfer {
            id: 10 + k,
            debit_account_id: 2001,
            credit_account_id: 2002,
            ledger_id: 1,
            requested_amount: 100,
            amount: 100,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::INTERNAL_TRANSFER,
            flags: TransferFlags::NONE,
            status: anvil::TransferStatus::Posted,
            lsn: 6 + (k / 50) as u64,
            timestamp_ns: 1000 + k as u64,
            memo: FixedStr::from_str_trunc("PG hist"),
        })
        .collect();
    let bob = cli.get_account(2002).unwrap();
    let stmt =
        build_hybrid_ryow_statement(&bob, Currency::IDR, pg_hist, hot_tail, 0, u64::MAX).unwrap();
    // 250 * 100 + 7_777 = 32_777 == exact real-time Bob posted balance!
    assert_eq!(bob.posted_balance().unwrap(), 32_777);
    assert_eq!(stmt.closing_balance, 32_777);
    assert_eq!(stmt.entries.len(), 251);
    assert_eq!(stmt.entries.last().unwrap().running_balance, 32_777);

    // Graceful checkpoint shutdown + Cold Restart verifies Hybrid metadata survives reboot!
    let pre_reboot = cli.metrics().unwrap();
    bin_srv.stop();
    service.shutdown(true).unwrap();

    let reopened = CoreBankEngine::open(cfg).unwrap();
    let rm = reopened.metrics();
    assert_eq!(rm.last_lsn, pre_reboot.last_lsn);
    assert_eq!(rm.cdc_acked_lsn, pre_reboot.cdc_acked_lsn);
    assert_eq!(rm.evicted_through_lsn, pre_reboot.evicted_through_lsn);
    assert_eq!(rm.evicted_transfer_count, pre_reboot.evicted_transfer_count);
    assert_eq!(
        reopened
            .get_account(2002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        32_777
    );
    assert!(reopened.verify_integrity().unwrap().ok);

    pg_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
