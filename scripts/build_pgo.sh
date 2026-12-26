#!/usr/bin/env bash
# Build Profile-Guided Optimization (LLVM PGO) release binaries for Anvil Core Banking.
#
# Environment variables (all optional):
#   CARGO_TARGET    Target triple (e.g. x86_64-unknown-linux-musl, aarch64-apple-darwin)
#   EXTRA_RUSTFLAGS Extra rustc flags appended to both profile-generate and profile-use builds
#   OUT_DIR         Directory where the 5 final PGO production binaries are copied (chmod 0755)
#   LLVM_PROFDATA   Explicit path to llvm-profdata (auto-discovered from rustup sysroot or PATH)
set -euo pipefail

PROD_BINS=(anvil-server anvil-router anvil-cdc anvil-cluster anvil-cli)

find_llvm_profdata() {
  if [[ -n "${LLVM_PROFDATA:-}" && -x "${LLVM_PROFDATA}" ]]; then
    printf '%s\n' "$LLVM_PROFDATA"
    return 0
  fi
  local host_triple sysroot candidate
  host_triple="$(rustc -vV | awk '/^host:/ {print $2}')"
  sysroot="$(rustc --print sysroot)"
  candidate="${sysroot}/lib/rustlib/${host_triple}/bin/llvm-profdata"
  if [[ -x "$candidate" ]]; then
    printf '%s\n' "$candidate"
    return 0
  fi
  if command -v llvm-profdata >/dev/null 2>&1; then
    command -v llvm-profdata
    return 0
  fi
  echo "ERROR: llvm-profdata not found. Run: rustup component add llvm-tools" >&2
  return 1
}

LLVM_PROFDATA_BIN="$(find_llvm_profdata)"
TARGET_TRIPLE="${CARGO_TARGET:-${CARGO_BUILD_TARGET:-$(rustc -vV | awk '/^host:/ {print $2}')}}"
TARGET_BASE="${CARGO_TARGET_DIR:-target}"
# Always pass --target so Cargo does not instrument host build.rs scripts with -Cprofile-generate.
CARGO_ARGS=(--release --locked --target "$TARGET_TRIPLE")
BIN_DIR="${TARGET_BASE}/${TARGET_TRIPLE}/release"
BASE_RUSTFLAGS="${RUSTFLAGS:-}"

PGO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/anvil-pgo.XXXXXX")"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/anvil-pgo-work.XXXXXX")"
cleanup() {
  rm -rf "$PGO_DIR" "$WORK_DIR"
}
trap cleanup EXIT

PGO_DIR="$(cd "$PGO_DIR" && pwd -P)"
WORK_DIR="$(cd "$WORK_DIR" && pwd -P)"
if [[ "$PGO_DIR" == *[[:space:]]* ]]; then
  echo "ERROR: PGO directory path must not contain whitespace: '$PGO_DIR'" >&2
  exit 1
fi

export CARGO_INCREMENTAL=0

echo "==> [PGO 1/3] Building instrumented Anvil binaries (target: $TARGET_TRIPLE, llvm-profdata: $LLVM_PROFDATA_BIN)..."
GEN_FLAGS="-Cprofile-generate=${PGO_DIR}"
if [[ -n "${EXTRA_RUSTFLAGS:-}" ]]; then
  GEN_FLAGS="${EXTRA_RUSTFLAGS} ${GEN_FLAGS}"
fi
if [[ -n "${BASE_RUSTFLAGS}" ]]; then
  GEN_FLAGS="${BASE_RUSTFLAGS} ${GEN_FLAGS}"
fi
RUSTFLAGS="$GEN_FLAGS" cargo build "${CARGO_ARGS[@]}" \
  --bin anvil-bench \
  --bin anvil-server \
  --bin anvil-router \
  --bin anvil-cdc \
  --bin anvil-cluster \
  --bin anvil-cli

echo "==> [PGO 2/3] Running representative Core Banking PGO training workloads..."
export LLVM_PROFILE_FILE="${PGO_DIR}/anvil-%p-%m.profraw"

# Workload A: Core engine hot loop, FastMap, I256, CRC32C/SHA-256 WAL group commit,
# ColdStore SSTable spill/Bloom/compaction, SyncQuorum replication, and 4-shard 2PC.
"$BIN_DIR/anvil-bench" --pgo

# Workload B: Live HTTP/1.1 REST + RBAC + JSON + Virtual-Bucket 2PC Router + CLI audit.
python3 - "$BIN_DIR" "$WORK_DIR" <<'PYEOF'
from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

bin_dir = sys.argv[1]
work_dir = sys.argv[2]

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def http_req(port: int, method: str, path: str, token: str | None = None, payload: dict | None = None) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Connection": "close"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()

def wait_health(port: int, name: str) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(port, "GET", "/health")
            if st == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise RuntimeError(f"{name} on port {port} did not become healthy in time")


class MockPgWireV3Server:
    """Minimal self-contained PostgreSQL Wire v3 server for PGO training of `anvil-cdc`
    (live WAL stream + Set-Based Batch CTE + `PgConnection`) and `anvil-router` (`PgPool`
    + RYOW Hybrid Statements) without requiring an external PostgreSQL daemon in CI."""

    _CKPT_RE = re.compile(
        r"INSERT INTO anvil_cdc_checkpoints[^;]*?VALUES\s*\((\d+),\s*(\d+),\s*'([0-9a-f]{64})'",
        re.IGNORECASE | re.DOTALL,
    )
    _TX_ROW_RE = re.compile(
        r"\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*'([^']*)',\s*(\d+),\s*(\d+),\s*'((?:''|[^'])*)'\)"
    )
    _SHARD_WHERE_RE = re.compile(r"shard_id\s*=\s*(\d+)")
    _ACCT_WHERE_RE = re.compile(r"debit_account_id\s*=\s*(\d+)")
    _TXID_WHERE_RE = re.compile(r"transfer_id\s*=\s*(\d+)")
    _EXEC_RYOW_RE = re.compile(r"EXECUTE\s+anvil_ryow_v1\(\s*(\d+)\s*,\s*(\d+)\s*\)")
    _EXEC_TX_RE = re.compile(r"EXECUTE\s+anvil_tx_by_id_v1\(\s*(\d+)\s*\)")

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.checkpoints: dict[int, tuple[int, str]] = {}
        self.transfers: dict[int, list[str]] = {}
        self.accept_count = 0
        self.query_count = 0
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _send_msg(conn: socket.socket, tag: bytes, body: bytes) -> None:
        conn.sendall(tag + struct.pack("!i", len(body) + 4) + body)

    @classmethod
    def _send_row(cls, conn: socket.socket, cols: list[str | None]) -> None:
        parts = [struct.pack("!h", len(cols))]
        for c in cols:
            if c is None:
                parts.append(struct.pack("!i", -1))
            else:
                b = c.encode("utf-8")
                parts.append(struct.pack("!i", len(b)) + b)
        cls._send_msg(conn, b"D", b"".join(parts))

    def _accept_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(2.0)
            with self.lock:
                self.accept_count += 1
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            hdr = self._recv_exact(conn, 4)
            if not hdr:
                return
            length = struct.unpack("!i", hdr)[0]
            if length < 4 or not self._recv_exact(conn, length - 4):
                return
            # AuthenticationOk + standard_conforming_strings=on + ReadyForQuery('I')
            self._send_msg(conn, b"R", struct.pack("!i", 0))
            self._send_msg(conn, b"S", b"standard_conforming_strings\x00on\x00")
            self._send_msg(conn, b"Z", b"I")

            in_tx = False
            while not self.stop_ev.is_set():
                try:
                    tag = conn.recv(1)
                except socket.timeout:
                    continue
                if not tag:
                    break
                len_bytes = self._recv_exact(conn, 4)
                if not len_bytes:
                    break
                mlen = struct.unpack("!i", len_bytes)[0]
                if mlen < 4:
                    break
                mbody = self._recv_exact(conn, mlen - 4) if mlen > 4 else b""
                if mbody is None:
                    break
                if tag == b"X":
                    break
                if tag != b"Q":
                    continue
                sql = mbody.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                with self.lock:
                    self.query_count += 1

                if sql.startswith("BEGIN TRANSACTION ISOLATION LEVEL"):
                    in_tx = True
                    self._send_msg(conn, b"C", b"BEGIN\x00")
                    self._send_msg(conn, b"Z", b"T")
                elif sql in ("COMMIT;", "COMMIT"):
                    in_tx = False
                    self._send_msg(conn, b"C", b"COMMIT\x00")
                    self._send_msg(conn, b"Z", b"I")
                elif sql in ("ROLLBACK;", "ROLLBACK"):
                    in_tx = False
                    self._send_msg(conn, b"C", b"ROLLBACK\x00")
                    self._send_msg(conn, b"Z", b"I")
                elif sql.startswith("SET "):
                    self._send_msg(conn, b"C", b"SET\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("PREPARE "):
                    self._send_msg(conn, b"C", b"PREPARE\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("EXECUTE anvil_ryow_v1(") or sql.startswith("SELECT 0, shard_id::NUMERIC"):
                    m = self._EXEC_RYOW_RE.search(sql) or self._ACCT_WHERE_RE.search(sql)
                    acct = m.group(1) if m else ""
                    with self.lock:
                        items = sorted(self.checkpoints.items())
                        rows = [r for r in self.transfers.values() if r[1] == acct or r[2] == acct]
                    for sid, (lsn, _) in items:
                        self._send_row(
                            conn,
                            ["0", str(sid), str(lsn)] + [None] * 12,
                        )
                    for r in rows[:64]:
                        self._send_row(conn, ["1", *r])
                    self._send_msg(conn, b"C", b"SELECT\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("EXECUTE anvil_tx_by_id_v1("):
                    m = self._EXEC_TX_RE.search(sql)
                    tid = int(m.group(1)) if m else -1
                    with self.lock:
                        row = self.transfers.get(tid)
                    if row is not None:
                        self._send_row(conn, row)
                    self._send_msg(conn, b"C", b"SELECT\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("SELECT ") and "FROM anvil_cdc_checkpoints" in sql and "head_hash" in sql:
                    m = self._SHARD_WHERE_RE.search(sql)
                    sid = int(m.group(1)) if m else 0
                    with self.lock:
                        ck = self.checkpoints.get(sid)
                    if ck is not None:
                        self._send_row(conn, [str(ck[0]), ck[1]])
                    self._send_msg(conn, b"C", b"SELECT 1\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("SELECT ") and "FROM anvil_cdc_checkpoints" in sql:
                    with self.lock:
                        items = sorted(self.checkpoints.items())
                    for sid, (lsn, _) in items:
                        self._send_row(conn, [str(sid), str(lsn)])
                    self._send_msg(conn, b"C", b"SELECT\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("SELECT transfer_id") and "WHERE transfer_id" in sql:
                    m = self._TXID_WHERE_RE.search(sql)
                    tid = int(m.group(1)) if m else -1
                    with self.lock:
                        row = self.transfers.get(tid)
                    if row is not None:
                        self._send_row(conn, row)
                    self._send_msg(conn, b"C", b"SELECT\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                elif sql.startswith("SELECT transfer_id") and "debit_account_id =" in sql:
                    m = self._ACCT_WHERE_RE.search(sql)
                    acct = m.group(1) if m else ""
                    with self.lock:
                        rows = [r for r in self.transfers.values() if r[1] == acct or r[2] == acct]
                    for r in rows[:64]:
                        self._send_row(conn, r)
                    self._send_msg(conn, b"C", b"SELECT\x00")
                    self._send_msg(conn, b"Z", b"T" if in_tx else b"I")
                else:
                    # Handle `anvil-cdc` atomic batch (`BEGIN; ... INSERT INTO anvil_transfers ... anvil_cdc_checkpoints ... COMMIT;`)
                    if "INSERT INTO anvil_transfers" in sql:
                        parsed = self._TX_ROW_RE.findall(sql)
                        if parsed:
                            with self.lock:
                                for g in parsed:
                                    if len(self.transfers) < 600:
                                        tid = int(g[1])
                                        memo = g[14].replace("''", "'")
                                        self.transfers[tid] = [
                                            g[1], g[2], g[3], g[4], g[5], g[6], g[7],
                                            g[8], g[9], g[10], g[11], g[12], g[13], memo,
                                        ]
                    cm = self._CKPT_RE.search(sql)
                    if cm:
                        sid, lsn, h = int(cm.group(1)), int(cm.group(2)), cm.group(3)
                        with self.lock:
                            prev = self.checkpoints.get(sid)
                            if prev is None or lsn > prev[0]:
                                self.checkpoints[sid] = (lsn, h)
                    self._send_msg(conn, b"C", b"COMMIT\x00")
                    self._send_msg(conn, b"Z", b"I")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=2.0)

s0_bin, s0_http, s0_adm = free_port(), free_port(), free_port()
s1_bin, s1_http, s1_adm = free_port(), free_port(), free_port()
r_http, r_adm = free_port(), free_port()

s0_dir = os.path.join(work_dir, "shard0")
s1_dir = os.path.join(work_dir, "shard1")
r_dir = os.path.join(work_dir, "router")

shard_env = os.environ.copy()
shard_env["ANVIL_ADMIN_TOKEN"] = "pgo-shard-adm"
shard_env["ANVIL_REPLICATION_TOKEN"] = "pgo-repl"

router_env = os.environ.copy()
router_env["ANVIL_API_TOKEN"] = "pgo-api"
router_env["ANVIL_ADMIN_TOKEN"] = "pgo-adm"
router_env["ANVIL_SHARD_ADMIN_TOKEN"] = "pgo-shard-adm"

procs = []
mock_pg: MockPgWireV3Server | None = None
try:
    for idx, (d, bp, hp, ap) in enumerate([
        (s0_dir, s0_bin, s0_http, s0_adm),
        (s1_dir, s1_bin, s1_http, s1_adm),
    ]):
        p = subprocess.Popen(
            [
                os.path.join(bin_dir, "anvil-server"),
                "--data-dir", d,
                "--sync", "fdatasync",
                "--retention-mode", "cold-sstable",
                "--max-hot-transfers", "200",
                "--replica-id", str(10 + idx),
                "--bin-addr", f"127.0.0.1:{bp}",
                "--http-addr", f"127.0.0.1:{hp}",
                "--admin-http-addr", f"127.0.0.1:{ap}",
            ],
            env=shard_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(p)

    wait_health(s0_http, "shard0")
    wait_health(s1_http, "shard1")

    rp = subprocess.Popen(
        [
            os.path.join(bin_dir, "anvil-router"),
            "--shards", f"127.0.0.1:{s0_bin},127.0.0.1:{s1_bin}",
            "--strategy", "virtual-buckets",
            "--virtual-buckets", "64",
            "--coord-dir", r_dir,
            "--http-addr", f"127.0.0.1:{r_http}",
            "--admin-http-addr", f"127.0.0.1:{r_adm}",
        ],
        env=router_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    procs.append(rp)
    wait_health(r_http, "router")

    # Seed ledger, customers, shared product GLs, products, vault, and 24 customer accounts via router HTTP
    st, body = http_req(r_adm, "POST", "/v1/ledgers", "pgo-adm", {"ledger_id": 1, "currency": "IDR"})
    assert st == 201, f"register ledger failed: {st} {body}"
    st, body = http_req(r_http, "GET", "/v1/ledgers", "pgo-api")
    assert st == 200 and '"IDR"' in body, f"list ledgers failed: {st} {body}"

    for cid in (1001, 1002):
        st, body = http_req(
            r_http, "POST", "/v1/customers", "pgo-api",
            {"id": cid, "name": f"PGO Customer {cid}", "kyc_tier": "BASIC", "daily_debit_limit": 100_000_000_000},
        )
        assert st == 201, f"create customer failed: {st} {body}"
        st, body = http_req(r_http, "GET", f"/v1/customers/{cid}", "pgo-api")
        assert st == 200, f"get customer failed: {st} {body}"
        st, body = http_req(r_adm, "PATCH", f"/v1/customers/{cid}", "pgo-adm", {"kyc_tier": "FULL"})
        assert st == 200, f"patch customer failed: {st} {body}"

    # Provision shared product GLs (IS_SYSTEM_GL = 64) on both shards before creating products
    for shard_id in (0, 1):
        for gid, gname in ((901, "FEE-GL"), (902, "INT-GL")):
            st, body = http_req(
                r_adm, "POST", "/v1/accounts", "pgo-adm",
                {"id": gid, "ledger_id": 1, "account_type": "REVENUE", "flags": 64, "shard_id": shard_id, "name": gname},
            )
            assert st == 201, f"create {gname} on shard {shard_id} failed: {st} {body}"

    st, body = http_req(
        r_adm, "POST", "/v1/products", "pgo-adm",
        {"id": 10, "code": "SAV-PGO", "name": "PGO Savings", "category": "SAVINGS", "ledger_id": 1, "transfer_fee_flat": 100, "fee_income_gl_account_id": 901},
    )
    assert st == 201, f"create savings product failed: {st} {body}"
    st, body = http_req(
        r_adm, "POST", "/v1/products", "pgo-adm",
        {"id": 20, "code": "LOAN-PGO", "name": "PGO Loan", "category": "LOAN", "ledger_id": 1, "annual_interest_rate_ppm": 120000, "interest_gl_account_id": 902},
    )
    assert st == 201, f"create loan product failed: {st} {body}"
    st, body = http_req(r_http, "GET", "/v1/products", "pgo-api")
    assert st == 200 and '"SAV-PGO"' in body, f"list products failed: {st} {body}"
    st, body = http_req(r_http, "GET", "/v1/products/10", "pgo-api")
    assert st == 200, f"get product failed: {st} {body}"

    st, body = http_req(
        r_adm, "POST", "/v1/accounts", "pgo-adm",
        {"id": 1000, "ledger_id": 1, "account_type": "ASSET", "flags": 0, "name": "VAULT"},
    )
    assert st == 201, f"create vault failed: {st} {body}"

    by_shard: dict[int, list[int]] = {0: [], 1: []}
    for aid in range(2000, 2024):
        st, body = http_req(
            r_http, "POST", "/v1/accounts", "pgo-api",
            {"id": aid, "customer_id": 1001 + (aid % 2), "ledger_id": 1, "product_id": 10, "name": f"ACCT-{aid}"},
        )
        assert st == 201, f"create account {aid} failed: {st} {body}"
        by_shard[int(json.loads(body)["shard_id"])].append(aid)
        st, body = http_req(
            r_http, "POST", "/v1/transfers", "pgo-api",
            {"id": 10_000 + aid, "debit_account_id": 1000, "credit_account_id": aid, "ledger_id": 1, "amount": 10_000_000, "memo": "pgo-fund"},
        )
        assert st == 200, f"fund account {aid} failed: {st} {body}"

    assert len(by_shard[0]) >= 2 and len(by_shard[1]) >= 2, f"unexpected shard split: {by_shard}"

    # Exercise PATCH /v1/accounts/{id}, apply_product_fee, and retail Loan lifecycle via router
    st, body = http_req(r_adm, "PATCH", f"/v1/accounts/{by_shard[0][0]}", "pgo-adm", {"min_balance": 100})
    assert st == 200, f"patch account failed: {st} {body}"

    st, body = http_req(
        r_http, "POST", "/v1/transfers", "pgo-api",
        {"id": 20_001, "debit_account_id": by_shard[0][0], "credit_account_id": by_shard[0][1], "ledger_id": 1, "amount": 5_000, "apply_product_fee": True, "fee_transfer_id": 20_002, "memo": "pgo-fee"},
    )
    assert st == 200 and '"computed_fee":"100"' in body, f"fee transfer failed: {st} {body}"

    st, body = http_req(
        r_adm, "POST", "/v1/accounts", "pgo-adm",
        {"id": 3000, "customer_id": 1001, "ledger_id": 1, "product_id": 20, "name": "LOAN-PGO-1"},
    )
    assert st == 201, f"create loan account failed: {st} {body}"
    loan_shard = int(json.loads(body)["shard_id"])
    borrower_acct = by_shard[loan_shard][0]

    st, body = http_req(
        r_http, "POST", "/v1/loans/schedule", "pgo-api",
        {"principal": 1_200_000, "annual_rate_ppm": 120_000, "term_months": 12},
    )
    assert st == 200, f"loan schedule failed: {st} {body}"
    st, body = http_req(
        r_adm, "POST", "/v1/loans/disburse", "pgo-adm",
        {"transfer_id": 20_010, "loan_account_id": 3000, "target_account_id": borrower_acct, "amount": 200_000, "memo": "pgo-disburse"},
    )
    assert st == 200, f"loan disburse failed: {st} {body}"
    st, body = http_req(
        r_http, "POST", "/v1/loans/repay", "pgo-api",
        {"principal_transfer_id": 20_011, "interest_transfer_id": 20_012, "source_account_id": borrower_acct, "loan_account_id": 3000, "principal_amount": 50_000, "interest_amount": 2_000, "memo": "pgo-repay"},
    )
    assert st == 200, f"loan repay failed: {st} {body}"

    # Drive concurrent intra-shard batches, cross-shard 2PC, and Hot+Cold statements/reads via router
    def run_worker(worker_id: int) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", r_http, timeout=15)
        try:
            shard_accts = by_shard[worker_id % 2]
            for k in range(50):
                tx_id = 1_000_000 + worker_id * 1_000 + k
                src = 2000 + ((worker_id * 7 + k) % 24)
                dst = 2000 + ((worker_id * 7 + k + 1) % 24)
                payload = json.dumps({
                    "id": tx_id,
                    "debit_account_id": src,
                    "credit_account_id": dst,
                    "ledger_id": 1,
                    "amount": 1_000,
                    "memo": "pgo-http-transfer",
                }).encode("utf-8")
                conn.request(
                    "POST", "/v1/transfers", body=payload,
                    headers={"Authorization": "Bearer pgo-api", "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                resp.read()
                assert resp.status == 200, f"transfer {tx_id} failed: {resp.status}"
                if k % 10 == 0:
                    # Intra-shard batch (including LINKED pair) + account/transfer/statement reads
                    b_base = 2_000_000 + worker_id * 10_000 + k * 20
                    batch_legs = []
                    for j in range(10):
                        s_a = shard_accts[(k + j) % len(shard_accts)]
                        d_a = shard_accts[(k + j + 1) % len(shard_accts)]
                        leg = {
                            "id": b_base + j,
                            "debit_account_id": s_a,
                            "credit_account_id": d_a,
                            "ledger_id": 1,
                            "amount": 500,
                            "memo": "pgo-batch",
                        }
                        if j == 0:
                            leg["linked"] = True
                        batch_legs.append(leg)
                    conn.request(
                        "POST", "/v1/transfers", body=json.dumps({"transfers": batch_legs}).encode("utf-8"),
                        headers={"Authorization": "Bearer pgo-api", "Content-Type": "application/json"},
                    )
                    rb = conn.getresponse()
                    rb.read()
                    assert rb.status == 200, f"batch {b_base} failed: {rb.status}"

                    for rpath in (f"/v1/accounts/{src}", f"/v1/accounts/{src}/statement?from=0", f"/v1/transfers/{tx_id}"):
                        conn.request("GET", rpath, headers={"Authorization": "Bearer pgo-api"})
                        r2 = conn.getresponse()
                        r2.read()
                        assert r2.status == 200, f"GET {rpath} failed: {r2.status}"
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(run_worker, w) for w in range(8)]
        for f in futs:
            f.result()

    st, body = http_req(r_http, "GET", "/metrics", "pgo-api")
    assert st == 200 and '"service":"anvil-router"' in body, f"router metrics failed: {st} {body}"
    st, body = http_req(r_http, "GET", "/v1/trial-balance", "pgo-api")
    assert st == 200 and '"all_globally_balanced":true' in body, f"trial-balance failed: {st} {body}"
    st, body = http_req(r_adm, "GET", "/v1/cluster/topology", "pgo-adm")
    assert st == 200, f"topology failed: {st} {body}"

    # Exercise direct anvil-server HTTP endpoints + CLI binaries
    st, s0_m_body = http_req(s0_http, "GET", "/metrics", "pgo-shard-adm")
    assert st == 200
    s0_last_lsn = int(json.loads(s0_m_body)["last_lsn"])
    st, s1_m_body = http_req(s1_http, "GET", "/metrics", "pgo-shard-adm")
    assert st == 200
    s1_last_lsn = int(json.loads(s1_m_body)["last_lsn"])
    st, _ = http_req(s0_adm, "POST", "/v1/snapshots", "pgo-shard-adm", {})
    assert st == 201

    # Workload B2: Live `anvil-cdc` (WAL verification + Set-Based Batch CTE + PgConnection)
    # and `anvil-router --pg-dsn` (`PgPool` reuse + RYOW Hybrid Statements) against in-process Mock PG!
    mock_pg = MockPgWireV3Server()
    mock_pg_dsn = f"postgres://anvil:pgo@127.0.0.1:{mock_pg.port}/anvil?sslmode=disable"
    cdc_env = os.environ.copy()
    cdc_env["ANVIL_REPLICATION_TOKEN"] = "pgo-repl"
    cdc_env["ANVIL_PG_DSN"] = mock_pg_dsn
    for sid, cid, s_bin in ((0, 9001, s0_bin), (1, 9002, s1_bin)):
        cp = subprocess.Popen(
            [
                os.path.join(bin_dir, "anvil-cdc"),
                "--anvil-addr", f"127.0.0.1:{s_bin}",
                "--shard-id", str(sid),
                "--consumer-id", str(cid),
                "--init-schema",
            ],
            env=cdc_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(cp)

    cdc_deadline = time.monotonic() + 15.0
    while time.monotonic() < cdc_deadline:
        with mock_pg.lock:
            c0 = mock_pg.checkpoints.get(0, (0, ""))[0]
            c1 = mock_pg.checkpoints.get(1, (0, ""))[0]
        if c0 >= s0_last_lsn and c1 >= s1_last_lsn:
            break
        time.sleep(0.05)
    with mock_pg.lock:
        c0 = mock_pg.checkpoints.get(0, (0, ""))[0]
        c1 = mock_pg.checkpoints.get(1, (0, ""))[0]
        tx_seen = len(mock_pg.transfers)
    assert c0 >= s0_last_lsn and c1 >= s1_last_lsn, f"PGO CDC did not catch up: s0={c0}/{s0_last_lsn}, s1={c1}/{s1_last_lsn}"
    assert tx_seen > 0, "PGO mock PG received zero projected transfers"

    # Restart `anvil-router` with `ANVIL_PG_DSN` (also trains CoordinatorLog/topology reload + PgPool RYOW!)
    rp.terminate()
    rc = rp.wait(timeout=15)
    if rc != 0:
        raise RuntimeError(f"instrumented router PID {rp.pid} exited with non-zero code {rc}")
    procs.remove(rp)

    r2_http, r2_adm = free_port(), free_port()
    router_pg_env = router_env.copy()
    router_pg_env["ANVIL_PG_DSN"] = mock_pg_dsn
    rp2 = subprocess.Popen(
        [
            os.path.join(bin_dir, "anvil-router"),
            "--shards", f"127.0.0.1:{s0_bin},127.0.0.1:{s1_bin}",
            "--strategy", "virtual-buckets",
            "--virtual-buckets", "64",
            "--coord-dir", r_dir,
            "--http-addr", f"127.0.0.1:{r2_http}",
            "--admin-http-addr", f"127.0.0.1:{r2_adm}",
        ],
        env=router_pg_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    procs.append(rp2)
    wait_health(r2_http, "router-pg")

    def run_pg_read_worker(wid: int) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", r2_http, timeout=15)
        try:
            for k in range(15):
                acct = 2000 + ((wid * 5 + k) % 24)
                conn.request("GET", f"/v1/accounts/{acct}/statement?from=0", headers={"Authorization": "Bearer pgo-api"})
                r = conn.getresponse()
                r.read()
                assert r.status == 200, f"PGO RYOW statement failed: {r.status}"
                # Also exercise PG archive miss -> 404 path through PgPool
                conn.request("GET", f"/v1/transfers/{99_000_000 + wid * 100 + k}", headers={"Authorization": "Bearer pgo-api"})
                r_miss = conn.getresponse()
                r_miss.read()
                assert r_miss.status == 404, f"PGO expected 404 for missing transfer, got {r_miss.status}"
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for f in [pool.submit(run_pg_read_worker, w) for w in range(4)]:
            f.result()

    with mock_pg.lock:
        assert mock_pg.query_count >= 120, f"expected active PgPool queries, got {mock_pg.query_count}"
        # 2 anvil-cdc workers + <=4 pooled connections from 4 concurrent router workers (proves PgPool reuse!)
        assert mock_pg.accept_count <= 10, f"expected PgPool session reuse (<=10 accepts), got {mock_pg.accept_count}"

    cli_env = os.environ.copy()
    cli_env["ANVIL_AUTH_TOKEN"] = "pgo-shard-adm"
    for cmd in (
        [os.path.join(bin_dir, "anvil-cli"), "--addr", f"127.0.0.1:{s0_bin}", "ping"],
        [os.path.join(bin_dir, "anvil-cli"), "--addr", f"127.0.0.1:{s0_bin}", "metrics"],
        [os.path.join(bin_dir, "anvil-cli"), "--addr", f"127.0.0.1:{s0_bin}", "trial-balance"],
        [os.path.join(bin_dir, "anvil-cdc"), "--print-schema"],
    ):
        subprocess.run(cmd, env=cli_env, check=True, stdout=subprocess.DEVNULL)

    # Graceful SIGTERM so instrumented servers flush their .profraw profiles cleanly
    for p in reversed(procs):
        p.terminate()
    for p in reversed(procs):
        rc = p.wait(timeout=15)
        if rc != 0:
            raise RuntimeError(f"instrumented daemon PID {p.pid} exited with non-zero code {rc}")
    procs.clear()

    # Exercise offline cryptographic WAL+snapshot audit after clean server shutdown
    subprocess.run(
        [os.path.join(bin_dir, "anvil-cli"), "audit", s0_dir],
        env=cli_env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # Exercise anvil-cluster CLI help path
    subprocess.run(
        [os.path.join(bin_dir, "anvil-cluster"), "--help"],
        env=cli_env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    if mock_pg is not None:
        mock_pg.stop()
PYEOF

shopt -s nullglob
PROFRAW_FILES=("$PGO_DIR"/*.profraw)
if [[ "${#PROFRAW_FILES[@]}" -eq 0 ]]; then
  echo "ERROR: No .profraw files were generated during PGO training" >&2
  exit 1
fi

MERGED_PROFILE="${PGO_DIR}/merged.profdata"
"$LLVM_PROFDATA_BIN" merge -o "$MERGED_PROFILE" "${PROFRAW_FILES[@]}"
echo "==> [PGO 3/3] Rebuilding final release binaries with merged profile (${#PROFRAW_FILES[@]} profraw files, $(du -h "$MERGED_PROFILE" | cut -f1))..."

USE_FLAGS="-Cprofile-use=${MERGED_PROFILE}"
if [[ -n "${EXTRA_RUSTFLAGS:-}" ]]; then
  USE_FLAGS="${EXTRA_RUSTFLAGS} ${USE_FLAGS}"
fi
if [[ -n "${BASE_RUSTFLAGS}" ]]; then
  USE_FLAGS="${BASE_RUSTFLAGS} ${USE_FLAGS}"
fi
RUSTFLAGS="$USE_FLAGS" cargo build "${CARGO_ARGS[@]}" \
  --bin anvil-server \
  --bin anvil-router \
  --bin anvil-cdc \
  --bin anvil-cluster \
  --bin anvil-cli

if [[ -n "${OUT_DIR:-}" ]]; then
  mkdir -p "$OUT_DIR"
  for bin in "${PROD_BINS[@]}"; do
    cp "${BIN_DIR}/${bin}" "${OUT_DIR}/${bin}"
    chmod 0755 "${OUT_DIR}/${bin}"
  done
  echo "==> PGO binaries written to: $OUT_DIR"
  ls -lh "$OUT_DIR"
else
  echo "==> PGO binaries ready in: $BIN_DIR"
fi
