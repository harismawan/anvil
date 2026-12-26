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
GEN_FLAGS="-D warnings -Cprofile-generate=${PGO_DIR}"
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
import socket
import subprocess
import sys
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

    # Seed ledger, customers, product, vault, and 20 customer accounts via router HTTP
    st, body = http_req(r_adm, "POST", "/v1/ledgers", "pgo-adm", {"ledger_id": 1, "currency": "IDR"})
    assert st == 201, f"register ledger failed: {st} {body}"

    for cid in (1001, 1002):
        st, body = http_req(
            r_http, "POST", "/v1/customers", "pgo-api",
            {"id": cid, "name": f"PGO Customer {cid}", "kyc_tier": "FULL", "daily_debit_limit": 100_000_000_000},
        )
        assert st == 201, f"create customer failed: {st} {body}"

    st, body = http_req(
        r_adm, "POST", "/v1/accounts", "pgo-adm",
        {"id": 1000, "ledger_id": 1, "account_type": "ASSET", "flags": 0, "name": "VAULT"},
    )
    assert st == 201, f"create vault failed: {st} {body}"

    for aid in range(2000, 2020):
        st, body = http_req(
            r_http, "POST", "/v1/accounts", "pgo-api",
            {"id": aid, "customer_id": 1001 + (aid % 2), "ledger_id": 1, "account_type": "LIABILITY", "name": f"ACCT-{aid}"},
        )
        assert st == 201, f"create account {aid} failed: {st} {body}"
        st, body = http_req(
            r_http, "POST", "/v1/transfers", "pgo-api",
            {"id": 10_000 + aid, "debit_account_id": 1000, "credit_account_id": aid, "ledger_id": 1, "amount": 10_000_000, "memo": "pgo-fund"},
        )
        assert st == 200, f"fund account {aid} failed: {st} {body}"

    # Drive concurrent intra-shard and cross-shard 2PC HTTP/1.1 transfers + reads
    def run_worker(worker_id: int) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", r_http, timeout=15)
        try:
            for k in range(50):
                tx_id = 1_000_000 + worker_id * 1_000 + k
                src = 2000 + ((worker_id * 7 + k) % 20)
                dst = 2000 + ((worker_id * 7 + k + 1) % 20)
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
                    conn.request("GET", f"/v1/accounts/{src}", headers={"Authorization": "Bearer pgo-api"})
                    r2 = conn.getresponse()
                    r2.read()
                    assert r2.status == 200
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(run_worker, w) for w in range(8)]
        for f in futs:
            f.result()

    st, body = http_req(r_http, "GET", "/v1/trial-balance", "pgo-api")
    assert st == 200 and '"all_globally_balanced":true' in body, f"trial-balance failed: {st} {body}"
    st, body = http_req(r_adm, "GET", "/v1/cluster/topology", "pgo-adm")
    assert st == 200, f"topology failed: {st} {body}"

    # Exercise direct anvil-server HTTP endpoints + CLI binaries
    st, _ = http_req(s0_http, "GET", "/metrics", "pgo-shard-adm")
    assert st == 200
    st, _ = http_req(s0_adm, "POST", "/v1/snapshots", "pgo-shard-adm", {})
    assert st == 201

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

USE_FLAGS="-D warnings -Cprofile-use=${MERGED_PROFILE}"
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
