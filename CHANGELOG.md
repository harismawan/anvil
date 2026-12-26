# Changelog

All notable changes to Anvil are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added
- **Pure-Rust Core Banking Engine (`anvil-server`, `anvil-cli`, `anvil-bench`):**
  - Exact fixed-point `u128`/`i128` + `I256` Banker's Rounding monetary arithmetic (zero floating point).
  - Strict double-entry ledger, CIF customers, KYC tiers & daily debit limits, retail products, EOD interest/fee accrual, loan amortization schedules, and two-phase pending holds.
  - Segmented CRC32C + SHA-256 hash-chained WAL with group-commit `fdatasync`, exclusive OS lockfiles, verified snapshots, and Beyond-RAM Cold SSTables with Bloom filters and compaction.
- **High Availability, Elastic Sharding & Hybrid PostgreSQL CDC (`anvil-router`, `anvil-cluster`, `anvil-cdc`):**
  - Leader-Follower WAL streaming with SyncQuorum (`RPO=0`), fencing terms, durable `leader.addr` retargeting, split-brain higher-term adoption, and automatic standby reconciliation.
  - Online Virtual-Bucket sharding with crash-safe 2PC cross-shard transfers, zero-downtime bucket migration & rebalancing, and consolidated global trial balance.
  - Pure-Rust PostgreSQL Wire Protocol v3.0 CDC streamer (`TLS 1.3`, `SCRAM-SHA-256`, advisory-locked schema init, HA Primary discovery, RYOW statements, and cross-system EOD reconciliation).
- **Security & Cloud-Native Deployment:**
  - Native Post-Quantum `rustls` (`aws-lc-rs`, hybrid `X25519MLKEM768`) TLS 1.3 / mTLS, constant-time RBAC token plane isolation, anti-Slowloris/HTTP-smuggling parsers, and dynamic `NetEndpoint` DNS re-resolution with per-connect anti-SSRF IP allowlists.
  - Multi-stage non-root `Dockerfile` (with optional LLVM PGO), 3-replica `docker-compose.yml`, and hardened Kubernetes Kustomize manifests (`deploy/k8s/`) with Axle HTTPS Ingress and default-deny Ingress + Egress `NetworkPolicy`.
  - GitHub Actions CI & PGO multi-arch release workflows with `cargo-deny`, `cargo-audit`, `kubeconform`, SBOM/provenance attestations, and keyless Cosign signing.
