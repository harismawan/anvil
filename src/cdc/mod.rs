//! Hybrid Core Banking CDC (Change Data Capture) subsystem:
//! - `pg_wire`: Pure-Rust PostgreSQL Frontend/Backend Wire Protocol v3.0 client
//!   supporting `trust`, `cleartext`, `md5`, and `SCRAM-SHA-256` (RFC 7677) with
//!   ZERO external crates.
//! - `postgres`: Production PostgreSQL double-entry schema, atomic exactly-once
//!   WAL-to-SQL projector (`PostgresSink`), RYOW Hybrid Statement Merger,
//!   cross-system EOD reconciler, and continuous `CdcWorker`.

pub mod pg_wire;
pub mod postgres;
