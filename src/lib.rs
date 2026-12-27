//! # Anvil — Pure-Rust Retail Core Banking Engine
//!
//! Built with a strict performance-first and integrity-first architecture:
//! - **Zero floating-point monetary arithmetic**: all balances, rates, fees, and
//!   loan schedules use exact `u128`/`i128` minor units and 256-bit fixed-point
//!   intermediate math with Banker's Rounding.
//! - **Strict double-entry accounting**: balances are immutable except through
//!   balanced debit/credit transfers (`∑Debits == ∑Credits` and
//!   `Assets + Expenses == Liabilities + Equity + Revenue`).
//! - **Tamper-evident durability**: segmented binary WAL with safe Slicing-by-8
//!   CRC32C checksums, cryptographic SHA-256 hash chaining, group-commit
//!   `fdatasync`, exclusive OS lockfiles, and atomic verified binary snapshots.
//! - **100% safe Rust (`forbid(unsafe_code)`) & minimal dependencies**: only 3 direct
//!   crates (`rustls`, `webpki-roots`, `signal-hook`).

pub mod cdc;
pub mod cluster;
pub mod config;
pub mod domain;
pub mod engine;
pub mod error;
pub mod hash;
pub mod protocol;
pub mod signal;
pub mod storage;
pub mod tls;
pub mod types;

pub use cdc::pg_wire::{PgConfig, PgConnection, PgPool, PgPoolGuard, PgSslMode};
pub use cdc::postgres::{
    CdcSink, CdcWorker, CrossSystemReconcileReport, PG_SCHEMA_SQL, PgLedgerReconcileRow,
    PostgresSink, build_hybrid_ryow_statement, build_init_schema_sql, compile_wal_batch_to_pg_sql,
    discover_reconcile_primary, reconcile_anvil_with_postgres, verify_and_decode_raw_wal_frame,
};
pub use cluster::replication::{
    FollowerReplicator, NodeRole, ReplicationHub, ReplicationPolicy, ReplicatorHandle,
    load_persisted_leader_endpoint, persist_leader_endpoint, validate_replication_quorum,
};
pub use cluster::router::{RouterServer, RouterServerConfig};
pub use cluster::shard::{
    BucketMigrationReport, ConsolidatedLedgerBalance, ConsolidatedTrialBalance, FailoverEvent,
    LocalRoutedRecord, LocalTxState, RebalanceReport, RemoteShardConfig, RemoteShardTemplate,
    ShardEndpoint, ShardStrategy, ShardedCluster, ShardedTransferResult, bucket_of_account,
    transit_gl_account_id,
};
pub use cluster::topology::{
    ClusterTopology, DEFAULT_VIRTUAL_BUCKETS, InFlightBucketMigration, MigratingAccountPlan,
    ShardGroupMeta,
};
pub use config::{
    AnvilConfig, CdcAuthFileConfig, CdcFileConfig, CdcPostgresFileConfig, ClientTlsFileConfig,
    DEFAULT_PG_POOL_SIZE, MAX_PG_POOL_SIZE, MIN_PG_POOL_SIZE, RouterAuthFileConfig,
    RouterFileConfig, RouterPostgresFileConfig, ServerAuthFileConfig, ServerFileConfig,
    ServerNetworkConfig, ServerReplicationFileConfig, ServerStorageConfig, ServerTlsFileConfig,
    env_non_empty, load_cli_or_env_config, parse_allowed_replicas_csv, parse_ip_allowlist,
    parse_pg_pool_size, prescan_config_path, read_secret_file, resolve_pg_config, resolve_secret,
    resolve_secret_chain,
};

pub use domain::account::{
    Account, AccountBalances, AccountFlags, AccountType, CreateAccountInput,
};
pub use domain::customer::{CreateCustomerInput, Customer, CustomerStatus, CustomerType, KycTier};
pub use domain::eod::{EodOptions, EodReport, LedgerTrialBalance, TrialBalanceReport};
pub use domain::interest::{
    AmortizationInstallment, LoanAmortizationSchedule, calculate_daily_interest_nano,
    generate_loan_schedule,
};
pub use domain::product::{
    CreateProductInput, DayCountConvention, Product, ProductCategory, ProductStatus,
};
pub use domain::statement::{AccountStatement, EntryDirection, StatementEntry};
pub use domain::transfer::{Transfer, TransferFlags, TransferInput, TransferStatus, transfer_code};
pub use engine::{
    BankClient, BankService, CoreBankEngine, EOD_WAL_CHUNK_SIZE, EngineConfig, EngineMetrics,
    ExecutionOrigin, IntegrityReport, MAX_TRANSFER_BATCH_SIZE, RetentionMode, TransferOutcome,
};
pub use error::{BankError, BankResult, ErrorCode};
pub use hash::{FastMap, Sha256, crc32c, ct_eq, ct_eq_token, hex_encode};
pub use protocol::binary::{BinaryClient, BinaryServer, BinaryServerConfig};
pub use protocol::http::{HttpServer, HttpServerConfig};
pub use protocol::{AuthConfig, NetEndpoint, resolve_socket_addr};
pub use storage::cold_store::{BloomFilter, ColdStore, ColdStoreStats, ColdTable};
pub use storage::wal::{RecoveryMode, SyncPolicy, Wal, WalAuditReport};
pub use tls::{
    build_client_tls_config, build_optional_private_client_tls, build_optional_server_tls,
    build_server_tls_config, validate_private_client_tls, validate_server_tls_paths,
};
pub use types::{
    AccountId, Amount, BusinessDay, Currency, CustomerId, FixedStr, I256, LedgerId, Lsn,
    MAX_SAFE_ACCOUNT_BALANCE, ProductId, RateBps, RatePpm, RoundingMode, SignedAmount, TimestampNs,
    TransferId, now_ns, timestamp_to_business_day,
};
