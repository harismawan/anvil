//! Strongly-typed error hierarchy for Anvil Core Banking.
//!
//! Every error maps to a stable numeric wire code (`ErrorCode`) so both the
//! binary TCP protocol and HTTP/JSON API can report deterministic machine-readable
//! failure reasons without losing precision.

use std::fmt;
use std::io;

/// Stable wire error codes (grouped by domain).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // General / Validation (1000..1099)
    InvalidInput = 1000,
    ArithmeticOverflow = 1001,
    InvalidCurrency = 1002,
    InvalidTimestamp = 1003,
    BatchEmpty = 1004,
    BatchTooLarge = 1005,

    // Idempotency (1100..1199)
    AlreadyExists = 1100,
    IdempotencyConflict = 1101,
    IdempotencyWindowExpired = 1102,

    // Customer / CIF (1200..1299)
    CustomerNotFound = 1200,
    CustomerInactive = 1201,
    KycLimitExceeded = 1202,

    // Product Catalog (1300..1399)
    ProductNotFound = 1300,
    ProductInactive = 1301,
    ProductMismatch = 1302,

    // Account & Balance Invariants (1400..1499)
    AccountNotFound = 1400,
    AccountFrozen = 1401,
    AccountClosed = 1402,
    SameAccountTransfer = 1403,
    LedgerMismatch = 1404,
    InsufficientFunds = 1405,
    ExceedsCredits = 1406,
    ExceedsDebits = 1407,
    MinimumBalanceViolation = 1408,
    SingleDebitLimitExceeded = 1409,
    AccountHasNonZeroBalance = 1410,
    AccountHasPendingTransfers = 1411,
    ReservedSystemAccount = 1412,
    AccountMigrated = 1413,

    // Transfer / Two-Phase / Linked / Reversal (1500..1599)
    TransferNotFound = 1500,
    ZeroAmountTransfer = 1501,
    TransferNotPending = 1502,
    TransferAlreadySettled = 1503,
    TransferExpired = 1504,
    PostAmountExceedsPending = 1505,
    TransferAlreadyReversed = 1506,
    InvalidTransferFlags = 1507,
    LinkedTransferFailed = 1508,
    UnclosedLinkedChain = 1509,
    ReversalNotAllowed = 1510,
    ReservedSystemCode = 1511,

    // Interest / Fee / EOD (1600..1699)
    InterestAlreadyAccrued = 1600,
    FeeCalculationFailed = 1601,
    TrialBalanceImbalance = 1602,

    // Storage / Integrity / Durability (1700..1799)
    StorageIo = 1700,
    ChecksumMismatch = 1701,
    HashChainBroken = 1702,
    CorruptRecord = 1703,
    CorruptSnapshot = 1704,
    LockContention = 1705,
    IntegrityViolation = 1706,
    EvictedDataUnavailable = 1707,

    // Protocol / Engine Lifecycle / Cluster (1800..1899)
    ProtocolError = 1800,
    EngineShuttingDown = 1801,
    NotFound = 1802,
    NotLeader = 1803,
    FencedTerm = 1804,
    QuorumTimeout = 1805,
    ShardUnavailable = 1806,
    CrossShardAborted = 1807,
    Unauthorized = 1808,
    Forbidden = 1809,
    TooManyRequests = 1810,
}

impl ErrorCode {
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Reconstruct an exact [`ErrorCode`] from its wire `u16` representation.
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            1000 => Some(Self::InvalidInput),
            1001 => Some(Self::ArithmeticOverflow),
            1002 => Some(Self::InvalidCurrency),
            1003 => Some(Self::InvalidTimestamp),
            1004 => Some(Self::BatchEmpty),
            1005 => Some(Self::BatchTooLarge),

            1100 => Some(Self::AlreadyExists),
            1101 => Some(Self::IdempotencyConflict),
            1102 => Some(Self::IdempotencyWindowExpired),

            1200 => Some(Self::CustomerNotFound),
            1201 => Some(Self::CustomerInactive),
            1202 => Some(Self::KycLimitExceeded),

            1300 => Some(Self::ProductNotFound),
            1301 => Some(Self::ProductInactive),
            1302 => Some(Self::ProductMismatch),

            1400 => Some(Self::AccountNotFound),
            1401 => Some(Self::AccountFrozen),
            1402 => Some(Self::AccountClosed),
            1403 => Some(Self::SameAccountTransfer),
            1404 => Some(Self::LedgerMismatch),
            1405 => Some(Self::InsufficientFunds),
            1406 => Some(Self::ExceedsCredits),
            1407 => Some(Self::ExceedsDebits),
            1408 => Some(Self::MinimumBalanceViolation),
            1409 => Some(Self::SingleDebitLimitExceeded),
            1410 => Some(Self::AccountHasNonZeroBalance),
            1411 => Some(Self::AccountHasPendingTransfers),
            1412 => Some(Self::ReservedSystemAccount),
            1413 => Some(Self::AccountMigrated),

            1500 => Some(Self::TransferNotFound),
            1501 => Some(Self::ZeroAmountTransfer),
            1502 => Some(Self::TransferNotPending),
            1503 => Some(Self::TransferAlreadySettled),
            1504 => Some(Self::TransferExpired),
            1505 => Some(Self::PostAmountExceedsPending),
            1506 => Some(Self::TransferAlreadyReversed),
            1507 => Some(Self::InvalidTransferFlags),
            1508 => Some(Self::LinkedTransferFailed),
            1509 => Some(Self::UnclosedLinkedChain),
            1510 => Some(Self::ReversalNotAllowed),
            1511 => Some(Self::ReservedSystemCode),

            1600 => Some(Self::InterestAlreadyAccrued),
            1601 => Some(Self::FeeCalculationFailed),
            1602 => Some(Self::TrialBalanceImbalance),

            1700 => Some(Self::StorageIo),
            1701 => Some(Self::ChecksumMismatch),
            1702 => Some(Self::HashChainBroken),
            1703 => Some(Self::CorruptRecord),
            1704 => Some(Self::CorruptSnapshot),
            1705 => Some(Self::LockContention),
            1706 => Some(Self::IntegrityViolation),
            1707 => Some(Self::EvictedDataUnavailable),

            1800 => Some(Self::ProtocolError),
            1801 => Some(Self::EngineShuttingDown),
            1802 => Some(Self::NotFound),
            1803 => Some(Self::NotLeader),
            1804 => Some(Self::FencedTerm),
            1805 => Some(Self::QuorumTimeout),
            1806 => Some(Self::ShardUnavailable),
            1807 => Some(Self::CrossShardAborted),
            1808 => Some(Self::Unauthorized),
            1809 => Some(Self::Forbidden),
            1810 => Some(Self::TooManyRequests),
            _ => None,
        }
    }

    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput
            | Self::InvalidCurrency
            | Self::InvalidTimestamp
            | Self::BatchEmpty
            | Self::BatchTooLarge
            | Self::SameAccountTransfer
            | Self::LedgerMismatch
            | Self::ZeroAmountTransfer
            | Self::InvalidTransferFlags
            | Self::UnclosedLinkedChain
            | Self::ProductMismatch
            | Self::PostAmountExceedsPending
            | Self::ProtocolError => 400,

            Self::Unauthorized => 401,

            Self::Forbidden | Self::ReservedSystemCode | Self::ReservedSystemAccount => 403,

            Self::CustomerNotFound
            | Self::ProductNotFound
            | Self::AccountNotFound
            | Self::TransferNotFound
            | Self::NotFound => 404,

            Self::AlreadyExists
            | Self::IdempotencyConflict
            | Self::IdempotencyWindowExpired
            | Self::TransferAlreadySettled
            | Self::TransferAlreadyReversed
            | Self::InterestAlreadyAccrued
            | Self::AccountHasNonZeroBalance
            | Self::AccountHasPendingTransfers
            | Self::AccountMigrated
            | Self::FencedTerm
            | Self::CrossShardAborted => 409,

            Self::EvictedDataUnavailable => 410,

            Self::CustomerInactive
            | Self::KycLimitExceeded
            | Self::ProductInactive
            | Self::AccountFrozen
            | Self::AccountClosed
            | Self::InsufficientFunds
            | Self::ExceedsCredits
            | Self::ExceedsDebits
            | Self::MinimumBalanceViolation
            | Self::SingleDebitLimitExceeded
            | Self::TransferNotPending
            | Self::TransferExpired
            | Self::LinkedTransferFailed
            | Self::ReversalNotAllowed
            | Self::FeeCalculationFailed => 422,

            Self::TooManyRequests => 429,

            Self::EngineShuttingDown
            | Self::NotLeader
            | Self::QuorumTimeout
            | Self::ShardUnavailable => 503,

            Self::ArithmeticOverflow
            | Self::TrialBalanceImbalance
            | Self::StorageIo
            | Self::ChecksumMismatch
            | Self::HashChainBroken
            | Self::CorruptRecord
            | Self::CorruptSnapshot
            | Self::LockContention
            | Self::IntegrityViolation => 500,
        }
    }
}

#[derive(Debug)]
pub struct BankError {
    pub code: ErrorCode,
    pub message: String,
}

impl BankError {
    #[inline]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[inline]
    pub fn io(err: io::Error) -> Self {
        Self {
            code: ErrorCode::StorageIo,
            message: err.to_string(),
        }
    }
}

impl fmt::Display for BankError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{:?}({})] {}",
            self.code,
            self.code.as_u16(),
            self.message
        )
    }
}

impl std::error::Error for BankError {}

impl From<io::Error> for BankError {
    fn from(value: io::Error) -> Self {
        Self::io(value)
    }
}

pub type BankResult<T> = Result<T, BankError>;
