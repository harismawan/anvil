//! Double-entry Transfer, Two-Phase (Pending/Post/Void), Linked Atomic Batch,
//! and Reversal domain models.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::Sha256;
use crate::types::{AccountId, Amount, FixedStr, LedgerId, Lsn, TimestampNs, TransferId};

/// Bitflags controlling execution semantics of a ledger Transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TransferFlags(pub u32);

impl TransferFlags {
    pub const NONE: Self = Self(0);
    /// Atomically links this transfer with the immediately following transfer in the batch.
    /// If any transfer in a linked chain fails, the entire chain rolls back cleanly.
    pub const LINKED: Self = Self(1 << 0);
    /// Two-phase Phase 1: reserves funds in `debits_pending` / `credits_pending`.
    pub const PENDING: Self = Self(1 << 1);
    /// Two-phase Phase 2a: settles a pending transfer (`pending_id`) fully or partially.
    pub const POST_PENDING: Self = Self(1 << 2);
    /// Two-phase Phase 2b: cancels a pending transfer (`pending_id`) and releases holds.
    pub const VOID_PENDING: Self = Self(1 << 3);
    /// Marks a compensating contra-entry reversing a previously posted transfer (`pending_id` = original ID).
    pub const REVERSAL: Self = Self(1 << 4);
    /// Caps transfer amount to the debit account's maximum debitable amount (never fails for low balance if > 0).
    pub const BALANCING_DEBIT: Self = Self(1 << 5);
    /// Caps transfer amount to the credit account's maximum creditable amount.
    pub const BALANCING_CREDIT: Self = Self(1 << 6);
    /// Permits debiting below `min_balance` (used for account closure / system fees).
    pub const BYPASS_MIN_BALANCE: Self = Self(1 << 7);
    /// Internal WAL-persisted bit indicating this transfer was exempt from customer
    /// daily debit limits (ensures bit-for-bit parity across live execution, refunds,
    /// and Follower/crash WAL replay, R2-P0-13 / R2-P1-02).
    pub const SYSTEM_EXEMPT_LIMITS: Self = Self(1 << 8);
    /// Internal WAL-persisted bit stamped on EVERY leg (including the tail leg) of a
    /// multi-leg `LINKED` chain so standalone client reversals of the tail leg are blocked (R3-P1-04).
    pub const LINKED_MEMBER: Self = Self(1 << 9);
    /// Mask of client-facing flags (excludes internal WAL engine metadata bits).
    pub const USER_MASK: Self = Self((1 << 8) - 1);
    /// Mask of all defined `TransferFlags` bits.
    pub const ALL_VALID_BITS: Self = Self((1 << 10) - 1);

    #[inline]
    pub const fn has_unknown_bits(self) -> bool {
        (self.0 & !Self::ALL_VALID_BITS.0) != 0
    }

    #[inline]
    pub const fn user_bits(self) -> u32 {
        self.0 & Self::USER_MASK.0
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn is_two_phase_settlement(self) -> bool {
        self.contains(Self::POST_PENDING) || self.contains(Self::VOID_PENDING)
    }
}

/// Standard banking transaction type classification codes.
pub mod transfer_code {
    pub const STANDARD: u16 = 1;
    pub const CASH_DEPOSIT: u16 = 2;
    pub const CASH_WITHDRAWAL: u16 = 3;
    pub const INTERNAL_TRANSFER: u16 = 4;
    pub const FEE: u16 = 5;
    pub const INTEREST_CREDIT: u16 = 6;
    pub const INTEREST_DEBIT: u16 = 7;
    pub const LOAN_DISBURSEMENT: u16 = 8;
    pub const LOAN_REPAYMENT_PRINCIPAL: u16 = 9;
    pub const LOAN_REPAYMENT_INTEREST: u16 = 10;
    pub const REVERSAL: u16 = 11;
    pub const FX_SETTLEMENT: u16 = 12;
    pub const MAINTENANCE_FEE: u16 = 13;
    pub const ADJUSTMENT: u16 = 14;
    /// Internal system code for online virtual-bucket account balance migration via `TRANSIT_GL`.
    pub const SHARD_MIGRATION: u16 = 15;

    /// Returns `true` for transaction codes reserved exclusively for internal
    /// bank system operations (fees, interest capitalization, loan disbursements,
    /// maintenance sweeps, shard migrations). External client transfers MUST NOT supply these codes.
    #[inline]
    pub const fn is_system_reserved(code: u16) -> bool {
        matches!(
            code,
            FEE | INTEREST_CREDIT
                | INTEREST_DEBIT
                | LOAN_DISBURSEMENT
                | MAINTENANCE_FEE
                | SHARD_MIGRATION
        )
    }
}

/// Lifecycle state of a committed transfer entry.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferStatus {
    /// Immediately posted single-phase transfer (or a POST_PENDING settlement leg).
    Posted = 1,
    /// Open two-phase hold reserving funds in pending buckets.
    Pending = 2,
    /// Pending transfer that has been settled via `POST_PENDING`.
    PendingPosted = 3,
    /// Pending transfer that has been cancelled via `VOID_PENDING` or expired.
    PendingVoided = 4,
    /// Posted transfer that has been compensated by a `REVERSAL` transfer.
    Reversed = 5,
    /// A `VOID_PENDING` record itself.
    VoidRecord = 6,
}

impl TransferStatus {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Posted),
            2 => Ok(Self::Pending),
            3 => Ok(Self::PendingPosted),
            4 => Ok(Self::PendingVoided),
            5 => Ok(Self::Reversed),
            6 => Ok(Self::VoidRecord),
            _ => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("invalid TransferStatus: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Posted => "POSTED",
            Self::Pending => "PENDING",
            Self::PendingPosted => "PENDING_POSTED",
            Self::PendingVoided => "PENDING_VOIDED",
            Self::Reversed => "REVERSED",
            Self::VoidRecord => "VOID_RECORD",
        }
    }

    pub fn parse_str(s: &str) -> BankResult<Self> {
        match s {
            "POSTED" => Ok(Self::Posted),
            "PENDING" => Ok(Self::Pending),
            "PENDING_POSTED" => Ok(Self::PendingPosted),
            "PENDING_VOIDED" => Ok(Self::PendingVoided),
            "REVERSED" => Ok(Self::Reversed),
            "VOID_RECORD" => Ok(Self::VoidRecord),
            other => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown transfer status '{other}'"),
            )),
        }
    }
}

/// Returns `true` if a transfer with `(flags, code)` counts toward customer KYC daily debit limits.
#[inline]
pub(crate) const fn counted_toward_daily_limit(flags: TransferFlags, code: u16) -> bool {
    !flags.contains(TransferFlags::SYSTEM_EXEMPT_LIMITS)
        && !transfer_code::is_system_reserved(code)
        && code != transfer_code::LOAN_DISBURSEMENT
}

/// Client input for submitting a double-entry transfer leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferInput {
    pub id: TransferId,
    pub debit_account_id: AccountId,
    pub credit_account_id: AccountId,
    pub ledger_id: LedgerId,
    /// Transfer magnitude in currency minor units.
    /// For `POST_PENDING`, `0` means "post the full pending amount".
    /// For `VOID_PENDING`, `0` (or exact pending amount) voids the entire pending hold.
    pub amount: Amount,
    /// Referenced pending transfer ID (for `POST_PENDING`/`VOID_PENDING`) or
    /// original transfer ID (for `REVERSAL`). Must be `0` otherwise.
    pub pending_id: TransferId,
    /// Timeout in seconds for `PENDING` holds (`0` = no automatic expiration).
    pub timeout_secs: u32,
    pub code: u16,
    pub flags: TransferFlags,
    pub memo: FixedStr<64>,
}

impl TransferInput {
    /// Basic structural validation (independent of current account state).
    pub fn validate_shape(&self) -> BankResult<()> {
        if self.id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer id must be non-zero",
            ));
        }
        if self.flags.has_unknown_bits() {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                format!(
                    "transfer flags 0x{:x} contain undefined bits",
                    self.flags.bits()
                ),
            ));
        }

        let is_pending = self.flags.contains(TransferFlags::PENDING);
        let is_post = self.flags.contains(TransferFlags::POST_PENDING);
        let is_void = self.flags.contains(TransferFlags::VOID_PENDING);
        let is_reversal = self.flags.contains(TransferFlags::REVERSAL);
        let is_balancing = self.flags.contains(TransferFlags::BALANCING_DEBIT)
            || self.flags.contains(TransferFlags::BALANCING_CREDIT);

        // Mutually exclusive mode flags
        let mode_count = (is_pending as u8) + (is_post as u8) + (is_void as u8);
        if mode_count > 1 {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                "PENDING, POST_PENDING, and VOID_PENDING are mutually exclusive",
            ));
        }
        if is_reversal && (is_pending || is_post || is_void) {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                "REVERSAL cannot be combined with PENDING/POST_PENDING/VOID_PENDING",
            ));
        }
        if is_balancing && (is_post || is_void || is_reversal) {
            return Err(BankError::new(
                ErrorCode::InvalidTransferFlags,
                "BALANCING_DEBIT/BALANCING_CREDIT cannot be combined with POST_PENDING, VOID_PENDING, or REVERSAL",
            ));
        }

        if is_post || is_void {
            if self.pending_id == 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "POST_PENDING / VOID_PENDING requires non-zero pending_id",
                ));
            }
            if self.timeout_secs != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "timeout_secs is only valid on PENDING transfers",
                ));
            }
        } else if is_reversal {
            if self.pending_id == 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "REVERSAL requires pending_id referencing original transfer",
                ));
            }
            if self.timeout_secs != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "timeout_secs is not valid on REVERSAL transfers",
                ));
            }
        } else {
            if self.pending_id != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "pending_id must be 0 for standard/pending transfers",
                ));
            }
            if !is_pending && self.timeout_secs != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "timeout_secs is only valid on PENDING transfers",
                ));
            }
            if self.debit_account_id == 0 || self.credit_account_id == 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "debit_account_id and credit_account_id must be non-zero",
                ));
            }
            if self.debit_account_id == self.credit_account_id {
                return Err(BankError::new(
                    ErrorCode::SameAccountTransfer,
                    format!(
                        "debit and credit account cannot be identical ({})",
                        self.debit_account_id
                    ),
                ));
            }
            if self.amount == 0 {
                return Err(BankError::new(
                    ErrorCode::ZeroAmountTransfer,
                    "transfer amount must be > 0",
                ));
            }
        }
        Ok(())
    }
}

/// Immutable committed ledger Transfer journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub id: TransferId,
    pub debit_account_id: AccountId,
    pub credit_account_id: AccountId,
    pub ledger_id: LedgerId,
    /// Requested amount from client input (for strict idempotency checks).
    pub requested_amount: Amount,
    /// Actual settled amount (differs from `requested_amount` only for balancing or partial post).
    pub amount: Amount,
    pub pending_id: TransferId,
    pub timeout_secs: u32,
    pub code: u16,
    pub flags: TransferFlags,
    pub status: TransferStatus,
    pub lsn: Lsn,
    pub timestamp_ns: TimestampNs,
    pub memo: FixedStr<64>,
}

impl Transfer {
    /// Strict semantic idempotency check: returns `true` only if a re-submitted
    /// `TransferInput` carries identical financial parameters.
    pub fn matches_input(&self, input: &TransferInput) -> bool {
        let is_two_phase = input.flags.is_two_phase_settlement();
        let is_reversal = input.flags.contains(TransferFlags::REVERSAL);

        // For POST_PENDING / VOID_PENDING / REVERSAL, debit/credit/ledger/code
        // (and amount for REVERSAL) may be omitted (0) by the caller and inherited
        // from the referenced original transfer.
        let accounts_match = if is_two_phase || is_reversal {
            (input.debit_account_id == 0 || input.debit_account_id == self.debit_account_id)
                && (input.credit_account_id == 0
                    || input.credit_account_id == self.credit_account_id)
                && (input.ledger_id == 0 || input.ledger_id == self.ledger_id)
        } else {
            input.debit_account_id == self.debit_account_id
                && input.credit_account_id == self.credit_account_id
                && input.ledger_id == self.ledger_id
        };

        let amount_match = if is_reversal {
            input.amount == 0
                || input.amount == self.requested_amount
                || input.amount == self.amount
        } else {
            input.amount == self.requested_amount
        };

        let code_match = if is_two_phase || is_reversal {
            input.code == 0 || input.code == self.code
        } else {
            input.code == self.code
        };

        self.id == input.id
            && accounts_match
            && amount_match
            && input.pending_id == self.pending_id
            && input.timeout_secs == self.timeout_secs
            && code_match
            && input.flags.user_bits() == self.flags.user_bits()
    }

    /// Compact 128-bit cryptographic fingerprint of canonical transfer parameters
    /// used by the Hybrid CDC rolling idempotency index after hot eviction.
    /// For `POST_PENDING`/`VOID_PENDING`/`REVERSAL`, hashes canonical immutable
    /// fields (`id`, `pending_id`, `requested_amount` / 0 for reversal, user flags)
    /// so retries with omitted zeros (`debit=0, credit=0, ledger=0, code=0`) STILL match (R2-P1-10)!
    pub fn canonical_fingerprint(&self) -> [u8; 16] {
        canonical_fingerprint_for(
            self.id,
            self.debit_account_id,
            self.credit_account_id,
            self.ledger_id,
            self.requested_amount,
            self.pending_id,
            self.timeout_secs,
            self.code,
            self.flags,
        )
    }

    /// Returns `true` if this is an open pending transfer whose timeout has elapsed at `now_ns`.
    #[inline]
    pub fn is_expired_at(&self, now_ns: TimestampNs) -> bool {
        if self.status != TransferStatus::Pending || self.timeout_secs == 0 {
            return false;
        }
        let expiry = self
            .timestamp_ns
            .saturating_add((self.timeout_secs as u64).saturating_mul(1_000_000_000));
        now_ns >= expiry
    }
}

impl TransferInput {
    /// Compute canonical fingerprint matching [`Transfer::canonical_fingerprint`]
    /// for standard, pending, settlement, and reversal retries (R2-P1-10).
    pub fn canonical_fingerprint(&self) -> [u8; 16] {
        canonical_fingerprint_for(
            self.id,
            self.debit_account_id,
            self.credit_account_id,
            self.ledger_id,
            self.amount,
            self.pending_id,
            self.timeout_secs,
            self.code,
            self.flags,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_fingerprint_for(
    id: TransferId,
    debit_account_id: AccountId,
    credit_account_id: AccountId,
    ledger_id: LedgerId,
    requested_amount: Amount,
    pending_id: TransferId,
    timeout_secs: u32,
    code: u16,
    flags: TransferFlags,
) -> [u8; 16] {
    let user_flags = flags.user_bits();
    let (d, c, lid, amt, cd) =
        if flags.is_two_phase_settlement() || flags.contains(TransferFlags::REVERSAL) {
            let amt = if flags.contains(TransferFlags::REVERSAL) {
                0
            } else {
                requested_amount
            };
            (0, 0, 0, amt, 0)
        } else {
            (
                debit_account_id,
                credit_account_id,
                ledger_id,
                requested_amount,
                code,
            )
        };
    let mut h = Sha256::new();
    h.update(b"ANVIL_TX_FP_V1");
    h.update(&id.to_le_bytes());
    h.update(&d.to_le_bytes());
    h.update(&c.to_le_bytes());
    h.update(&lid.to_le_bytes());
    h.update(&amt.to_le_bytes());
    h.update(&pending_id.to_le_bytes());
    h.update(&timeout_secs.to_le_bytes());
    h.update(&cd.to_le_bytes());
    h.update(&user_flags.to_le_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}
