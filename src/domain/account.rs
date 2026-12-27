//! Cache-aligned Account & General Ledger (GL) balance model with strict
//! GAAP normal-balance semantics and overflow-proof invariant checks.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{
    AccountId, Amount, BusinessDay, CustomerId, FixedStr, LedgerId, MAX_SAFE_ACCOUNT_BALANCE,
    ProductId, SignedAmount, TimestampNs, checked_add_u128, signed_diff_u128,
};

/// Standard GAAP / IFRS five-class chart of accounts classification.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountType {
    /// Debit-normal (Vault Cash, Nostro, Customer Loans, Interest Receivable).
    Asset = 1,
    /// Credit-normal (Customer Savings, Checking, Time Deposits, Payables).
    Liability = 2,
    /// Credit-normal (Paid-in Capital, Retained Earnings).
    Equity = 3,
    /// Credit-normal (Interest Income, Fee Income).
    Revenue = 4,
    /// Debit-normal (Interest Expense, Operating Expense).
    Expense = 5,
}

impl AccountType {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Asset),
            2 => Ok(Self::Liability),
            3 => Ok(Self::Equity),
            4 => Ok(Self::Revenue),
            5 => Ok(Self::Expense),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid AccountType: {v}"),
            )),
        }
    }

    /// Returns `true` for Debit-normal accounts (`Asset`, `Expense`).
    #[inline]
    pub const fn is_debit_normal(self) -> bool {
        matches!(self, Self::Asset | Self::Expense)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asset => "ASSET",
            Self::Liability => "LIABILITY",
            Self::Equity => "EQUITY",
            Self::Revenue => "REVENUE",
            Self::Expense => "EXPENSE",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "ASSET" => Ok(Self::Asset),
            "LIABILITY" => Ok(Self::Liability),
            "EQUITY" => Ok(Self::Equity),
            "REVENUE" | "INCOME" => Ok(Self::Revenue),
            "EXPENSE" => Ok(Self::Expense),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown account_type '{s}'"),
            )),
        }
    }
}

impl std::str::FromStr for AccountType {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

/// Bitflag mask controlling balance constraints and compliance state on an Account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AccountFlags(pub u32);

impl AccountFlags {
    pub const NONE: Self = Self(0);
    /// Enforces `debits_posted + debits_pending <= credits_posted + overdraft_limit`.
    /// Standard for customer deposit/liability accounts (Savings / Checking).
    pub const DEBITS_MUST_NOT_EXCEED_CREDITS: Self = Self(1 << 0);
    /// Enforces `credits_posted + credits_pending <= debits_posted`.
    /// Standard for customer loan/asset accounts so repayments cannot overpay principal.
    pub const CREDITS_MUST_NOT_EXCEED_DEBITS: Self = Self(1 << 1);
    /// Completely freezes both debits and credits (AML / compliance hold).
    pub const FROZEN: Self = Self(1 << 2);
    /// Blocks outbound debits while still allowing incoming credits.
    pub const DEBIT_FROZEN: Self = Self(1 << 3);
    /// Blocks incoming credits while still allowing outbound debits.
    pub const CREDIT_FROZEN: Self = Self(1 << 4);
    /// Permanently closed account (must have zero balance and zero pending transfers).
    pub const CLOSED: Self = Self(1 << 5);
    /// Marks an internal bank General Ledger (GL) account.
    pub const IS_SYSTEM_GL: Self = Self(1 << 6);
    /// Marks a cross-shard clearing transit GL account (protected from direct client transfers).
    pub const SYSTEM_TRANSIT: Self = Self(1 << 7);
    /// Marks an account whose active balance & ownership were migrated online to another shard.
    /// Balance on this shard is zero; client transfers are rejected while allowing bidirectional rebalance.
    pub const MIGRATED: Self = Self(1 << 8);
    /// Mask of all defined `AccountFlags` bits (`0x1FF`).
    pub const ALL_VALID_BITS: Self = Self((1 << 9) - 1);
    /// Flags reserved for privileged system/admin operations (forbidden on untrusted Client creation).
    pub const SYSTEM_RESERVED: Self =
        Self(Self::IS_SYSTEM_GL.0 | Self::SYSTEM_TRANSIT.0 | Self::MIGRATED.0);

    #[inline]
    pub const fn has_unknown_bits(self) -> bool {
        (self.0 & !Self::ALL_VALID_BITS.0) != 0
    }

    #[inline]
    pub const fn has_system_reserved(self) -> bool {
        (self.0 & Self::SYSTEM_RESERVED.0) != 0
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
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Hot-path balance counters aligned to exactly ONE 64-byte CPU cache line.
///
/// Direct arbitrary mutation is disallowed; balances only evolve through double-entry
/// ledger transitions inside the deterministic core engine.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountBalances {
    pub debits_posted: Amount,
    pub credits_posted: Amount,
    pub debits_pending: Amount,
    pub credits_pending: Amount,
}

const _: () = assert!(std::mem::size_of::<AccountBalances>() == 64);

/// Account entity (represents both Customer Retail Accounts and Internal GL Accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Cache-line aligned hot balance counters (first field for optimal locality).
    pub balances: AccountBalances,
    pub id: AccountId,
    /// Owning CIF customer ID (`0` for internal bank GL accounts).
    pub customer_id: CustomerId,
    /// Currency ledger this account belongs to (transfers cannot mix ledgers).
    pub ledger_id: LedgerId,
    /// Product catalog ID (`0` for ad-hoc / raw GL accounts).
    pub product_id: ProductId,
    pub account_type: AccountType,
    pub flags: AccountFlags,
    /// Allowed debit headroom above `credits_posted` when `DEBITS_MUST_NOT_EXCEED_CREDITS` is set.
    pub overdraft_limit: Amount,
    /// Minimum remaining posted/available credit balance required on customer withdrawals.
    pub min_balance: Amount,
    /// Maximum single debit transfer amount (`0` = unlimited).
    pub max_single_debit: Amount,
    /// Sub-unit accrued interest accumulator in nano-minor-units (`10^-9` minor units).
    pub accrued_interest_nano: u128,
    /// Last business day on which daily interest was accrued (prevents double-accrual).
    pub last_accrual_day: BusinessDay,
    /// Last business day on which periodic maintenance fee was swept.
    pub last_fee_day: BusinessDay,
    /// Business day corresponding to `daily_debit_used`.
    pub daily_debit_day: BusinessDay,
    /// Cumulative customer debit volume used on `daily_debit_day` (for KYC daily limit checks).
    pub daily_debit_used: Amount,
    /// Chart-of-accounts / GL code (e.g., 1001 = Vault Cash, 2001 = Retail Savings).
    pub code: u16,
    pub name: FixedStr<48>,
    pub created_at_ns: TimestampNs,
    pub updated_at_ns: TimestampNs,
}

impl Account {
    /// Net posted balance according to GAAP normal-balance direction:
    /// - `Asset` / `Expense`: `debits_posted - credits_posted`
    /// - `Liability` / `Equity` / `Revenue`: `credits_posted - debits_posted`
    #[inline]
    pub fn posted_balance(&self) -> BankResult<SignedAmount> {
        if self.account_type.is_debit_normal() {
            signed_diff_u128(self.balances.debits_posted, self.balances.credits_posted)
        } else {
            signed_diff_u128(self.balances.credits_posted, self.balances.debits_posted)
        }
    }

    /// Effective available balance considering pending holds and overdraft limit.
    ///
    /// For credit-normal deposit accounts (`Liability`), pending debits reduce
    /// available balance immediately while uncleared pending credits are NOT yet spendable.
    #[inline]
    pub fn available_balance(&self) -> BankResult<SignedAmount> {
        if self.account_type.is_debit_normal() {
            let total_credits =
                checked_add_u128(self.balances.credits_posted, self.balances.credits_pending)?;
            signed_diff_u128(self.balances.debits_posted, total_credits)
        } else {
            let total_debits =
                checked_add_u128(self.balances.debits_posted, self.balances.debits_pending)?;
            let spendable_credits =
                checked_add_u128(self.balances.credits_posted, self.overdraft_limit)?;
            signed_diff_u128(spendable_credits, total_debits)
        }
    }

    /// Maximum additional debit amount permitted right now without violating
    /// `DEBITS_MUST_NOT_EXCEED_CREDITS` or `min_balance`.
    pub fn max_debitable_amount(&self, bypass_min_balance: bool) -> BankResult<Amount> {
        if !self
            .flags
            .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
        {
            return Ok(Amount::MAX);
        }
        let spendable = checked_add_u128(self.balances.credits_posted, self.overdraft_limit)?;
        let committed_debits =
            checked_add_u128(self.balances.debits_posted, self.balances.debits_pending)?;
        let floor = if bypass_min_balance {
            0
        } else {
            self.min_balance
        };
        let required = checked_add_u128(committed_debits, floor)?;
        Ok(spendable.saturating_sub(required))
    }

    /// Maximum additional credit amount permitted right now without violating
    /// `CREDITS_MUST_NOT_EXCEED_DEBITS`.
    pub fn max_creditable_amount(&self) -> BankResult<Amount> {
        if !self
            .flags
            .contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
        {
            return Ok(Amount::MAX);
        }
        let committed_credits =
            checked_add_u128(self.balances.credits_posted, self.balances.credits_pending)?;
        Ok(self
            .balances
            .debits_posted
            .saturating_sub(committed_credits))
    }

    /// Validate account status & balance constraints before applying a new debit
    /// of `amount` (either posted or pending).
    #[inline]
    pub fn validate_new_debit(
        &self,
        amount: Amount,
        bypass_min_balance: bool,
        enforce_limits: bool,
    ) -> BankResult<()> {
        if self.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                format!("debit account {} is closed", self.id),
            ));
        }
        if self.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                format!("debit account {} was migrated to another shard", self.id),
            ));
        }
        if self.flags.contains(AccountFlags::FROZEN)
            || self.flags.contains(AccountFlags::DEBIT_FROZEN)
        {
            return Err(BankError::new(
                ErrorCode::AccountFrozen,
                format!("debit account {} is frozen", self.id),
            ));
        }
        if enforce_limits && self.max_single_debit > 0 && amount > self.max_single_debit {
            return Err(BankError::new(
                ErrorCode::SingleDebitLimitExceeded,
                format!(
                    "debit {} exceeds account {} max_single_debit {}",
                    amount, self.id, self.max_single_debit
                ),
            ));
        }

        // Always verify safe i128-compatible balance ceiling for posted + pending debits.
        let new_total_debits = checked_add_u128(
            checked_add_u128(self.balances.debits_posted, self.balances.debits_pending)?,
            amount,
        )?;
        if new_total_debits > MAX_SAFE_ACCOUNT_BALANCE {
            return Err(BankError::new(
                ErrorCode::ArithmeticOverflow,
                format!(
                    "account {} total debits {} would exceed MAX_SAFE_ACCOUNT_BALANCE",
                    self.id, new_total_debits
                ),
            ));
        }

        if self
            .flags
            .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
        {
            let spendable = checked_add_u128(self.balances.credits_posted, self.overdraft_limit)?;
            if new_total_debits > spendable {
                return Err(BankError::new(
                    ErrorCode::InsufficientFunds,
                    format!(
                        "account {} insufficient funds: total_debits={} > spendable_credits={}",
                        self.id, new_total_debits, spendable
                    ),
                ));
            }
            if !bypass_min_balance && self.min_balance > 0 {
                let remaining = spendable - new_total_debits;
                if remaining < self.min_balance {
                    return Err(BankError::new(
                        ErrorCode::MinimumBalanceViolation,
                        format!(
                            "account {} remaining balance {} below min_balance {}",
                            self.id, remaining, self.min_balance
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate account status & balance constraints before applying a new credit
    /// of `amount` (either posted or pending).
    #[inline]
    pub fn validate_new_credit(&self, amount: Amount) -> BankResult<()> {
        if self.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::AccountClosed,
                format!("credit account {} is closed", self.id),
            ));
        }
        if self.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::AccountMigrated,
                format!("credit account {} was migrated to another shard", self.id),
            ));
        }
        if self.flags.contains(AccountFlags::FROZEN)
            || self.flags.contains(AccountFlags::CREDIT_FROZEN)
        {
            return Err(BankError::new(
                ErrorCode::AccountFrozen,
                format!("credit account {} is frozen", self.id),
            ));
        }

        let new_total_credits = checked_add_u128(
            checked_add_u128(self.balances.credits_posted, self.balances.credits_pending)?,
            amount,
        )?;
        if new_total_credits > MAX_SAFE_ACCOUNT_BALANCE {
            return Err(BankError::new(
                ErrorCode::ArithmeticOverflow,
                format!(
                    "account {} total credits {} would exceed MAX_SAFE_ACCOUNT_BALANCE",
                    self.id, new_total_credits
                ),
            ));
        }

        if self
            .flags
            .contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
            && new_total_credits > self.balances.debits_posted
        {
            return Err(BankError::new(
                ErrorCode::ExceedsDebits,
                format!(
                    "account {} credit {} would exceed posted debits {}",
                    self.id, new_total_credits, self.balances.debits_posted
                ),
            ));
        }
        Ok(())
    }
}

/// Request payload for creating an account (Customer Account or Internal GL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateAccountInput {
    pub id: AccountId,
    /// Owning customer ID (`0` for internal GL accounts).
    pub customer_id: CustomerId,
    pub ledger_id: LedgerId,
    /// Product catalog ID (`0` for raw/custom GL accounts).
    pub product_id: ProductId,
    pub account_type: AccountType,
    pub flags: AccountFlags,
    /// Optional explicit overrides (if `None` and `product_id != 0`, inherited from Product).
    pub overdraft_limit: Option<Amount>,
    pub min_balance: Option<Amount>,
    pub max_single_debit: Option<Amount>,
    pub code: u16,
    pub name: FixedStr<48>,
}

impl CreateAccountInput {
    pub fn validate(&self) -> BankResult<()> {
        if self.id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "account id must be non-zero",
            ));
        }
        if self
            .flags
            .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
            && self
                .flags
                .contains(AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS)
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "account cannot set both DEBITS_MUST_NOT_EXCEED_CREDITS and CREDITS_MUST_NOT_EXCEED_DEBITS",
            ));
        }
        if self.flags.has_unknown_bits() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "account flags 0x{:x} contain undefined bits",
                    self.flags.bits()
                ),
            ));
        }
        if self.flags.contains(AccountFlags::CLOSED) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot create an account in CLOSED state",
            ));
        }
        if self.flags.contains(AccountFlags::MIGRATED) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "cannot create an account directly in MIGRATED state",
            ));
        }
        Ok(())
    }

    /// Enforce R3-P0-01 client-origin guardrails preventing unprivileged money minting
    /// via unconstrained account types, system flags, transit GL ranges, or ad-hoc overdrafts.
    pub fn validate_client_origin(&self) -> BankResult<()> {
        if self.flags.has_system_reserved() {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client account creation cannot set IS_SYSTEM_GL, SYSTEM_TRANSIT, or MIGRATED flags",
            ));
        }
        if crate::cluster::shard::is_transit_gl_account(self.id) {
            return Err(BankError::new(
                ErrorCode::ReservedSystemAccount,
                "account id lies in reserved Inter-Shard TRANSIT_GL range",
            ));
        }
        if self.account_type != AccountType::Liability
            || !self
                .flags
                .contains(AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS)
        {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client account creation requires AccountType::Liability with DEBITS_MUST_NOT_EXCEED_CREDITS",
            ));
        }
        if self.product_id == 0 && self.overdraft_limit.unwrap_or(0) > 0 {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client account creation without a product cannot grant overdraft_limit",
            ));
        }
        Ok(())
    }

    /// Enforce R3-P0-01 client-origin product guardrails: deposit products only,
    /// and clients may only tighten (never weaken) product limits.
    pub fn validate_client_origin_against_product(
        &self,
        prod: &crate::domain::product::Product,
    ) -> BankResult<()> {
        if !prod.category.is_deposit_product() {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client account creation only permits deposit products",
            ));
        }
        if self
            .overdraft_limit
            .is_some_and(|v| v > prod.default_overdraft_limit)
        {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client cannot exceed product default_overdraft_limit",
            ));
        }
        if self.min_balance.is_some_and(|v| v < prod.min_balance) {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client cannot lower product min_balance",
            ));
        }
        if prod.max_single_debit > 0
            && self
                .max_single_debit
                .is_some_and(|v| v == 0 || v > prod.max_single_debit)
        {
            return Err(BankError::new(
                ErrorCode::Forbidden,
                "client cannot weaken product max_single_debit",
            ));
        }
        Ok(())
    }

    pub fn matches_existing(&self, existing: &Account) -> bool {
        self.id == existing.id
            && self.customer_id == existing.customer_id
            && self.ledger_id == existing.ledger_id
            && self.product_id == existing.product_id
            && self.account_type == existing.account_type
            && self.flags == existing.flags
            && self
                .overdraft_limit
                .is_none_or(|v| v == existing.overdraft_limit)
            && self.min_balance.is_none_or(|v| v == existing.min_balance)
            && self
                .max_single_debit
                .is_none_or(|v| v == existing.max_single_debit)
            && self.code == existing.code
            && self.name == existing.name
    }
}
