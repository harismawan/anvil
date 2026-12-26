//! Retail Banking Product Catalog (Savings, Checking, Time Deposit, Loan, GL).

use crate::domain::account::{AccountFlags, AccountType};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{
    AccountId, Amount, FixedStr, LedgerId, ProductId, RateBps, RatePpm, TimestampNs,
};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProductCategory {
    Savings = 1,
    Checking = 2,
    TimeDeposit = 3,
    Loan = 4,
    InternalGl = 5,
}

impl ProductCategory {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Savings),
            2 => Ok(Self::Checking),
            3 => Ok(Self::TimeDeposit),
            4 => Ok(Self::Loan),
            5 => Ok(Self::InternalGl),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid ProductCategory: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Savings => "SAVINGS",
            Self::Checking => "CHECKING",
            Self::TimeDeposit => "TIME_DEPOSIT",
            Self::Loan => "LOAN",
            Self::InternalGl => "INTERNAL_GL",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "SAVINGS" => Ok(Self::Savings),
            "CHECKING" | "CURRENT" => Ok(Self::Checking),
            "TIME_DEPOSIT" | "DEPOSIT" => Ok(Self::TimeDeposit),
            "LOAN" => Ok(Self::Loan),
            "INTERNAL_GL" | "GL" => Ok(Self::InternalGl),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown product category '{s}'"),
            )),
        }
    }

    /// Standard GAAP account classification for this product category.
    pub const fn default_account_type(self) -> AccountType {
        match self {
            Self::Savings | Self::Checking | Self::TimeDeposit => AccountType::Liability,
            Self::Loan => AccountType::Asset,
            Self::InternalGl => AccountType::Asset,
        }
    }

    /// Standard invariant bitflags for accounts opened under this product.
    pub const fn default_account_flags(self) -> AccountFlags {
        match self {
            Self::Savings | Self::Checking | Self::TimeDeposit => {
                AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS
            }
            Self::Loan => AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
            Self::InternalGl => AccountFlags::IS_SYSTEM_GL,
        }
    }

    #[inline]
    pub const fn is_deposit_product(self) -> bool {
        matches!(self, Self::Savings | Self::Checking | Self::TimeDeposit)
    }

    #[inline]
    pub const fn is_loan_product(self) -> bool {
        matches!(self, Self::Loan)
    }
}

/// Day-count basis for exact fixed-point daily interest accrual.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DayCountConvention {
    Act365Fixed = 1,
    Act360 = 2,
    Act366 = 3,
}

impl DayCountConvention {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Act365Fixed),
            2 => Ok(Self::Act360),
            3 => Ok(Self::Act366),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid DayCountConvention: {v}"),
            )),
        }
    }

    #[inline]
    pub const fn basis_days(self) -> u128 {
        match self {
            Self::Act365Fixed => 365,
            Self::Act360 => 360,
            Self::Act366 => 366,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Act365Fixed => "ACT_365",
            Self::Act360 => "ACT_360",
            Self::Act366 => "ACT_366",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "ACT_365" | "ACT365" | "ACT/365" => Ok(Self::Act365Fixed),
            "ACT_360" | "ACT360" | "ACT/360" => Ok(Self::Act360),
            "ACT_366" | "ACT366" | "ACT/366" => Ok(Self::Act366),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown day_count '{s}'"),
            )),
        }
    }
}

impl std::str::FromStr for ProductCategory {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

impl std::str::FromStr for DayCountConvention {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProductStatus {
    Active = 1,
    Deprecated = 2,
    Closed = 3,
}

impl ProductStatus {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Active),
            2 => Ok(Self::Deprecated),
            3 => Ok(Self::Closed),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid ProductStatus: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Deprecated => "DEPRECATED",
            Self::Closed => "CLOSED",
        }
    }
}

/// Retail banking product definition governing interest, fees, limits, and GL routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    pub id: ProductId,
    pub code: FixedStr<24>,
    pub name: FixedStr<64>,
    pub category: ProductCategory,
    pub ledger_id: LedgerId,
    pub status: ProductStatus,

    /// Nominal annual interest rate in parts-per-million (`52_500` = 5.25% p.a.).
    pub annual_interest_rate_ppm: RatePpm,
    pub day_count: DayCountConvention,
    /// Minimum posted balance required to earn deposit interest.
    pub min_balance_for_interest: Amount,

    /// Fee schedules (all in minor units / basis points).
    pub monthly_maintenance_fee: Amount,
    pub transfer_fee_flat: Amount,
    pub transfer_fee_bps: RateBps,
    pub transfer_fee_min: Amount,
    /// Upper cap on transfer fee (`0` = no upper cap).
    pub transfer_fee_max: Amount,

    /// Default account guardrails inherited when opening an account under this product.
    pub default_overdraft_limit: Amount,
    pub min_balance: Amount,
    /// Per-transaction debit ceiling (`0` = unlimited).
    pub max_single_debit: Amount,

    /// GL account used as contra-leg when posting capitalized interest
    /// (Interest Expense GL for deposits, Interest Income GL for loans).
    pub interest_gl_account_id: AccountId,
    /// GL account credited for product fees (Fee Income GL).
    pub fee_income_gl_account_id: AccountId,

    pub created_at_ns: TimestampNs,
}

impl Product {
    pub fn is_active(&self) -> bool {
        self.status == ProductStatus::Active
    }
}

/// Request payload for defining a new retail banking product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateProductInput {
    pub id: ProductId,
    pub code: FixedStr<24>,
    pub name: FixedStr<64>,
    pub category: ProductCategory,
    pub ledger_id: LedgerId,
    pub annual_interest_rate_ppm: RatePpm,
    pub day_count: DayCountConvention,
    pub min_balance_for_interest: Amount,
    pub monthly_maintenance_fee: Amount,
    pub transfer_fee_flat: Amount,
    pub transfer_fee_bps: RateBps,
    pub transfer_fee_min: Amount,
    pub transfer_fee_max: Amount,
    pub default_overdraft_limit: Amount,
    pub min_balance: Amount,
    pub max_single_debit: Amount,
    pub interest_gl_account_id: AccountId,
    pub fee_income_gl_account_id: AccountId,
}

/// Maximum permitted annual interest rate in parts-per-million (`1_000_000` = 100.00% APR).
pub const MAX_ANNUAL_INTEREST_RATE_PPM: u32 = 1_000_000;

impl CreateProductInput {
    pub fn validate(&self) -> BankResult<()> {
        if self.id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "product id must be non-zero",
            ));
        }
        if self.code.is_empty() || self.name.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "product code and name must not be empty",
            ));
        }
        if self.annual_interest_rate_ppm > MAX_ANNUAL_INTEREST_RATE_PPM {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "annual_interest_rate_ppm {} exceeds MAX_ANNUAL_INTEREST_RATE_PPM ({MAX_ANNUAL_INTEREST_RATE_PPM})",
                    self.annual_interest_rate_ppm
                ),
            ));
        }
        if self.default_overdraft_limit > crate::types::MAX_SAFE_ACCOUNT_BALANCE
            || self.min_balance > crate::types::MAX_SAFE_ACCOUNT_BALANCE
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "product default_overdraft_limit / min_balance exceeds MAX_SAFE_ACCOUNT_BALANCE",
            ));
        }
        if self.annual_interest_rate_ppm > 0 {
            if self.category == ProductCategory::InternalGl {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "InternalGl products cannot bear interest",
                ));
            }
            if self.interest_gl_account_id == 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "interest-bearing products require a non-zero interest_gl_account_id",
                ));
            }
        }
        if (self.monthly_maintenance_fee > 0
            || self.transfer_fee_flat > 0
            || self.transfer_fee_bps > 0
            || self.transfer_fee_min > 0
            || self.transfer_fee_max > 0)
            && self.fee_income_gl_account_id == 0
        {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "fee-bearing products require a non-zero fee_income_gl_account_id",
            ));
        }
        if self.transfer_fee_max > 0 && self.transfer_fee_min > self.transfer_fee_max {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer_fee_min cannot exceed transfer_fee_max",
            ));
        }
        if self.transfer_fee_bps > 10_000 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "transfer_fee_bps cannot exceed 10000 (100%)",
            ));
        }
        Ok(())
    }

    pub fn matches_existing(&self, existing: &Product) -> bool {
        self.id == existing.id
            && self.code == existing.code
            && self.name == existing.name
            && self.category == existing.category
            && self.ledger_id == existing.ledger_id
            && self.annual_interest_rate_ppm == existing.annual_interest_rate_ppm
            && self.day_count == existing.day_count
            && self.min_balance_for_interest == existing.min_balance_for_interest
            && self.monthly_maintenance_fee == existing.monthly_maintenance_fee
            && self.transfer_fee_flat == existing.transfer_fee_flat
            && self.transfer_fee_bps == existing.transfer_fee_bps
            && self.transfer_fee_min == existing.transfer_fee_min
            && self.transfer_fee_max == existing.transfer_fee_max
            && self.default_overdraft_limit == existing.default_overdraft_limit
            && self.min_balance == existing.min_balance
            && self.max_single_debit == existing.max_single_debit
            && self.interest_gl_account_id == existing.interest_gl_account_id
            && self.fee_income_gl_account_id == existing.fee_income_gl_account_id
    }
}
