//! Customer Information File (CIF) domain model.

use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{Amount, CustomerId, FixedStr, TimestampNs};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustomerType {
    Individual = 1,
    Corporate = 2,
    InternalBank = 3,
}

impl CustomerType {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Individual),
            2 => Ok(Self::Corporate),
            3 => Ok(Self::InternalBank),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid CustomerType: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Individual => "INDIVIDUAL",
            Self::Corporate => "CORPORATE",
            Self::InternalBank => "INTERNAL_BANK",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "INDIVIDUAL" => Ok(Self::Individual),
            "CORPORATE" => Ok(Self::Corporate),
            "INTERNAL_BANK" | "INTERNAL" => Ok(Self::InternalBank),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown customer_type '{s}'"),
            )),
        }
    }
}

impl std::str::FromStr for CustomerType {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KycTier {
    Unverified = 0,
    Basic = 1,
    Full = 2,
    Enhanced = 3,
}

impl KycTier {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            0 => Ok(Self::Unverified),
            1 => Ok(Self::Basic),
            2 => Ok(Self::Full),
            3 => Ok(Self::Enhanced),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid KycTier: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "UNVERIFIED",
            Self::Basic => "BASIC",
            Self::Full => "FULL",
            Self::Enhanced => "ENHANCED",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "UNVERIFIED" => Ok(Self::Unverified),
            "BASIC" => Ok(Self::Basic),
            "FULL" => Ok(Self::Full),
            "ENHANCED" => Ok(Self::Enhanced),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown kyc_tier '{s}'"),
            )),
        }
    }
}

impl std::str::FromStr for KycTier {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustomerStatus {
    Active = 1,
    Frozen = 2,
    Closed = 3,
}

impl CustomerStatus {
    pub fn from_u8(v: u8) -> BankResult<Self> {
        match v {
            1 => Ok(Self::Active),
            2 => Ok(Self::Frozen),
            3 => Ok(Self::Closed),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid CustomerStatus: {v}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Frozen => "FROZEN",
            Self::Closed => "CLOSED",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> BankResult<Self> {
        match s.to_ascii_uppercase().as_str() {
            "ACTIVE" => Ok(Self::Active),
            "FROZEN" => Ok(Self::Frozen),
            "CLOSED" => Ok(Self::Closed),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("unknown customer status '{s}'"),
            )),
        }
    }
}

impl std::str::FromStr for CustomerStatus {
    type Err = crate::error::BankError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

/// Customer Information File (CIF) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Customer {
    pub id: CustomerId,
    pub customer_type: CustomerType,
    pub kyc_tier: KycTier,
    pub status: CustomerStatus,
    pub name: FixedStr<96>,
    pub external_ref: FixedStr<48>,
    /// Optional per-account daily debit limit enforced for customer-owned accounts (0 = unlimited).
    pub daily_debit_limit: Amount,
    pub created_at_ns: TimestampNs,
    pub updated_at_ns: TimestampNs,
}

impl Customer {
    pub fn is_active(&self) -> bool {
        self.status == CustomerStatus::Active
    }
}

/// Request payload for onboarding a new CIF customer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCustomerInput {
    pub id: CustomerId,
    pub customer_type: CustomerType,
    pub kyc_tier: KycTier,
    pub name: FixedStr<96>,
    pub external_ref: FixedStr<48>,
    pub daily_debit_limit: Amount,
}

impl CreateCustomerInput {
    pub fn validate(&self) -> BankResult<()> {
        if self.id == 0 {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "customer id must be non-zero",
            ));
        }
        if self.name.is_empty() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "customer name must not be empty",
            ));
        }
        Ok(())
    }

    pub fn matches_existing(&self, existing: &Customer) -> bool {
        self.id == existing.id
            && self.customer_type == existing.customer_type
            && self.kyc_tier == existing.kyc_tier
            && self.name == existing.name
            && self.external_ref == existing.external_ref
            && self.daily_debit_limit == existing.daily_debit_limit
    }
}
