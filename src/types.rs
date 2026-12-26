//! Core banking primitives, identifiers, currency definitions, and exact
//! 256-bit fixed-point integer arithmetic.
//!
//! # Zero-Floating-Point Guarantee
//! Anvil never uses `f32` or `f64` for monetary balances, interest rates, fees,
//! or amortization schedules. All money is represented in integer minor units
//! (`u128` for magnitudes, `i128` for signed net balances), and all rate
//! calculations use exact `U256` intermediate products with Banker's Rounding
//! (Round Half to Even).

use crate::error::{BankError, BankResult, ErrorCode};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Globally unique 128-bit identifier for customers (CIF).
pub type CustomerId = u128;

/// Globally unique 128-bit identifier for accounts (customer or GL).
pub type AccountId = u128;

/// Globally unique 128-bit identifier for transfers / journal legs.
pub type TransferId = u128;

/// Ledger identifier — every ledger is strictly bound to one [`Currency`].
pub type LedgerId = u32;

/// Product identifier in the retail product catalog.
pub type ProductId = u32;

/// Monotonic Log Sequence Number assigned by the core engine.
pub type Lsn = u64;

/// Unix timestamp in nanoseconds since 1970-01-01T00:00:00Z.
pub type TimestampNs = u64;

/// Business day represented as days since Unix epoch (1970-01-01 = 0).
pub type BusinessDay = u32;

/// Monetary amount in currency minor units (e.g. cents for USD, sen for IDR).
pub type Amount = u128;

/// Signed net balance in currency minor units.
pub type SignedAmount = i128;

/// Interest rate in parts-per-million (PPM): `1_000_000` = 100%, `52_500` = 5.25%.
pub type RatePpm = u32;

/// Fee rate in basis points (BPS): `10_000` = 100%, `25` = 0.25%.
pub type RateBps = u32;

/// Fractional sub-unit scale for daily interest accrual: 1 minor unit = 10^9 nano-units.
pub const NANO_SCALE: u128 = 1_000_000_000;

/// Scale denominator for parts-per-million rates.
pub const PPM_SCALE: u128 = 1_000_000;

/// Scale denominator for basis-point rates.
pub const BPS_SCALE: u128 = 10_000;

/// Maximum safe unsigned balance or cumulative posted/pending leg per account
/// (`2^125 - 1`, safely below `i128::MAX` so signed balance differences never
/// overflow `i128` and cannot brick `trial_balance()` or engine recovery).
pub const MAX_SAFE_ACCOUNT_BALANCE: Amount = (i128::MAX as u128) >> 2;

/// Current wall-clock time in nanoseconds since UNIX epoch.
#[inline]
pub fn now_ns() -> TimestampNs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Convert a nanosecond Unix timestamp to its UTC business day index.
#[inline]
pub const fn timestamp_to_business_day(ts_ns: TimestampNs) -> BusinessDay {
    (ts_ns / 86_400_000_000_000) as u32
}

/// ISO-4217 currency descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Currency {
    /// 3-byte uppercase ASCII alpha code (e.g., *b"IDR", *b"USD").
    pub code: [u8; 3],
    /// ISO-4217 numeric code (e.g., 360 for IDR, 840 for USD).
    pub numeric: u16,
    /// Decimal exponent (minor units per major unit = 10^decimals).
    pub decimals: u8,
}

impl Currency {
    pub const IDR: Self = Self {
        code: *b"IDR",
        numeric: 360,
        decimals: 2,
    };
    pub const USD: Self = Self {
        code: *b"USD",
        numeric: 840,
        decimals: 2,
    };
    pub const EUR: Self = Self {
        code: *b"EUR",
        numeric: 978,
        decimals: 2,
    };
    pub const SGD: Self = Self {
        code: *b"SGD",
        numeric: 702,
        decimals: 2,
    };
    pub const JPY: Self = Self {
        code: *b"JPY",
        numeric: 392,
        decimals: 0,
    };
    pub const GBP: Self = Self {
        code: *b"GBP",
        numeric: 826,
        decimals: 2,
    };

    pub fn new(code: &str, numeric: u16, decimals: u8) -> BankResult<Self> {
        let bytes = code.as_bytes();
        if bytes.len() != 3 || !bytes.iter().all(|b| b.is_ascii_uppercase()) {
            return Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("currency code must be 3 uppercase ASCII letters, got '{code}'"),
            ));
        }
        if decimals > 8 {
            return Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("currency decimals must be <= 8, got {decimals}"),
            ));
        }
        Ok(Self {
            code: [bytes[0], bytes[1], bytes[2]],
            numeric,
            decimals,
        })
    }

    pub fn from_code(code: &str) -> BankResult<Self> {
        match code {
            "IDR" => Ok(Self::IDR),
            "USD" => Ok(Self::USD),
            "EUR" => Ok(Self::EUR),
            "SGD" => Ok(Self::SGD),
            "JPY" => Ok(Self::JPY),
            "GBP" => Ok(Self::GBP),
            _ => Err(BankError::new(
                ErrorCode::InvalidCurrency,
                format!("unknown standard currency '{code}'"),
            )),
        }
    }

    #[inline]
    pub fn code_str(&self) -> &str {
        // Safe because constructors enforce ASCII uppercase or codec validates ASCII.
        std::str::from_utf8(&self.code).unwrap_or("???")
    }

    /// Format minor units into human-readable decimal string (e.g. `125050` USD -> `"1250.50"`).
    pub fn format_amount(&self, minor: Amount) -> String {
        if self.decimals == 0 {
            return minor.to_string();
        }
        let scale = 10u128.pow(self.decimals as u32);
        let major = minor / scale;
        let frac = minor % scale;
        format!("{major}.{frac:0width$}", width = self.decimals as usize)
    }

    /// Format signed minor units into human-readable decimal string.
    pub fn format_signed(&self, minor: SignedAmount) -> String {
        if minor < 0 {
            format!("-{}", self.format_amount(minor.unsigned_abs()))
        } else {
            self.format_amount(minor as u128)
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code_str())
    }
}

/// Fixed-length UTF-8 text buffer stored inline with zero heap allocation on hot paths.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FixedStr<const N: usize> {
    len: u8,
    buf: [u8; N],
}

impl<const N: usize> FixedStr<N> {
    pub const fn empty() -> Self {
        Self {
            len: 0,
            buf: [0u8; N],
        }
    }

    pub fn from_str_checked(s: &str) -> BankResult<Self> {
        let bytes = s.as_bytes();
        if bytes.len() > N || bytes.len() > u8::MAX as usize {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("string length {} exceeds maximum {N}", bytes.len()),
            ));
        }
        let mut buf = [0u8; N];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            buf,
        })
    }

    pub fn from_str_trunc(s: &str) -> Self {
        let mut end = s.len().min(N).min(u8::MAX as usize);
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut buf = [0u8; N];
        buf[..end].copy_from_slice(&s.as_bytes()[..end]);
        Self {
            len: end as u8,
            buf,
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        let len = (self.len as usize).min(N);
        std::str::from_utf8(&self.buf[..len]).unwrap_or("")
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        let len = (self.len as usize).min(N);
        &self.buf[..len]
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> fmt::Debug for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl<const N: usize> fmt::Display for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ============================================================================
// Exact 256-bit Unsigned Arithmetic for Overflow-Free Financial Calculations
// ============================================================================

/// Exact 256-bit unsigned integer (`lo` + `hi * 2^128`) used as intermediate
/// precision for `(u128 * u128) / u128` interest, fee, and loan math.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct U256 {
    pub hi: u128,
    pub lo: u128,
}

impl U256 {
    pub const ZERO: Self = Self { hi: 0, lo: 0 };

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self { hi: 0, lo: v }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }

    /// Checked 256-bit unsigned addition.
    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let (hi1, o1) = self.hi.overflowing_add(rhs.hi);
        let (hi, o2) = hi1.overflowing_add(carry as u128);
        if o1 || o2 {
            None
        } else {
            Some(Self { hi, lo })
        }
    }

    /// Checked 256-bit unsigned subtraction (`self - rhs`).
    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        let (hi1, u1) = self.hi.overflowing_sub(rhs.hi);
        let (hi, u2) = hi1.overflowing_sub(borrow as u128);
        if u1 || u2 {
            None
        } else {
            Some(Self { hi, lo })
        }
    }

    /// Exact full-width multiplication of two `u128` values into `U256`.
    #[inline]
    pub const fn mul_u128(a: u128, b: u128) -> Self {
        let a_lo = a as u64 as u128;
        let a_hi = a >> 64;
        let b_lo = b as u64 as u128;
        let b_hi = b >> 64;

        let p0 = a_lo * b_lo;
        let p1 = a_lo * b_hi;
        let p2 = a_hi * b_lo;
        let p3 = a_hi * b_hi;

        let mid = (p0 >> 64) + (p1 as u64 as u128) + (p2 as u64 as u128);
        let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
        Self { hi, lo }
    }

    /// Exact 256-bit by 128-bit unsigned division returning `(quotient: U256, remainder: u128)`.
    ///
    /// Returns `None` if `divisor == 0`.
    pub const fn div_rem_u128(self, divisor: u128) -> Option<(Self, u128)> {
        if divisor == 0 {
            return None;
        }
        if self.hi == 0 {
            return Some((Self::from_u128(self.lo / divisor), self.lo % divisor));
        }

        // Binary long division over 256 bits with 129-bit remainder (`rem_hi` carry bit).
        let mut q_hi: u128 = 0;
        let mut q_lo: u128 = 0;
        let mut rem: u128 = 0;

        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            let bit = if i >= 128 {
                (self.hi >> (i - 128)) & 1
            } else {
                (self.lo >> i) & 1
            };

            let rem_hi = (rem >> 127) != 0;
            rem = (rem << 1) | bit;

            if rem_hi || rem >= divisor {
                rem = rem.wrapping_sub(divisor);
                if i >= 128 {
                    q_hi |= 1u128 << (i - 128);
                } else {
                    q_lo |= 1u128 << i;
                }
            }
        }

        Some((Self { hi: q_hi, lo: q_lo }, rem))
    }
}

/// Exact signed 256-bit integer (sign-magnitude with canonical zero) for
/// overflow-free GAAP trial-balance aggregation across arbitrarily many accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I256 {
    neg: bool,
    mag: U256,
}

impl I256 {
    pub const ZERO: Self = Self {
        neg: false,
        mag: U256::ZERO,
    };

    #[inline]
    pub const fn is_negative(&self) -> bool {
        self.neg && !self.mag.is_zero()
    }

    #[inline]
    pub const fn magnitude(&self) -> U256 {
        self.mag
    }

    #[inline]
    pub const fn from_i128(v: i128) -> Self {
        if v < 0 {
            Self {
                neg: true,
                mag: U256::from_u128(v.unsigned_abs()),
            }
        } else {
            Self {
                neg: false,
                mag: U256::from_u128(v as u128),
            }
        }
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self {
            neg: false,
            mag: U256::from_u128(v),
        }
    }

    #[inline]
    pub const fn neg(self) -> Self {
        if self.mag.is_zero() {
            Self::ZERO
        } else {
            Self {
                neg: !self.neg,
                mag: self.mag,
            }
        }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.mag.is_zero()
    }

    #[inline]
    pub fn checked_add(self, rhs: Self) -> BankResult<Self> {
        if self.neg == rhs.neg {
            let mag = self.mag.checked_add(rhs.mag).ok_or_else(|| {
                BankError::new(ErrorCode::ArithmeticOverflow, "I256 addition overflow")
            })?;
            Ok(if mag.is_zero() {
                Self::ZERO
            } else {
                Self { neg: self.neg, mag }
            })
        } else if self.mag >= rhs.mag {
            let mag = self.mag.checked_sub(rhs.mag).unwrap_or(U256::ZERO);
            Ok(if mag.is_zero() {
                Self::ZERO
            } else {
                Self { neg: self.neg, mag }
            })
        } else {
            let mag = rhs.mag.checked_sub(self.mag).unwrap_or(U256::ZERO);
            Ok(if mag.is_zero() {
                Self::ZERO
            } else {
                Self { neg: rhs.neg, mag }
            })
        }
    }

    #[inline]
    pub fn checked_sub(self, rhs: Self) -> BankResult<Self> {
        self.checked_add(rhs.neg())
    }

    #[inline]
    pub fn checked_add_i128(self, v: i128) -> BankResult<Self> {
        self.checked_add(Self::from_i128(v))
    }

    #[inline]
    pub fn to_i128_checked(self) -> BankResult<i128> {
        if self.mag.hi != 0 {
            return Err(BankError::new(
                ErrorCode::ArithmeticOverflow,
                "I256 value exceeds i128 range",
            ));
        }
        if self.neg {
            if self.mag.lo == (i128::MAX as u128) + 1 {
                Ok(i128::MIN)
            } else {
                let pos = i128::try_from(self.mag.lo).map_err(|_| {
                    BankError::new(
                        ErrorCode::ArithmeticOverflow,
                        "I256 negative value below i128::MIN",
                    )
                })?;
                Ok(-pos)
            }
        } else {
            i128::try_from(self.mag.lo).map_err(|_| {
                BankError::new(
                    ErrorCode::ArithmeticOverflow,
                    "I256 positive value exceeds i128::MAX",
                )
            })
        }
    }

    /// Saturating conversion for display/reporting where exact equality is checked in `I256`.
    #[inline]
    pub fn to_i128_saturating(self) -> i128 {
        self.to_i128_checked()
            .unwrap_or(if self.neg { i128::MIN } else { i128::MAX })
    }
}

/// Rounding mode for exact fixed-point financial division.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundingMode {
    /// Truncate toward zero (floor for unsigned).
    Floor,
    /// Round half to even (Banker's Rounding — IEEE / GAAP standard).
    HalfEven,
    /// Round half away from zero (commercial rounding).
    HalfUp,
    /// Always round up if remainder > 0 (conservative fee/minimum).
    Ceil,
}

/// Compute `(a * b) / d` with exact 256-bit intermediate product and specified rounding.
pub fn mul_div(a: u128, b: u128, d: u128, mode: RoundingMode) -> BankResult<u128> {
    if d == 0 {
        return Err(BankError::new(
            ErrorCode::ArithmeticOverflow,
            "division by zero in fixed-point mul_div",
        ));
    }
    let prod = U256::mul_u128(a, b);
    let (q256, rem) = prod
        .div_rem_u128(d)
        .ok_or_else(|| BankError::new(ErrorCode::ArithmeticOverflow, "division by zero in U256"))?;
    if q256.hi != 0 {
        return Err(BankError::new(
            ErrorCode::ArithmeticOverflow,
            "fixed-point mul_div quotient exceeds u128",
        ));
    }
    let mut q = q256.lo;
    let round_up = if rem == 0 {
        false
    } else {
        match mode {
            RoundingMode::Floor => false,
            RoundingMode::Ceil => true,
            RoundingMode::HalfUp => {
                // rem * 2 >= d  <=>  rem >= d - rem (overflow-free since rem < d)
                rem >= d - rem
            }
            RoundingMode::HalfEven => {
                let diff = d - rem;
                if rem > diff {
                    true
                } else if rem < diff {
                    false
                } else {
                    // Exact tie: round up iff quotient is odd (so result becomes even)
                    (q & 1) == 1
                }
            }
        }
    };

    if round_up {
        q = q.checked_add(1).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "fixed-point rounding overflow",
            )
        })?;
    }
    Ok(q)
}

/// Compute `a + b` returning `ArithmeticOverflow` on overflow.
#[inline]
pub fn checked_add_u128(a: u128, b: u128) -> BankResult<u128> {
    a.checked_add(b).ok_or_else(|| {
        BankError::new(
            ErrorCode::ArithmeticOverflow,
            format!("u128 addition overflow: {a} + {b}"),
        )
    })
}

/// Compute `a - b` returning `ArithmeticOverflow` on underflow.
#[inline]
pub fn checked_sub_u128(a: u128, b: u128) -> BankResult<u128> {
    a.checked_sub(b).ok_or_else(|| {
        BankError::new(
            ErrorCode::ArithmeticOverflow,
            format!("u128 subtraction underflow: {a} - {b}"),
        )
    })
}

/// Compute `a - b` as exact `i128` without overflow.
#[inline]
pub fn signed_diff_u128(a: u128, b: u128) -> BankResult<i128> {
    if a >= b {
        let d = a - b;
        i128::try_from(d).map_err(|_| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "positive signed balance exceeds i128::MAX",
            )
        })
    } else {
        let d = b - a;
        if d == (i128::MAX as u128) + 1 {
            Ok(i128::MIN)
        } else {
            let pos = i128::try_from(d).map_err(|_| {
                BankError::new(
                    ErrorCode::ArithmeticOverflow,
                    "negative signed balance below i128::MIN",
                )
            })?;
            Ok(-pos)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_u256_mul_div_exact_and_large() {
        // Large u128 * u128 that would overflow u128 without U256
        let a = 10u128.pow(24);
        let b = 10u128.pow(20);
        let d = 10u128.pow(20);
        assert_eq!(mul_div(a, b, d, RoundingMode::Floor).unwrap(), a);

        // Max u128 * max u128 / max u128 == max u128
        assert_eq!(
            mul_div(u128::MAX, u128::MAX, u128::MAX, RoundingMode::HalfEven).unwrap(),
            u128::MAX
        );
    }

    #[test]
    fn test_bankers_rounding_half_even() {
        // 5 / 2 = 2.5 -> even = 2
        assert_eq!(mul_div(5, 1, 2, RoundingMode::HalfEven).unwrap(), 2);
        // 7 / 2 = 3.5 -> even = 4
        assert_eq!(mul_div(7, 1, 2, RoundingMode::HalfEven).unwrap(), 4);
        // 5 / 2 HalfUp -> 3
        assert_eq!(mul_div(5, 1, 2, RoundingMode::HalfUp).unwrap(), 3);
        // 6 / 4 = 1.5 -> even = 2
        assert_eq!(mul_div(6, 1, 4, RoundingMode::HalfEven).unwrap(), 2);
        // 10 / 4 = 2.5 -> even = 2
        assert_eq!(mul_div(10, 1, 4, RoundingMode::HalfEven).unwrap(), 2);
    }

    #[test]
    fn test_currency_formatting() {
        assert_eq!(Currency::USD.format_amount(125_050), "1250.50");
        assert_eq!(Currency::USD.format_amount(5), "0.05");
        assert_eq!(Currency::JPY.format_amount(1500), "1500");
        assert_eq!(Currency::IDR.format_signed(-100_050), "-1000.50");
    }
}
