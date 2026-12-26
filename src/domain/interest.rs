//! Exact fixed-point Interest Accrual, Capitalization, and Loan Amortization engine.
//!
//! Uses 256-bit intermediate arithmetic (`mul_div`) and Banker's Rounding
//! (Round Half to Even) with nano-unit (`10^-9` minor unit) accrual tracking so
//! daily interest accrual never loses fractional minor units across 365-day cycles.

use crate::domain::product::DayCountConvention;
use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{
    Amount, NANO_SCALE, PPM_SCALE, RatePpm, RoundingMode, checked_add_u128, mul_div,
};

/// Compute one day's interest accrual in nano-minor-units (`10^-9` minor units).
///
/// Exact formula:
/// `daily_nano = round_half_even((balance * annual_rate_ppm * 10^9) / (10^6 * basis_days))`
///             = `round_half_even((balance * annual_rate_ppm * 1000) / basis_days)`
pub fn calculate_daily_interest_nano(
    eligible_balance: Amount,
    annual_rate_ppm: RatePpm,
    day_count: DayCountConvention,
) -> BankResult<u128> {
    if eligible_balance == 0 || annual_rate_ppm == 0 {
        return Ok(0);
    }
    let scaled_rate = (annual_rate_ppm as u128)
        .checked_mul(NANO_SCALE / PPM_SCALE)
        .ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "interest rate scaling overflow",
            )
        })?;
    mul_div(
        eligible_balance,
        scaled_rate,
        day_count.basis_days(),
        RoundingMode::HalfEven,
    )
}

/// Extract whole payable minor units from a nano-unit accumulator, returning
/// `(whole_minor_units, remaining_nano_units)`.
#[inline]
pub const fn extract_whole_minor_units(accrued_nano: u128) -> (Amount, u128) {
    (accrued_nano / NANO_SCALE, accrued_nano % NANO_SCALE)
}

/// Single installment row in a fixed-point declining-balance loan amortization schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmortizationInstallment {
    pub installment_no: u32,
    pub opening_principal: Amount,
    pub payment_amount: Amount,
    pub principal_component: Amount,
    pub interest_component: Amount,
    pub closing_principal: Amount,
}

/// Full deterministic loan amortization schedule (zero floating point).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoanAmortizationSchedule {
    pub principal: Amount,
    pub annual_rate_ppm: RatePpm,
    pub term_months: u32,
    pub total_payment: Amount,
    pub total_interest: Amount,
    pub installments: Vec<AmortizationInstallment>,
}

/// Generate a fixed-point declining-balance monthly annuity schedule.
///
/// Finds the exact minimal integer monthly installment via monotonic binary search
/// so the final principal reaches exactly `0` with zero floating-point drift.
pub fn generate_loan_schedule(
    principal: Amount,
    annual_rate_ppm: RatePpm,
    term_months: u32,
) -> BankResult<LoanAmortizationSchedule> {
    if principal == 0 || term_months == 0 || term_months > 600 {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            "loan principal must be > 0 and term_months in 1..=600",
        ));
    }

    // Monthly rate denominator = 12 * 1_000_000
    let monthly_denom = PPM_SCALE * 12;

    let monthly_pmt = if annual_rate_ppm == 0 {
        principal.div_ceil(term_months as u128)
    } else {
        // Binary search for minimal integer monthly payment `pmt` that fully amortizes
        // `principal` within `term_months`.
        let mut lo = (principal / (term_months as u128)).max(1);
        let max_monthly_interest = mul_div(
            principal,
            annual_rate_ppm as u128,
            monthly_denom,
            RoundingMode::Ceil,
        )?;
        let mut hi = checked_add_u128(principal, max_monthly_interest)?;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if amortizes_within(principal, annual_rate_ppm, term_months, mid)? {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    };

    let mut installments = Vec::with_capacity(term_months as usize);
    let mut remaining = principal;
    let mut total_payment: Amount = 0;
    let mut total_interest: Amount = 0;

    for n in 1..=term_months {
        let interest = if annual_rate_ppm == 0 {
            0
        } else {
            mul_div(
                remaining,
                annual_rate_ppm as u128,
                monthly_denom,
                RoundingMode::HalfEven,
            )?
        };

        let (principal_paid, payment) = if n == term_months {
            // Final installment settles exact remaining principal + final period interest.
            let pmt = checked_add_u128(remaining, interest)?;
            (remaining, pmt)
        } else {
            let pmt = monthly_pmt.max(interest);
            let prin = pmt.saturating_sub(interest).min(remaining);
            let actual_pmt = checked_add_u128(prin, interest)?;
            (prin, actual_pmt)
        };

        let closing = remaining - principal_paid;
        installments.push(AmortizationInstallment {
            installment_no: n,
            opening_principal: remaining,
            payment_amount: payment,
            principal_component: principal_paid,
            interest_component: interest,
            closing_principal: closing,
        });

        remaining = closing;
        total_payment = checked_add_u128(total_payment, payment)?;
        total_interest = checked_add_u128(total_interest, interest)?;
    }

    debug_assert_eq!(remaining, 0);

    Ok(LoanAmortizationSchedule {
        principal,
        annual_rate_ppm,
        term_months,
        total_payment,
        total_interest,
        installments,
    })
}

fn amortizes_within(
    principal: Amount,
    annual_rate_ppm: RatePpm,
    term_months: u32,
    candidate_pmt: Amount,
) -> BankResult<bool> {
    let monthly_denom = PPM_SCALE * 12;
    let mut remaining = principal;
    for _ in 0..term_months {
        if remaining == 0 {
            return Ok(true);
        }
        let interest = mul_div(
            remaining,
            annual_rate_ppm as u128,
            monthly_denom,
            RoundingMode::HalfEven,
        )?;
        if candidate_pmt <= interest {
            return Ok(false);
        }
        let prin_paid = candidate_pmt - interest;
        remaining = remaining.saturating_sub(prin_paid);
    }
    Ok(remaining == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_daily_interest_365_days_zero_drift() {
        // $10,000.00 (1_000_000 cents) at 5.00% p.a. (50_000 ppm) ACT/365
        let daily =
            calculate_daily_interest_nano(1_000_000, 50_000, DayCountConvention::Act365Fixed)
                .unwrap();
        let annual_nano = daily * 365;
        let (whole_cents, _rem) = extract_whole_minor_units(annual_nano);
        // Exact annual interest = $500.00 = 50_000 cents!
        assert_eq!(whole_cents, 50_000);
    }

    #[test]
    fn test_loan_amortization_exact_principal_zero() {
        // Rp 12,000,000.00 (1_200_000_000 minor units) at 12.00% p.a. (120_000 ppm) over 12 months
        let sched = generate_loan_schedule(1_200_000_000, 120_000, 12).unwrap();
        assert_eq!(sched.installments.len(), 12);
        assert_eq!(sched.installments.last().unwrap().closing_principal, 0);
        let sum_principal: u128 = sched
            .installments
            .iter()
            .map(|i| i.principal_component)
            .sum();
        let sum_interest: u128 = sched
            .installments
            .iter()
            .map(|i| i.interest_component)
            .sum();
        assert_eq!(sum_principal, 1_200_000_000);
        assert_eq!(sum_interest, sched.total_interest);
        assert_eq!(sum_principal + sum_interest, sched.total_payment);
    }
}
