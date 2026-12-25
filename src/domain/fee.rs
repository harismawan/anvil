//! Exact fixed-point Fee Calculation & Atomic Linked Fee Transfer composition.

use crate::domain::product::Product;
use crate::domain::transfer::{TransferFlags, TransferInput, transfer_code};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{
    Amount, BPS_SCALE, FixedStr, RoundingMode, TransferId, checked_add_u128, mul_div,
};

/// Calculate exact transfer fee for `amount` under `product` rules:
/// `fee = clamp(transfer_fee_flat + round_half_even(amount * bps / 10_000), min, max)`
pub fn calculate_transfer_fee(amount: Amount, product: &Product) -> BankResult<Amount> {
    if product.transfer_fee_flat == 0
        && product.transfer_fee_bps == 0
        && product.transfer_fee_min == 0
    {
        return Ok(0);
    }
    let pct_fee = if product.transfer_fee_bps > 0 {
        mul_div(
            amount,
            product.transfer_fee_bps as u128,
            BPS_SCALE,
            RoundingMode::HalfEven,
        )?
    } else {
        0
    };
    let mut fee = checked_add_u128(product.transfer_fee_flat, pct_fee)?;
    if fee < product.transfer_fee_min {
        fee = product.transfer_fee_min;
    }
    if product.transfer_fee_max > 0 && fee > product.transfer_fee_max {
        fee = product.transfer_fee_max;
    }
    Ok(fee)
}

/// Compose a customer transfer together with its product fee leg as a single
/// atomic **Linked Transfer Chain**.
///
/// If the computed fee is zero, returns a 1-element vector containing only the
/// principal transfer. If fee > 0, sets `TransferFlags::LINKED` on the principal
/// transfer and appends a fee leg crediting `product.fee_income_gl_account_id`.
pub fn compose_linked_transfer_with_fee(
    mut principal: TransferInput,
    fee_transfer_id: TransferId,
    product: &Product,
) -> BankResult<(Vec<TransferInput>, Amount)> {
    // Reject hold/settlement/reversal/balancing flags: fees must only be charged
    // on deterministic immediate posted transfers (never upfront on unconfirmed
    // PENDING holds or unknown BALANCING amounts).
    if principal.flags.contains(TransferFlags::PENDING)
        || principal.flags.is_two_phase_settlement()
        || principal.flags.contains(TransferFlags::REVERSAL)
        || principal.flags.contains(TransferFlags::BALANCING_DEBIT)
        || principal.flags.contains(TransferFlags::BALANCING_CREDIT)
    {
        return Err(BankError::new(
            ErrorCode::InvalidTransferFlags,
            "product fee composition is only supported for immediate fixed-amount posted transfers",
        ));
    }

    let fee = calculate_transfer_fee(principal.amount, product)?;
    if fee == 0 {
        return Ok((vec![principal], 0));
    }
    if product.fee_income_gl_account_id == 0 {
        return Err(BankError::new(
            ErrorCode::FeeCalculationFailed,
            format!(
                "product {} has non-zero transfer fee {} but fee_income_gl_account_id is 0",
                product.id, fee
            ),
        ));
    }
    if fee_transfer_id == 0 || fee_transfer_id == principal.id {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            "fee_transfer_id must be non-zero and distinct from principal transfer id",
        ));
    }

    principal.flags = principal.flags.union(TransferFlags::LINKED);
    let fee_leg = TransferInput {
        id: fee_transfer_id,
        debit_account_id: principal.debit_account_id,
        credit_account_id: product.fee_income_gl_account_id,
        ledger_id: principal.ledger_id,
        amount: fee,
        pending_id: 0,
        timeout_secs: 0,
        code: transfer_code::FEE,
        flags: TransferFlags::NONE,
        memo: FixedStr::from_str_trunc(&format!("FEE for transfer {}", principal.id)),
    };

    Ok((vec![principal, fee_leg], fee))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::product::{DayCountConvention, ProductCategory, ProductStatus};

    fn sample_product() -> Product {
        Product {
            id: 1,
            code: FixedStr::from_str_trunc("SAV-IDR"),
            name: FixedStr::from_str_trunc("Savings IDR"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            status: ProductStatus::Active,
            annual_interest_rate_ppm: 30_000,
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 0,
            monthly_maintenance_fee: 10_000,
            transfer_fee_flat: 2_500,
            transfer_fee_bps: 10, // 0.10%
            transfer_fee_min: 3_000,
            transfer_fee_max: 25_000,
            default_overdraft_limit: 0,
            min_balance: 50_000,
            max_single_debit: 0,
            interest_gl_account_id: 9001,
            fee_income_gl_account_id: 9002,
            created_at_ns: 0,
        }
    }

    #[test]
    fn test_fee_flat_bps_min_max_clamp() {
        let p = sample_product();
        // Small transfer: 10_000 -> flat 2_500 + 0.10%(10) = 2_510 -> clamped to min 3_000
        assert_eq!(calculate_transfer_fee(10_000, &p).unwrap(), 3_000);
        // Medium transfer: 5_000_000 -> 2_500 + 5_000 = 7_500
        assert_eq!(calculate_transfer_fee(5_000_000, &p).unwrap(), 7_500);
        // Huge transfer: 500_000_000 -> 2_500 + 500_000 = 502_500 -> clamped to max 25_000
        assert_eq!(calculate_transfer_fee(500_000_000, &p).unwrap(), 25_000);
    }
}
