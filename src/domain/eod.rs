//! End-of-Day (EOD) batch processing & Full Double-Entry Trial Balance verification.

use crate::error::BankResult;
use crate::types::{Amount, BusinessDay, Currency, I256, LedgerId, Lsn, SignedAmount, TimestampNs};

/// Verify `assets + expenses == liabilities + equity + revenue` in exact `I256` arithmetic.
pub(crate) fn gaap_equation_holds(
    assets: I256,
    expenses: I256,
    liabilities: I256,
    equity: I256,
    revenue: I256,
) -> BankResult<bool> {
    let lhs = assets.checked_add(expenses)?;
    let rhs = liabilities.checked_add(equity)?.checked_add(revenue)?;
    Ok(lhs == rhs)
}

/// Verify `assets + expenses == liabilities + equity + revenue` for `i128` net balances.
pub(crate) fn gaap_equation_holds_i128(
    assets: SignedAmount,
    expenses: SignedAmount,
    liabilities: SignedAmount,
    equity: SignedAmount,
    revenue: SignedAmount,
) -> bool {
    gaap_equation_holds(
        I256::from_i128(assets),
        I256::from_i128(expenses),
        I256::from_i128(liabilities),
        I256::from_i128(equity),
        I256::from_i128(revenue),
    )
    .unwrap_or(false)
}

/// Per-ledger (per-currency) Trial Balance proving double-entry zero-sum integrity
/// and the GAAP fundamental accounting equation:
/// `Assets + Expenses == Liabilities + Equity + Revenue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerTrialBalance {
    pub ledger_id: LedgerId,
    pub currency: Currency,
    pub account_count: u64,
    pub total_debits_posted: Amount,
    pub total_credits_posted: Amount,
    pub total_debits_pending: Amount,
    pub total_credits_pending: Amount,
    pub assets_net: SignedAmount,
    pub expenses_net: SignedAmount,
    pub liabilities_net: SignedAmount,
    pub equity_net: SignedAmount,
    pub revenue_net: SignedAmount,
}

impl LedgerTrialBalance {
    /// Returns `true` iff ALL double-entry and GAAP accounting invariants hold:
    /// 1. `total_debits_posted == total_credits_posted`
    /// 2. `total_debits_pending == total_credits_pending`
    /// 3. `assets_net + expenses_net == liabilities_net + equity_net + revenue_net`
    ///    verified in exact signed 256-bit integer arithmetic (`I256`).
    pub fn is_balanced(&self) -> bool {
        self.total_debits_posted == self.total_credits_posted
            && self.total_debits_pending == self.total_credits_pending
            && gaap_equation_holds_i128(
                self.assets_net,
                self.expenses_net,
                self.liabilities_net,
                self.equity_net,
                self.revenue_net,
            )
    }
}

/// Complete multi-currency Trial Balance report across every registered ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialBalanceReport {
    pub as_of_lsn: Lsn,
    pub generated_at_ns: TimestampNs,
    pub ledgers: Vec<LedgerTrialBalance>,
    pub all_balanced: bool,
}

/// Options controlling which optional EOD phases run during `run_eod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EodOptions {
    pub business_day: BusinessDay,
    /// Expire pending holds whose timeout elapsed on or before `as_of_ts_ns`.
    pub expire_pending_holds: bool,
    /// Accrue one day of interest on all eligible active accounts.
    pub accrue_interest: bool,
    /// Capitalize accumulated whole-unit interest into real double-entry transfers.
    pub capitalize_interest: bool,
    /// Sweep monthly maintenance fees for accounts with `monthly_maintenance_fee > 0`.
    pub collect_maintenance_fees: bool,
    /// Emit an atomic verified checkpoint snapshot after Trial Balance passes.
    pub create_snapshot: bool,
    /// Explicit timestamp used for pending expiry checks (`0` = current wall clock).
    pub as_of_ts_ns: TimestampNs,
}

impl EodOptions {
    pub fn standard_daily(business_day: BusinessDay) -> Self {
        Self {
            business_day,
            expire_pending_holds: true,
            accrue_interest: true,
            capitalize_interest: false,
            collect_maintenance_fees: false,
            create_snapshot: true,
            as_of_ts_ns: 0,
        }
    }

    pub fn month_end(business_day: BusinessDay) -> Self {
        Self {
            business_day,
            expire_pending_holds: true,
            accrue_interest: true,
            capitalize_interest: true,
            collect_maintenance_fees: true,
            create_snapshot: true,
            as_of_ts_ns: 0,
        }
    }
}

/// Summary report emitted by an End-of-Day (EOD) batch run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EodReport {
    pub business_day: BusinessDay,
    pub expired_pending_count: u64,
    pub accrued_accounts_count: u64,
    pub total_accrued_nano: u128,
    pub capitalized_transfers_count: u64,
    pub total_capitalized_amount: Amount,
    pub maintenance_fees_count: u64,
    pub total_maintenance_fees: Amount,
    pub trial_balance: TrialBalanceReport,
    pub snapshot_lsn: Option<Lsn>,
}
