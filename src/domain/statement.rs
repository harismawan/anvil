//! Account Statement generation with chronological running balances and
//! SHA-256 cryptographic tamper-evident statement digest.

use crate::domain::account::{Account, AccountType};
use crate::domain::transfer::{Transfer, TransferStatus};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::hash::Sha256;
use crate::types::{
    AccountId, Amount, Currency, FixedStr, LedgerId, Lsn, SignedAmount, TimestampNs, TransferId,
    checked_add_u128,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryDirection {
    Debit,
    Credit,
}

impl EntryDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debit => "DEBIT",
            Self::Credit => "CREDIT",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementEntry {
    pub transfer_id: TransferId,
    pub lsn: Lsn,
    pub timestamp_ns: TimestampNs,
    pub direction: EntryDirection,
    pub counterparty_account_id: AccountId,
    pub amount: Amount,
    pub running_balance: SignedAmount,
    pub code: u16,
    pub memo: FixedStr<64>,
}

/// Verifiable customer/GL account statement over `[from_ts_ns, to_ts_ns]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStatement {
    pub account_id: AccountId,
    pub ledger_id: LedgerId,
    pub currency: Currency,
    pub account_type: AccountType,
    pub from_ts_ns: TimestampNs,
    pub to_ts_ns: TimestampNs,
    pub opening_balance: SignedAmount,
    pub closing_balance: SignedAmount,
    pub total_debits: Amount,
    pub total_credits: Amount,
    pub entries: Vec<StatementEntry>,
    /// Cryptographic SHA-256 digest sealing header + all statement entries.
    pub sha256_digest: [u8; 32],
}

/// Build an auditable [`AccountStatement`] from the ordered list of transfers
/// touching `account`.
pub fn build_account_statement(
    account: &Account,
    currency: Currency,
    account_transfers: &[&Transfer],
    from_ts_ns: TimestampNs,
    to_ts_ns: TimestampNs,
) -> BankResult<AccountStatement> {
    let debit_normal = account.account_type.is_debit_normal();
    let mut running: SignedAmount = 0;
    let mut opening_balance: SignedAmount = 0;
    let mut opening_captured = false;
    let mut total_debits: Amount = 0;
    let mut total_credits: Amount = 0;
    let mut entries = Vec::new();

    // Sort chronologically by `(timestamp_ns, lsn, id)` so non-monotonic wall clocks
    // can never cause out-of-order running balances or prematurely drop entries.
    let mut ordered: Vec<&Transfer> = account_transfers.to_vec();
    ordered.sort_unstable_by_key(|tx| (tx.timestamp_ns, tx.lsn, tx.id));

    for tx in ordered {
        // Statements reflect posted ledger movements (Posted and Reversed transfers;
        // pending holds & void records do not alter posted balance).
        if !matches!(tx.status, TransferStatus::Posted | TransferStatus::Reversed) {
            continue;
        }
        let is_debit = tx.debit_account_id == account.id;
        let is_credit = tx.credit_account_id == account.id;
        if !is_debit && !is_credit {
            continue;
        }

        let amt_i128 = i128::try_from(tx.amount).map_err(|_| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                format!("statement transfer {} amount exceeds i128", tx.id),
            )
        })?;
        let delta = match (debit_normal, is_debit) {
            (true, true) | (false, false) => amt_i128,
            (true, false) | (false, true) => -amt_i128,
        };

        if tx.timestamp_ns < from_ts_ns {
            running = running.checked_add(delta).ok_or_else(|| {
                BankError::new(
                    ErrorCode::ArithmeticOverflow,
                    "statement opening running balance overflow",
                )
            })?;
            continue;
        }
        if !opening_captured {
            opening_balance = running;
            opening_captured = true;
        }
        if tx.timestamp_ns > to_ts_ns {
            continue;
        }

        running = running.checked_add(delta).ok_or_else(|| {
            BankError::new(
                ErrorCode::ArithmeticOverflow,
                "statement running balance overflow",
            )
        })?;
        let (direction, counterparty) = if is_debit {
            total_debits = checked_add_u128(total_debits, tx.amount)?;
            (EntryDirection::Debit, tx.credit_account_id)
        } else {
            total_credits = checked_add_u128(total_credits, tx.amount)?;
            (EntryDirection::Credit, tx.debit_account_id)
        };

        entries.push(StatementEntry {
            transfer_id: tx.id,
            lsn: tx.lsn,
            timestamp_ns: tx.timestamp_ns,
            direction,
            counterparty_account_id: counterparty,
            amount: tx.amount,
            running_balance: running,
            code: tx.code,
            memo: tx.memo,
        });
    }

    if !opening_captured {
        opening_balance = running;
    }
    let closing_balance = running;

    let mut hasher = Sha256::new();
    hasher.update(b"ANVIL_STMT_V1");
    hasher.update(&account.id.to_le_bytes());
    hasher.update(&account.ledger_id.to_le_bytes());
    hasher.update(&currency.code);
    hasher.update(&from_ts_ns.to_le_bytes());
    hasher.update(&to_ts_ns.to_le_bytes());
    hasher.update(&opening_balance.to_le_bytes());
    hasher.update(&closing_balance.to_le_bytes());
    hasher.update(&total_debits.to_le_bytes());
    hasher.update(&total_credits.to_le_bytes());
    hasher.update(&(entries.len() as u64).to_le_bytes());
    for e in &entries {
        hasher.update(&e.transfer_id.to_le_bytes());
        hasher.update(&e.lsn.to_le_bytes());
        hasher.update(&e.timestamp_ns.to_le_bytes());
        hasher.update(&[match e.direction {
            EntryDirection::Debit => 1u8,
            EntryDirection::Credit => 2u8,
        }]);
        hasher.update(&e.counterparty_account_id.to_le_bytes());
        hasher.update(&e.amount.to_le_bytes());
        hasher.update(&e.running_balance.to_le_bytes());
        hasher.update(&e.code.to_le_bytes());
    }
    let sha256_digest = hasher.finalize();

    Ok(AccountStatement {
        account_id: account.id,
        ledger_id: account.ledger_id,
        currency,
        account_type: account.account_type,
        from_ts_ns,
        to_ts_ns,
        opening_balance,
        closing_balance,
        total_debits,
        total_credits,
        entries,
        sha256_digest,
    })
}
