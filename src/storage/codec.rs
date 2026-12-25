//! Deterministic little-endian binary codec with strict bounds checking.
//!
//! Zero external serialization crates; every decode operation validates bounds
//! and enum discriminants so corrupt bytes never panic.

use crate::domain::account::{Account, AccountBalances, AccountFlags, AccountType};
use crate::domain::customer::{Customer, CustomerStatus, CustomerType, KycTier};
use crate::domain::product::{DayCountConvention, Product, ProductCategory, ProductStatus};
use crate::domain::transfer::{Transfer, TransferFlags, TransferStatus};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::{Currency, FixedStr};

/// Reusable zero-overhead little-endian binary encoder.
#[derive(Debug, Default)]
pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i128(&mut self, v: i128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    pub fn write_len_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    pub fn write_fixed_str<const N: usize>(&mut self, s: &FixedStr<N>) {
        let b = s.as_bytes();
        self.write_u8(b.len() as u8);
        self.write_bytes(b);
    }

    #[inline]
    pub fn write_currency(&mut self, c: &Currency) {
        self.write_bytes(&c.code);
        self.write_u16(c.numeric);
        self.write_u8(c.decimals);
    }

    pub fn write_customer(&mut self, c: &Customer) {
        self.write_u128(c.id);
        self.write_u8(c.customer_type as u8);
        self.write_u8(c.kyc_tier as u8);
        self.write_u8(c.status as u8);
        self.write_fixed_str(&c.name);
        self.write_fixed_str(&c.external_ref);
        self.write_u128(c.daily_debit_limit);
        self.write_u64(c.created_at_ns);
        self.write_u64(c.updated_at_ns);
    }

    pub fn write_product(&mut self, p: &Product) {
        self.write_u32(p.id);
        self.write_fixed_str(&p.code);
        self.write_fixed_str(&p.name);
        self.write_u8(p.category as u8);
        self.write_u32(p.ledger_id);
        self.write_u8(p.status as u8);
        self.write_u32(p.annual_interest_rate_ppm);
        self.write_u8(p.day_count as u8);
        self.write_u128(p.min_balance_for_interest);
        self.write_u128(p.monthly_maintenance_fee);
        self.write_u128(p.transfer_fee_flat);
        self.write_u32(p.transfer_fee_bps);
        self.write_u128(p.transfer_fee_min);
        self.write_u128(p.transfer_fee_max);
        self.write_u128(p.default_overdraft_limit);
        self.write_u128(p.min_balance);
        self.write_u128(p.max_single_debit);
        self.write_u128(p.interest_gl_account_id);
        self.write_u128(p.fee_income_gl_account_id);
        self.write_u64(p.created_at_ns);
    }

    pub fn write_account(&mut self, a: &Account) {
        self.write_u128(a.id);
        self.write_u128(a.customer_id);
        self.write_u32(a.ledger_id);
        self.write_u32(a.product_id);
        self.write_u8(a.account_type as u8);
        self.write_u32(a.flags.bits());
        self.write_u128(a.balances.debits_posted);
        self.write_u128(a.balances.credits_posted);
        self.write_u128(a.balances.debits_pending);
        self.write_u128(a.balances.credits_pending);
        self.write_u128(a.overdraft_limit);
        self.write_u128(a.min_balance);
        self.write_u128(a.max_single_debit);
        self.write_u128(a.accrued_interest_nano);
        self.write_u32(a.last_accrual_day);
        self.write_u32(a.last_fee_day);
        self.write_u32(a.daily_debit_day);
        self.write_u128(a.daily_debit_used);
        self.write_u16(a.code);
        self.write_fixed_str(&a.name);
        self.write_u64(a.created_at_ns);
        self.write_u64(a.updated_at_ns);
    }

    pub fn write_transfer(&mut self, t: &Transfer) {
        self.write_u128(t.id);
        self.write_u128(t.debit_account_id);
        self.write_u128(t.credit_account_id);
        self.write_u32(t.ledger_id);
        self.write_u128(t.requested_amount);
        self.write_u128(t.amount);
        self.write_u128(t.pending_id);
        self.write_u32(t.timeout_secs);
        self.write_u16(t.code);
        self.write_u32(t.flags.bits());
        self.write_u8(t.status as u8);
        self.write_u64(t.lsn);
        self.write_u64(t.timestamp_ns);
        self.write_fixed_str(&t.memo);
    }
}

/// Bounds-checked zero-copy binary reader.
pub struct BinReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Validate that a decoded collection count cannot exceed the remaining
    /// stream bytes given each element's minimum encoded byte size. Prevents
    /// remote/corrupt-file `Vec::with_capacity` OOM aborts.
    #[inline]
    pub fn checked_count(&self, count: usize, min_elem_bytes: usize) -> BankResult<usize> {
        let min_bytes = min_elem_bytes.max(1);
        let max_possible = self.remaining() / min_bytes;
        if count > max_possible {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "decoded count {count} exceeds remaining {} bytes (min {min_bytes} B/elem)",
                    self.remaining()
                ),
            ));
        }
        Ok(count)
    }

    /// Read a `u32` collection count and immediately bound-check it against `remaining()`.
    #[inline]
    pub fn read_u32_count(&mut self, min_elem_bytes: usize) -> BankResult<usize> {
        let c = self.read_u32()? as usize;
        self.checked_count(c, min_elem_bytes)
    }

    #[inline]
    pub fn read_exact(&mut self, n: usize) -> BankResult<&'a [u8]> {
        if self.remaining() < n {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!(
                    "unexpected EOF in binary stream: need {n} bytes, have {}",
                    self.remaining()
                ),
            ));
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    #[inline]
    pub fn read_u8(&mut self) -> BankResult<u8> {
        Ok(self.read_exact(1)?[0])
    }

    #[inline]
    pub fn read_bool(&mut self) -> BankResult<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("invalid bool byte: {v}"),
            )),
        }
    }

    #[inline]
    pub fn read_u16(&mut self) -> BankResult<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_u32(&mut self) -> BankResult<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_u64(&mut self) -> BankResult<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    #[inline]
    pub fn read_u128(&mut self) -> BankResult<u128> {
        let b = self.read_exact(16)?;
        Ok(u128::from_le_bytes(b.try_into().unwrap()))
    }

    #[inline]
    pub fn read_i128(&mut self) -> BankResult<i128> {
        let b = self.read_exact(16)?;
        Ok(i128::from_le_bytes(b.try_into().unwrap()))
    }

    #[inline]
    pub fn read_len_bytes(&mut self) -> BankResult<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_exact(len)
    }

    pub fn read_fixed_str<const N: usize>(&mut self) -> BankResult<FixedStr<N>> {
        let len = self.read_u8()? as usize;
        if len > N {
            return Err(BankError::new(
                ErrorCode::CorruptRecord,
                format!("FixedStr length {len} exceeds capacity {N}"),
            ));
        }
        let bytes = self.read_exact(len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| {
            BankError::new(ErrorCode::CorruptRecord, "invalid UTF-8 in FixedStr")
        })?;
        FixedStr::from_str_checked(s)
    }

    pub fn read_currency(&mut self) -> BankResult<Currency> {
        let code = self.read_exact(3)?;
        let numeric = self.read_u16()?;
        let decimals = self.read_u8()?;
        let code_str = std::str::from_utf8(code).map_err(|_| {
            BankError::new(ErrorCode::CorruptRecord, "invalid currency ASCII bytes")
        })?;
        Currency::new(code_str, numeric, decimals)
    }

    pub fn read_customer(&mut self) -> BankResult<Customer> {
        Ok(Customer {
            id: self.read_u128()?,
            customer_type: CustomerType::from_u8(self.read_u8()?)?,
            kyc_tier: KycTier::from_u8(self.read_u8()?)?,
            status: CustomerStatus::from_u8(self.read_u8()?)?,
            name: self.read_fixed_str::<96>()?,
            external_ref: self.read_fixed_str::<48>()?,
            daily_debit_limit: self.read_u128()?,
            created_at_ns: self.read_u64()?,
            updated_at_ns: self.read_u64()?,
        })
    }

    pub fn read_product(&mut self) -> BankResult<Product> {
        Ok(Product {
            id: self.read_u32()?,
            code: self.read_fixed_str::<24>()?,
            name: self.read_fixed_str::<64>()?,
            category: ProductCategory::from_u8(self.read_u8()?)?,
            ledger_id: self.read_u32()?,
            status: ProductStatus::from_u8(self.read_u8()?)?,
            annual_interest_rate_ppm: self.read_u32()?,
            day_count: DayCountConvention::from_u8(self.read_u8()?)?,
            min_balance_for_interest: self.read_u128()?,
            monthly_maintenance_fee: self.read_u128()?,
            transfer_fee_flat: self.read_u128()?,
            transfer_fee_bps: self.read_u32()?,
            transfer_fee_min: self.read_u128()?,
            transfer_fee_max: self.read_u128()?,
            default_overdraft_limit: self.read_u128()?,
            min_balance: self.read_u128()?,
            max_single_debit: self.read_u128()?,
            interest_gl_account_id: self.read_u128()?,
            fee_income_gl_account_id: self.read_u128()?,
            created_at_ns: self.read_u64()?,
        })
    }

    pub fn read_account(&mut self) -> BankResult<Account> {
        let id = self.read_u128()?;
        let customer_id = self.read_u128()?;
        let ledger_id = self.read_u32()?;
        let product_id = self.read_u32()?;
        let account_type = AccountType::from_u8(self.read_u8()?)?;
        let flags = AccountFlags::from_bits(self.read_u32()?);
        let balances = AccountBalances {
            debits_posted: self.read_u128()?,
            credits_posted: self.read_u128()?,
            debits_pending: self.read_u128()?,
            credits_pending: self.read_u128()?,
        };
        Ok(Account {
            balances,
            id,
            customer_id,
            ledger_id,
            product_id,
            account_type,
            flags,
            overdraft_limit: self.read_u128()?,
            min_balance: self.read_u128()?,
            max_single_debit: self.read_u128()?,
            accrued_interest_nano: self.read_u128()?,
            last_accrual_day: self.read_u32()?,
            last_fee_day: self.read_u32()?,
            daily_debit_day: self.read_u32()?,
            daily_debit_used: self.read_u128()?,
            code: self.read_u16()?,
            name: self.read_fixed_str::<48>()?,
            created_at_ns: self.read_u64()?,
            updated_at_ns: self.read_u64()?,
        })
    }

    pub fn read_transfer(&mut self) -> BankResult<Transfer> {
        Ok(Transfer {
            id: self.read_u128()?,
            debit_account_id: self.read_u128()?,
            credit_account_id: self.read_u128()?,
            ledger_id: self.read_u32()?,
            requested_amount: self.read_u128()?,
            amount: self.read_u128()?,
            pending_id: self.read_u128()?,
            timeout_secs: self.read_u32()?,
            code: self.read_u16()?,
            flags: TransferFlags::from_bits(self.read_u32()?),
            status: TransferStatus::from_u8(self.read_u8()?)?,
            lsn: self.read_u64()?,
            timestamp_ns: self.read_u64()?,
            memo: self.read_fixed_str::<64>()?,
        })
    }
}
