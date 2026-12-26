//! Full Retail Core Banking lifecycle tests:
//! CIF -> Product Catalog -> Savings & Loan Accounts -> Deposit -> Fee Transfer ->
//! Daily Interest Accrual & Capitalization -> Maintenance Fee Sweep ->
//! Loan Disbursement, Amortization Schedule & Linked Repayment -> Statement -> EOD.

use anvil::{
    AccountFlags, AccountType, CoreBankEngine, CreateAccountInput, CreateCustomerInput,
    CreateProductInput, Currency, CustomerType, DayCountConvention, EngineConfig, EodOptions,
    ErrorCode, FixedStr, KycTier, ProductCategory, TransferFlags, TransferInput, TransferOutcome,
    transfer_code,
};

#[test]
fn test_full_retail_banking_lifecycle() {
    let mut engine = CoreBankEngine::open(EngineConfig::in_memory()).unwrap();
    engine.register_ledger(1, Currency::IDR).unwrap();

    // 1. Setup Bank General Ledger (GL) Chart of Accounts
    for (id, ty, code, name) in [
        (1001u128, AccountType::Asset, 1001u16, "GL Vault Cash"),
        (4001u128, AccountType::Revenue, 4001u16, "GL Fee Income"),
        (
            4002u128,
            AccountType::Revenue,
            4002u16,
            "GL Loan Interest Income",
        ),
        (
            5001u128,
            AccountType::Expense,
            5001u16,
            "GL Deposit Interest Expense",
        ),
    ] {
        engine
            .create_account(CreateAccountInput {
                id,
                customer_id: 0,
                ledger_id: 1,
                product_id: 0,
                account_type: ty,
                flags: AccountFlags::IS_SYSTEM_GL,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
    }

    // 2. Define Retail Products (Savings + Micro Loan)
    engine
        .create_product(CreateProductInput {
            id: 100,
            code: FixedStr::from_str_trunc("SAV-IDR"),
            name: FixedStr::from_str_trunc("Tabungan Anvil"),
            category: ProductCategory::Savings,
            ledger_id: 1,
            annual_interest_rate_ppm: 36_500, // 3.65% p.a. ACT/365 -> exact 0.01% per day!
            day_count: DayCountConvention::Act365Fixed,
            min_balance_for_interest: 100_000,
            monthly_maintenance_fee: 10_000,
            transfer_fee_flat: 2_500,
            transfer_fee_bps: 10, // 0.10%
            transfer_fee_min: 3_000,
            transfer_fee_max: 25_000,
            default_overdraft_limit: 0,
            min_balance: 50_000,
            max_single_debit: 500_000_000,
            interest_gl_account_id: 5001,
            fee_income_gl_account_id: 4001,
        })
        .unwrap();

    engine
        .create_product(CreateProductInput {
            id: 200,
            code: FixedStr::from_str_trunc("LOAN-IDR"),
            name: FixedStr::from_str_trunc("Kredit Mikro Anvil"),
            category: ProductCategory::Loan,
            ledger_id: 1,
            annual_interest_rate_ppm: 120_000, // 12.00% p.a.
            day_count: DayCountConvention::Act360,
            min_balance_for_interest: 0,
            monthly_maintenance_fee: 0,
            transfer_fee_flat: 0,
            transfer_fee_bps: 0,
            transfer_fee_min: 0,
            transfer_fee_max: 0,
            default_overdraft_limit: 0,
            min_balance: 0,
            max_single_debit: 0,
            interest_gl_account_id: 4002,
            fee_income_gl_account_id: 4001,
        })
        .unwrap();

    // 3. Onboard Customers (CIF)
    engine
        .create_customer(CreateCustomerInput {
            id: 10_001,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Budi Santoso"),
            external_ref: FixedStr::from_str_trunc("NIK-001"),
            daily_debit_limit: 1_000_000_000,
        })
        .unwrap();
    engine
        .create_customer(CreateCustomerInput {
            id: 10_002,
            customer_type: CustomerType::Individual,
            kyc_tier: KycTier::Full,
            name: FixedStr::from_str_trunc("Siti Rahma"),
            external_ref: FixedStr::from_str_trunc("NIK-002"),
            daily_debit_limit: 1_000_000_000,
        })
        .unwrap();

    // 4. Open Customer Savings & Loan Accounts
    for (id, cid, name) in [
        (200_001, 10_001, "Budi Savings"),
        (200_002, 10_002, "Siti Savings"),
    ] {
        let acct = engine
            .create_account(CreateAccountInput {
                id,
                customer_id: cid,
                ledger_id: 1,
                product_id: 100,
                account_type: AccountType::Liability,
                flags: AccountFlags::DEBITS_MUST_NOT_EXCEED_CREDITS,
                overdraft_limit: None,
                min_balance: None,
                max_single_debit: None,
                code: 2001,
                name: FixedStr::from_str_trunc(name),
            })
            .unwrap();
        assert_eq!(acct.min_balance, 50_000); // inherited from Savings product
    }

    engine
        .create_account(CreateAccountInput {
            id: 300_001,
            customer_id: 10_001,
            ledger_id: 1,
            product_id: 200,
            account_type: AccountType::Asset,
            flags: AccountFlags::CREDITS_MUST_NOT_EXCEED_DEBITS,
            overdraft_limit: None,
            min_balance: None,
            max_single_debit: None,
            code: 1201,
            name: FixedStr::from_str_trunc("Budi Micro Loan"),
        })
        .unwrap();

    // 5. Cash deposit 20_000_000 into Budi's Savings
    engine
        .submit_transfers(&[TransferInput {
            id: 1,
            debit_account_id: 1001,
            credit_account_id: 200_001,
            ledger_id: 1,
            amount: 20_000_000,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::CASH_DEPOSIT,
            flags: TransferFlags::NONE,
            memo: FixedStr::from_str_trunc("Teller Deposit"),
        }])
        .unwrap();

    // 6. Transfer 10_000_000 from Budi -> Siti WITH automatic product fee
    // Fee = flat 2_500 + 0.10%(10_000) = 12_500 (within [3_000, 25_000])
    let (outcomes, fee) = engine
        .submit_transfer_with_product_fee(
            TransferInput {
                id: 2,
                debit_account_id: 200_001,
                credit_account_id: 200_002,
                ledger_id: 1,
                amount: 10_000_000,
                pending_id: 0,
                timeout_secs: 0,
                code: transfer_code::INTERNAL_TRANSFER,
                flags: TransferFlags::NONE,
                memo: FixedStr::from_str_trunc("Payment to Siti"),
            },
            3,
        )
        .unwrap();
    assert_eq!(fee, 12_500);
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(|o| o.is_ok()));
    assert_eq!(
        engine
            .get_account(200_001)
            .unwrap()
            .posted_balance()
            .unwrap(),
        9_987_500
    );
    assert_eq!(
        engine
            .get_account(200_002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        10_000_000
    );
    assert_eq!(
        engine.get_account(4001).unwrap().posted_balance().unwrap(),
        12_500
    );

    // 7. Daily Interest Accrual over 30 business days + Idempotency check on Day 1
    for day in 20_001..=20_030 {
        let mut opts = EodOptions::standard_daily(day);
        opts.create_snapshot = false;
        let rep = engine.run_eod(opts).unwrap();
        assert!(rep.trial_balance.all_balanced);
        assert_eq!(rep.accrued_accounts_count, 2);
    }
    // Re-running Day 20_030 MUST be idempotent (0 newly accrued accounts!)
    let (re_accrued, _) = engine.accrue_daily_interest(20_030).unwrap();
    assert_eq!(re_accrued, 0);

    // Siti has exact 10_000_000 balance at 3.65% p.a. ACT/365 -> 1_000/day * 30 days = 30_000!
    // Month-end capitalization + maintenance fee sweep (10_000 per account)
    let mut eom = EodOptions::month_end(20_031);
    eom.accrue_interest = false; // already accrued 30 exact days
    eom.create_snapshot = false;
    let eom_rep = engine.run_eod(eom).unwrap();
    assert!(eom_rep.trial_balance.all_balanced);
    assert_eq!(eom_rep.capitalized_transfers_count, 2);
    assert_eq!(eom_rep.maintenance_fees_count, 2);
    assert_eq!(eom_rep.total_maintenance_fees, 20_000);

    // Siti: 10_000_000 + 30_000 (interest) - 10_000 (maint fee) = 10_020_000!
    assert_eq!(
        engine
            .get_account(200_002)
            .unwrap()
            .posted_balance()
            .unwrap(),
        10_020_000
    );
    assert_eq!(
        engine.get_account(200_002).unwrap().accrued_interest_nano,
        0
    );

    // 8. Loan Disbursement (12_000_000) -> Amortization Schedule -> First Installment Repayment
    let sched = engine.loan_schedule(12_000_000, 120_000, 12).unwrap();
    assert_eq!(sched.installments.len(), 12);
    assert_eq!(sched.installments.last().unwrap().closing_principal, 0);

    let disb = engine
        .disburse_loan(
            500,
            300_001,
            200_001,
            12_000_000,
            FixedStr::from_str_trunc("Loan Disbursement"),
        )
        .unwrap();
    assert!(disb.is_ok());
    assert_eq!(
        engine
            .get_account(300_001)
            .unwrap()
            .posted_balance()
            .unwrap(),
        12_000_000
    );

    let first = &sched.installments[0];
    let repay = engine
        .repay_loan(
            501,
            502,
            200_001,
            300_001,
            first.principal_component,
            first.interest_component,
            FixedStr::from_str_trunc("Installment #1"),
        )
        .unwrap();
    assert_eq!(repay.len(), 2);
    assert!(repay.iter().all(|o| o.is_ok()));
    assert_eq!(
        engine
            .get_account(300_001)
            .unwrap()
            .posted_balance()
            .unwrap(),
        first.closing_principal as i128
    );
    assert_eq!(
        engine.get_account(4002).unwrap().posted_balance().unwrap(),
        first.interest_component as i128
    );

    // Attempt to overpay loan principal -> blocked by CREDITS_MUST_NOT_EXCEED_DEBITS!
    let overpay = engine
        .repay_loan(
            503,
            0,
            200_001,
            300_001,
            first.closing_principal + 1,
            0,
            FixedStr::from_str_trunc("Illegal Overpay"),
        )
        .unwrap();
    assert!(matches!(
        overpay[0],
        TransferOutcome::Rejected {
            code: ErrorCode::ExceedsDebits,
            ..
        }
    ));

    // 9. Account Statement verification for Siti (200_002)
    let stmt = engine.get_statement(200_002, 0, u64::MAX).unwrap();
    assert_eq!(stmt.opening_balance, 0);
    assert_eq!(stmt.closing_balance, 10_020_000);
    assert_eq!(stmt.entries.len(), 3); // incoming 10M, interest +30k, maint fee -10k
    assert_eq!(stmt.entries.last().unwrap().running_balance, 10_020_000);
    assert_ne!(stmt.sha256_digest, [0u8; 32]);

    // 10. Full Deep Integrity & GAAP Accounting Equation Check
    let integrity = engine.verify_integrity().unwrap();
    assert!(integrity.ok);
    let tb = &integrity.trial_balance.ledgers[0];
    assert!(tb.is_balanced());
    assert_eq!(
        tb.assets_net + tb.expenses_net,
        tb.liabilities_net + tb.equity_net + tb.revenue_net
    );
}
