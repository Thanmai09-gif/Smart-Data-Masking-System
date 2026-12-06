-- ============================================================================
-- SMART DATA MASKING SYSTEM - FICTIONAL BANKING DATABASE SCHEMA (9 TABLES)
-- Compatible with SQLite and PostgreSQL
-- ============================================================================

DROP TABLE IF EXISTS support_tickets;
DROP TABLE IF EXISTS beneficiaries;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS cards;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS kyc;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS employees;
DROP TABLE IF EXISTS branches;

-- 1. BRANCHES
CREATE TABLE branches (
    branch_id INTEGER PRIMARY KEY,
    branch_code VARCHAR(15) UNIQUE NOT NULL,
    branch_name VARCHAR(100) NOT NULL,
    ifsc_code VARCHAR(15) UNIQUE NOT NULL,
    city VARCHAR(50) NOT NULL,
    state VARCHAR(50) NOT NULL
);

-- 2. EMPLOYEES
CREATE TABLE employees (
    employee_id INTEGER PRIMARY KEY,
    branch_id INTEGER NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    role VARCHAR(30) NOT NULL, -- CUSTOMER_SUPPORT, DATA_ANALYST, DATABASE_ADMIN
    phone_number VARCHAR(20) NOT NULL,
    FOREIGN KEY (branch_id) REFERENCES branches(branch_id)
);

-- 3. CUSTOMERS
CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    branch_id INTEGER NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    phone_number VARCHAR(15) NOT NULL,
    date_of_birth VARCHAR(15) NOT NULL,
    address TEXT NOT NULL,
    city VARCHAR(50) NOT NULL,
    created_at VARCHAR(30) NOT NULL,
    FOREIGN KEY (branch_id) REFERENCES branches(branch_id)
);

-- 4. KYC (Know Your Customer - High Sensitivity PII)
CREATE TABLE kyc (
    kyc_id INTEGER PRIMARY KEY,
    customer_id INTEGER UNIQUE NOT NULL,
    pan_number VARCHAR(10) UNIQUE NOT NULL,       -- Format: ABCDE1234F
    aadhaar_number VARCHAR(12) UNIQUE NOT NULL,   -- 12-digit synthetic ID
    kyc_status VARCHAR(20) NOT NULL,              -- VERIFIED, PENDING
    verified_date VARCHAR(15),
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

-- 5. ACCOUNTS
CREATE TABLE accounts (
    account_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    account_number VARCHAR(20) UNIQUE NOT NULL,
    account_type VARCHAR(20) NOT NULL,            -- SAVINGS, CURRENT, SALARY
    balance NUMERIC(15, 2) NOT NULL,
    currency VARCHAR(5) DEFAULT 'INR',
    status VARCHAR(15) NOT NULL,                  -- ACTIVE, FROZEN
    opened_date VARCHAR(15) NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

-- 6. CARDS
CREATE TABLE cards (
    card_id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL,
    card_number VARCHAR(16) UNIQUE NOT NULL,      -- Luhn-valid 16-digit number
    card_type VARCHAR(20) NOT NULL,               -- DEBIT, CREDIT
    expiry_date VARCHAR(7) NOT NULL,              -- MM/YYYY
    cvv VARCHAR(3) NOT NULL,
    credit_limit NUMERIC(12, 2) NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

-- 7. TRANSACTIONS (~100,000 records)
CREATE TABLE transactions (
    transaction_id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL,
    transaction_ref VARCHAR(36) UNIQUE NOT NULL,
    transaction_type VARCHAR(15) NOT NULL,        -- CREDIT, DEBIT, UPI, NEFT, IMPS
    amount NUMERIC(12, 2) NOT NULL,
    merchant_name VARCHAR(100) NOT NULL,
    transaction_date VARCHAR(30) NOT NULL,
    status VARCHAR(15) NOT NULL,                  -- SUCCESS, FAILED, PENDING
    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

-- 8. BENEFICIARIES
CREATE TABLE beneficiaries (
    beneficiary_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    beneficiary_name VARCHAR(100) NOT NULL,
    beneficiary_account VARCHAR(20) NOT NULL,
    ifsc_code VARCHAR(15) NOT NULL,
    bank_name VARCHAR(80) NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

-- 9. SUPPORT TICKETS
CREATE TABLE support_tickets (
    ticket_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    assigned_employee_id INTEGER NOT NULL,
    issue_category VARCHAR(50) NOT NULL,
    description TEXT NOT NULL,
    status VARCHAR(20) NOT NULL,                  -- OPEN, IN_PROGRESS, RESOLVED
    created_at VARCHAR(30) NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id),
    FOREIGN KEY (assigned_employee_id) REFERENCES employees(employee_id)
);

-- Indexes for fast analytical queries on 100k rows
CREATE INDEX idx_tx_account ON transactions(account_id);
CREATE INDEX idx_tx_date ON transactions(transaction_date);
CREATE INDEX idx_accounts_cust ON accounts(customer_id);
