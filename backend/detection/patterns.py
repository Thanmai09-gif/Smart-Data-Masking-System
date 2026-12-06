import re

# Regex patterns for sample row inspection
REGEX_PATTERNS = {
    "PAN": re.compile(r"^[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z]$"),
    "AADHAAR": re.compile(r"^[2-9][0-9]{11}$"),
    "CARD_NUMBER": re.compile(r"^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})$"),
    "EMAIL": re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"),
    "PHONE_IN": re.compile(r"^(?:\+91|91|0)?[6-9][0-9]{9}$"),
    "ACCOUNT_NUMBER": re.compile(r"^[0-9]{10,18}$"),
    "CVV": re.compile(r"^[0-9]{3,4}$"),
    "IFSC": re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$"),
}

# Column name keyword indicators mapped to (Category, Semantic Type, Weight)
COLUMN_NAME_RULES = {
    # PII_HIGH indicators
    "pan": ("PII_HIGH", "PAN", 0.55),
    "aadhaar": ("PII_HIGH", "AADHAAR", 0.55),
    "aadhar": ("PII_HIGH", "AADHAAR", 0.55),
    "card_number": ("PII_HIGH", "CARD_NUMBER", 0.55),
    "cvv": ("PII_HIGH", "CVV", 0.60),
    "email": ("PII_HIGH", "EMAIL", 0.55),
    "phone": ("PII_HIGH", "PHONE_IN", 0.55),
    "mobile": ("PII_HIGH", "PHONE_IN", 0.55),
    "full_name": ("PII_HIGH", "PERSON_NAME", 0.50),
    "beneficiary_name": ("PII_HIGH", "PERSON_NAME", 0.50),
    "address": ("PII_HIGH", "ADDRESS", 0.50),
    "date_of_birth": ("PII_HIGH", "DOB", 0.50),
    "dob": ("PII_HIGH", "DOB", 0.50),

    # FINANCIAL_CONFIDENTIAL indicators
    "account_number": ("FINANCIAL_CONFIDENTIAL", "ACCOUNT_NUMBER", 0.55),
    "beneficiary_account": ("FINANCIAL_CONFIDENTIAL", "ACCOUNT_NUMBER", 0.55),
    "balance": ("FINANCIAL_CONFIDENTIAL", "BALANCE", 0.60),
    "amount": ("FINANCIAL_CONFIDENTIAL", "TRANSACTION_AMOUNT", 0.55),
    "credit_limit": ("FINANCIAL_CONFIDENTIAL", "CREDIT_LIMIT", 0.55),
}

# Columns known to be non-sensitive identifiers or operational metadata
SAFE_COLUMN_NAMES = {
    "branch_id", "branch_code", "branch_name", "ifsc_code", "city", "state",
    "employee_id", "role", "customer_id", "kyc_id", "kyc_status", "verified_date",
    "account_id", "account_type", "currency", "status", "opened_date",
    "card_id", "card_type", "expiry_date", "transaction_id", "transaction_ref",
    "transaction_type", "merchant_name", "transaction_date", "beneficiary_id",
    "bank_name", "ticket_id", "assigned_employee_id", "issue_category",
    "description", "created_at"
}
