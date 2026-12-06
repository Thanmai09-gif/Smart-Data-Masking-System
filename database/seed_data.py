import os
import random
import string
import time
from datetime import datetime, timedelta
from faker import Faker
from sqlalchemy import create_engine, text
from dotenv import load_dotenv

load_dotenv()

# Initialize Indian locale Faker with a fixed seed so synthetic data is reproducible
fake = Faker("en_IN")
Faker.seed(42)
random.seed(42)

# Configuration counts
NUM_BRANCHES = 15
NUM_EMPLOYEES = 60
NUM_CUSTOMERS = 5000
NUM_ACCOUNTS = 7500
NUM_CARDS = 6000
NUM_TRANSACTIONS = 100000
NUM_BENEFICIARIES = 8000
NUM_TICKETS = 2500


def generate_luhn_card_number(prefix="4532"):
    """Generates a 16-digit card number that passes the Luhn checksum algorithm."""
    digits = [int(d) for d in prefix]
    while len(digits) < 15:
        digits.append(random.randint(0, 9))

    # Calculate Luhn check digit
    checksum = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit

    check_digit = (10 - (checksum % 10)) % 10
    digits.append(check_digit)
    return "".join(map(str, digits))


def generate_pan(index):
    """Generates a unique synthetic PAN-like identifier (e.g., ABCDE1234F)."""
    letters1 = "".join(random.choices(string.ascii_uppercase, k=3))
    holder_type = random.choice(["P", "C", "H"])
    surname_initial = random.choice(string.ascii_uppercase)
    digits = f"{(index % 9000) + 1000:04d}"
    last_char = random.choice(string.ascii_uppercase)
    return f"{letters1}{holder_type}{surname_initial}{digits}{last_char}"


def generate_aadhaar(index):
    """Generates a unique 12-digit synthetic Aadhaar-like number (never starts with 0 or 1)."""
    first_digit = random.choice(["2", "3", "4", "5", "6", "7", "8", "9"])
    return f"{first_digit}{index:011d}"


def get_engine(target_db="sqlite"):
    if target_db == "postgresql":
        url = os.getenv("POSTGRES_ADMIN_URL")
        if not url:
            raise ValueError("POSTGRES_ADMIN_URL not set in .env")
        return create_engine(url)
    else:
        db_path = os.getenv("SQLITE_DB_PATH", "data/banking_demo.db")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        return create_engine(f"sqlite:///{db_path}")


def execute_schema(engine, schema_path="database/schema.sql"):
    print("[*] Applying database schema...")
    with open(schema_path, "r") as f:
        sql_script = f.read()

    # Split statements cleanly for SQLAlchemy execution
    statements = [stmt.strip() for stmt in sql_script.split(";") if stmt.strip()]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))
    print("[+] Schema created successfully.")


def seed_database(target_db="sqlite"):
    start_time = time.time()
    engine = get_engine(target_db)
    execute_schema(engine)

    with engine.begin() as conn:
        # 1. Seed Branches
        print(f"[*] Seeding {NUM_BRANCHES} Branches...")
        cities = [
            ("Mumbai", "Maharashtra"), ("Bengaluru", "Karnataka"),
            ("Hyderabad", "Telangana"), ("Delhi", "Delhi"),
            ("Chennai", "Tamil Nadu"), ("Pune", "Maharashtra"),
            ("Kolkata", "West Bengal"), ("Ahmedabad", "Gujarat")
        ]
        branches = []
        for i in range(1, NUM_BRANCHES + 1):
            city, state = random.choice(cities)
            branches.append({
                "branch_id": i,
                "branch_code": f"BR{i:04d}",
                "branch_name": f"{city} Central Branch {i}",
                "ifsc_code": f"SBIN000{i:04d}",
                "city": city,
                "state": state
            })
        conn.execute(text("""
            INSERT INTO branches (branch_id, branch_code, branch_name, ifsc_code, city, state)
            VALUES (:branch_id, :branch_code, :branch_name, :ifsc_code, :city, :state)
        """), branches)

        # 2. Seed Employees
        print(f"[*] Seeding {NUM_EMPLOYEES} Employees...")
        roles = ["CUSTOMER_SUPPORT", "DATA_ANALYST", "DATABASE_ADMIN"]
        employees = []
        for i in range(1, NUM_EMPLOYEES + 1):
            employees.append({
                "employee_id": i,
                "branch_id": random.randint(1, NUM_BRANCHES),
                "full_name": fake.name(),
                "email": f"emp{i}.{fake.first_name().lower()}@securebank.in",
                "role": roles[i % 3],
                "phone_number": f"+91{random.randint(7000000000, 9999999999)}"
            })
        conn.execute(text("""
            INSERT INTO employees (employee_id, branch_id, full_name, email, role, phone_number)
            VALUES (:employee_id, :branch_id, :full_name, :email, :role, :phone_number)
        """), employees)

        # 3. Seed Customers & 4. KYC
        print(f"[*] Seeding {NUM_CUSTOMERS} Customers and KYC records...")
        customers = []
        kyc_records = []
        for i in range(1, NUM_CUSTOMERS + 1):
            city, _ = random.choice(cities)
            customers.append({
                "customer_id": i,
                "branch_id": random.randint(1, NUM_BRANCHES),
                "full_name": fake.name(),
                "email": f"user{i}_{fake.user_name()}@example.com",
                "phone_number": f"9{random.randint(100000000, 999999999)}",
                "date_of_birth": str(fake.date_of_birth(minimum_age=18, maximum_age=75)),
                "address": fake.address().replace("\n", ", "),
                "city": city,
                "created_at": str(fake.date_time_between(start_date="-5y", end_date="now"))
            })
            kyc_records.append({
                "kyc_id": i,
                "customer_id": i,
                "pan_number": generate_pan(i),
                "aadhaar_number": generate_aadhaar(i),
                "kyc_status": random.choices(["VERIFIED", "PENDING"], weights=[92, 8])[0],
                "verified_date": str(fake.date_between(start_date="-4y", end_date="today"))
            })

        conn.execute(text("""
            INSERT INTO customers (customer_id, branch_id, full_name, email, phone_number, date_of_birth, address, city, created_at)
            VALUES (:customer_id, :branch_id, :full_name, :email, :phone_number, :date_of_birth, :address, :city, :created_at)
        """), customers)

        conn.execute(text("""
            INSERT INTO kyc (kyc_id, customer_id, pan_number, aadhaar_number, kyc_status, verified_date)
            VALUES (:kyc_id, :customer_id, :pan_number, :aadhaar_number, :kyc_status, :verified_date)
        """), kyc_records)

        # 5. Seed Accounts
        print(f"[*] Seeding {NUM_ACCOUNTS} Accounts...")
        accounts = []
        for i in range(1, NUM_ACCOUNTS + 1):
            cust_id = i if i <= NUM_CUSTOMERS else random.randint(1, NUM_CUSTOMERS)
            accounts.append({
                "account_id": i,
                "customer_id": cust_id,
                "account_number": f"3091{i:010d}",
                "account_type": random.choice(["SAVINGS", "CURRENT", "SALARY"]),
                "balance": round(random.uniform(500.0, 2500000.0), 2),
                "currency": "INR",
                "status": random.choices(["ACTIVE", "FROZEN"], weights=[95, 5])[0],
                "opened_date": str(fake.date_between(start_date="-5y", end_date="today"))
            })
        conn.execute(text("""
            INSERT INTO accounts (account_id, customer_id, account_number, account_type, balance, currency, status, opened_date)
            VALUES (:account_id, :customer_id, :account_number, :account_type, :balance, :currency, :status, :opened_date)
        """), accounts)

        # 6. Seed Cards
        print(f"[*] Seeding {NUM_CARDS} Cards...")
        cards = []
        used_cards = set()
        for i in range(1, NUM_CARDS + 1):
            prefix = random.choice(["4111", "4532", "5105", "5500"])
            card_num = generate_luhn_card_number(prefix)
            while card_num in used_cards:
                card_num = generate_luhn_card_number(prefix)
            used_cards.add(card_num)

            cards.append({
                "card_id": i,
                "account_id": random.randint(1, NUM_ACCOUNTS),
                "card_number": card_num,
                "card_type": random.choice(["DEBIT", "CREDIT"]),
                "expiry_date": f"{random.randint(1, 12):02d}/{random.randint(2026, 2031)}",
                "cvv": f"{random.randint(100, 999)}",
                "credit_limit": round(random.choice([50000, 100000, 250000, 500000]), 2)
            })
        conn.execute(text("""
            INSERT INTO cards (card_id, account_id, card_number, card_type, expiry_date, cvv, credit_limit)
            VALUES (:card_id, :account_id, :card_number, :card_type, :expiry_date, :cvv, :credit_limit)
        """), cards)

        # 7. Seed 100,000 Transactions in chunks of 10,000 for speed
        print(f"[*] Seeding {NUM_TRANSACTIONS:,} Transactions (in batches)...")
        merchants = [
            "Amazon India", "Flipkart", "Swiggy", "Zomato", "IRCTC",
            "Uber India", "Reliance Digital", "Apollo Pharmacy", "DMart",
            "MakeMyTrip", "Paytm Wallet", "BookMyShow", "BigBasket"
        ]
        tx_types = ["UPI", "DEBIT", "CREDIT", "NEFT", "IMPS"]
        base_date = datetime(2025, 1, 1)

        batch_size = 10000
        for batch_start in range(1, NUM_TRANSACTIONS + 1, batch_size):
            batch = []
            for i in range(batch_start, min(batch_start + batch_size, NUM_TRANSACTIONS + 1)):
                tx_time = base_date + timedelta(minutes=random.randint(0, 600000))
                batch.append({
                    "transaction_id": i,
                    "account_id": random.randint(1, NUM_ACCOUNTS),
                    "transaction_ref": f"TXN{i:09d}{random.randint(10, 99)}",
                    "transaction_type": random.choice(tx_types),
                    "amount": round(random.uniform(10.0, 95000.0), 2),
                    "merchant_name": random.choice(merchants),
                    "transaction_date": tx_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "status": random.choices(["SUCCESS", "FAILED", "PENDING"], weights=[93, 5, 2])[0]
                })
            conn.execute(text("""
                INSERT INTO transactions (transaction_id, account_id, transaction_ref, transaction_type, amount, merchant_name, transaction_date, status)
                VALUES (:transaction_id, :account_id, :transaction_ref, :transaction_type, :amount, :merchant_name, :transaction_date, :status)
            """), batch)
            print(f"    -> Inserted {min(batch_start + batch_size - 1, NUM_TRANSACTIONS):,} / {NUM_TRANSACTIONS:,} transactions")

        # 8. Seed Beneficiaries
        print(f"[*] Seeding {NUM_BENEFICIARIES} Beneficiaries...")
        banks = ["HDFC Bank", "ICICI Bank", "State Bank of India", "Axis Bank", "Kotak Mahindra Bank"]
        beneficiaries = []
        for i in range(1, NUM_BENEFICIARIES + 1):
            beneficiaries.append({
                "beneficiary_id": i,
                "customer_id": random.randint(1, NUM_CUSTOMERS),
                "beneficiary_name": fake.name(),
                "beneficiary_account": f"5010{random.randint(1000000000, 9999999999)}",
                "ifsc_code": f"HDFC000{random.randint(1000, 9999)}",
                "bank_name": random.choice(banks)
            })
        conn.execute(text("""
            INSERT INTO beneficiaries (beneficiary_id, customer_id, beneficiary_name, beneficiary_account, ifsc_code, bank_name)
            VALUES (:beneficiary_id, :customer_id, :beneficiary_name, :beneficiary_account, :ifsc_code, :bank_name)
        """), beneficiaries)

        # 9. Seed Support Tickets
        print(f"[*] Seeding {NUM_TICKETS} Support Tickets...")
        categories = ["Card Blocked", "UPI Failure", "KYC Update", "Unauthorized Debit", "Statement Request"]
        tickets = []
        for i in range(1, NUM_TICKETS + 1):
            tickets.append({
                "ticket_id": i,
                "customer_id": random.randint(1, NUM_CUSTOMERS),
                "assigned_employee_id": random.randint(1, NUM_EMPLOYEES),
                "issue_category": random.choice(categories),
                "description": f"Customer requested assistance regarding {random.choice(categories).lower()}.",
                "status": random.choice(["OPEN", "IN_PROGRESS", "RESOLVED"]),
                "created_at": str(fake.date_time_between(start_date="-1y", end_date="now"))
            })
        conn.execute(text("""
            INSERT INTO support_tickets (ticket_id, customer_id, assigned_employee_id, issue_category, description, status, created_at)
            VALUES (:ticket_id, :customer_id, :assigned_employee_id, :issue_category, :description, :status, :created_at)
        """), tickets)

    elapsed = round(time.time() - start_time, 2)
    print(f"\n[SUCCESS] Database seeded completely in {elapsed} seconds!")


if __name__ == "__main__":
    import sys
    backend_choice = sys.argv[1] if len(sys.argv) > 1 else "sqlite"
    seed_database(backend_choice)
