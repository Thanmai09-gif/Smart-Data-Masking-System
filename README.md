# Smart Data Masking System for PII Protection

A role-based dynamic SQL data masking gateway for banking databases built with **Python, FastAPI, SQLGlot, SQLAlchemy, and Streamlit**.

## Key Features
- **9-Table Synthetic Banking Database**: Generates 100,000 realistic Indian banking transactions using `Faker('en_IN')` for both **SQLite** and **PostgreSQL**.
- **Automatic PII & Financial Detection**: Combines column name heuristics, SQL data types, regex matching, sample inspection, and **Luhn checksum** validation.
- **Role-Based Access Control (RBAC)**: YAML-driven policies for `CUSTOMER_SUPPORT`, `DATA_ANALYST`, and `DATABASE_ADMIN`.
- **SQLGlot AST Query Rewriting**: Intercepts `SELECT` queries, expands `SELECT *` safely, blocks `INSERT/UPDATE/DELETE/DROP` and side-channel `WHERE`/`ORDER BY` inference attacks, and injects DB-side masking (`PARTIAL`, `REDACT`, `HMAC-SHA256`).
- **Tamper-Evident Audit Logging**: Cryptographic SHA-256 hash chaining across audit records in an isolated database.
- **6-Page Interactive Streamlit Dashboard**: Real-time SQL playground, side-by-side role comparison, schema explorer, and audit integrity verifier.

## Quickstart (macOS / Linux)

```bash
# 1. Setup virtual environment
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# 2. Seed synthetic database (100,000 transactions)
python database/seed_data.py sqlite

# 3. Run initial PII detection scan
PYTHONPATH=. python backend/detection/classifier.py

# 4. Run automated test suite
PYTHONPATH=. pytest -v

# 5. Start FastAPI Backend (Terminal 1)
uvicorn backend.main:app --reload

# 6. Start Streamlit Dashboard (Terminal 2)
PYTHONPATH=. streamlit run dashboard/app.py
