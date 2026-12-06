import hashlib
from sqlalchemy import text
from backend.database import get_banking_engine, get_audit_engine
from backend.audit.logger import AuditLogger
from backend.audit.integrity import verify_audit_chain


def test_database_immutability():
    """Verifies that executing masked queries never alters underlying database records."""
    engine = get_banking_engine("sqlite", readonly=True)
    with engine.connect() as conn:
        before = conn.execute(text("SELECT * FROM customers ORDER BY customer_id LIMIT 20")).fetchall()
        _ = conn.execute(text("SELECT MASK_PARTIAL_PHONE(phone_number) FROM customers LIMIT 20")).fetchall()
        after = conn.execute(text("SELECT * FROM customers ORDER BY customer_id LIMIT 20")).fetchall()

    h_before = hashlib.sha256(str(before).encode()).hexdigest()
    h_after = hashlib.sha256(str(after).encode()).hexdigest()
    assert h_before == h_after


def test_audit_hash_chain_integrity():
    audit_engine = get_audit_engine()
    logger = AuditLogger(audit_engine)
    logger.log_event("EMP_TEST", "DATA_ANALYST", "SELECT 1", "SELECT 1", [], "SUCCESS")
    status = verify_audit_chain(audit_engine)
    assert status["valid"] is True
