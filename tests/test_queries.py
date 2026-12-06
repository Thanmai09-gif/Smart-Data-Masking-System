import pytest
from database.seed_data import get_engine
from backend.detection.classifier import PIIDetectionEngine
from backend.security.policies import PolicyManager
from backend.security.rbac import RBACEngine
from backend.query_engine.rewriter import SQLMaskingRewriter
from backend.query_engine.validator import QuerySecurityError
from backend.query_engine.parser import QueryParseError


def _get_rewriter():
    engine = get_engine("sqlite")
    catalog = PIIDetectionEngine(engine).load_catalog()
    rbac = RBACEngine(PolicyManager(), catalog)
    return SQLMaskingRewriter(rbac)


def test_select_rewriting():
    rewriter = _get_rewriter()
    sql = "SELECT customer_id, full_name, phone_number FROM customers LIMIT 5"
    rewritten, masks = rewriter.rewrite(sql, role="CUSTOMER_SUPPORT")
    assert "MASK_PARTIAL_PHONE" in rewritten
    assert len(masks) == 1


def test_block_write_queries():
    rewriter = _get_rewriter()
    for bad_sql in [
        "DELETE FROM customers WHERE customer_id = 1",
        "UPDATE accounts SET balance = 999999",
        "DROP TABLE transactions",
        "SELECT * FROM customers; DROP TABLE customers;"
    ]:
        with pytest.raises((QuerySecurityError, QueryParseError)):
            rewriter.rewrite(bad_sql, role="DATABASE_ADMIN")


def test_block_where_inference_on_masked_column():
    rewriter = _get_rewriter()
    with pytest.raises(QuerySecurityError):
        rewriter.rewrite(
            "SELECT customer_id FROM customers WHERE phone_number = '9876543210'",
            role="CUSTOMER_SUPPORT"
        )
