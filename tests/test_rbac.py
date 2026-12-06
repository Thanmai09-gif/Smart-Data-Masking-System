from database.seed_data import get_engine
from backend.detection.classifier import PIIDetectionEngine
from backend.security.policies import PolicyManager
from backend.security.rbac import RBACEngine


def test_role_policies():
    engine = get_engine("sqlite")
    catalog = PIIDetectionEngine(engine).load_catalog()
    rbac = RBACEngine(PolicyManager(), catalog)

    # Customer Support sees partial card, denied balance
    assert rbac.get_column_policy("CUSTOMER_SUPPORT", "cards", "card_number")["action"] == "PARTIAL_CARD"
    assert rbac.get_column_policy("CUSTOMER_SUPPORT", "accounts", "balance")["action"] == "DENY"

    # Data Analyst gets HMAC on PII, unmasked transaction amount
    assert rbac.get_column_policy("DATA_ANALYST", "customers", "email")["action"] == "HASH_HMAC"
    assert rbac.get_column_policy("DATA_ANALYST", "transactions", "amount")["action"] == "UNMASKED"

    # Database Admin gets unmasked access
    assert rbac.get_column_policy("DATABASE_ADMIN", "kyc", "pan_number")["action"] == "UNMASKED"
