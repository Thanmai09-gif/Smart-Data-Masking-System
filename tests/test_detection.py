from database.seed_data import get_engine
from backend.detection.classifier import PIIDetectionEngine
from backend.detection.validators import luhn_check, validate_pan, validate_aadhaar_format


def test_luhn_validator():
    assert luhn_check("4532015112830366") is True
    assert luhn_check("4532015112830367") is False


def test_pan_and_id_validators():
    assert validate_pan("ABCDE1234F") is True
    assert validate_pan("12345ABCDE") is False
    assert validate_aadhaar_format("234567890123") is True
    assert validate_aadhaar_format("012345678901") is False


def test_detection_precision_recall():
    engine = get_engine("sqlite")
    detector = PIIDetectionEngine(engine)
    catalog = detector.scan_database(preserve_overrides=False)

    detected_map = {(c["table_name"], c["column_name"]): c["category"] for c in catalog}

    # Ground truth sensitive columns
    expected_pii_high = {
        ("customers", "full_name"),
        ("customers", "email"),
        ("customers", "phone_number"),
        ("customers", "date_of_birth"),
        ("customers", "address"),
        ("kyc", "pan_number"),
        ("kyc", "aadhaar_number"),
        ("cards", "card_number"),
        ("cards", "cvv"),
    }
    expected_fin = {
        ("accounts", "account_number"),
        ("accounts", "balance"),
        ("transactions", "amount"),
        ("cards", "credit_limit"),
    }

    for col in expected_pii_high:
        assert detected_map[col] == "PII_HIGH", f"Expected PII_HIGH for {col}"

    for col in expected_fin:
        assert detected_map[col] == "FINANCIAL_CONFIDENTIAL", f"Expected FINANCIAL_CONFIDENTIAL for {col}"
