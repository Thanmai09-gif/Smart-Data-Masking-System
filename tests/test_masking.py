from backend.database import (
    _db_hmac_mask,
    _db_redact_mask,
    _db_partial_card,
    _db_partial_phone,
    _db_partial_email,
)


def test_redaction():
    assert _db_redact_mask("9876543210") == "**********"
    assert _db_redact_mask(None) is None


def test_partial_masking():
    assert _db_partial_card("4111222233331111") == "4111-XXXX-XXXX-1111"
    assert _db_partial_phone("9876543210") == "XXXXXX3210"
    assert _db_partial_email("ananya@example.com") == "an***@example.com"


def test_hmac_determinism():
    t1 = _db_hmac_mask("ABCDE1234F")
    t2 = _db_hmac_mask("ABCDE1234F")
    t3 = _db_hmac_mask("XYZAB9876K")
    assert t1 == t2
    assert t1 != t3
    assert t1.startswith("tok_")
