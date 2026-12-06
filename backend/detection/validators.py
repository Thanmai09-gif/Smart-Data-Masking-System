from backend.detection.patterns import REGEX_PATTERNS


def luhn_check(card_number: str) -> bool:
    """Validates a card number using the Luhn checksum algorithm."""
    cleaned = str(card_number).replace(" ", "").replace("-", "")
    if not cleaned.isdigit() or not (13 <= len(cleaned) <= 19):
        return False

    digits = [int(d) for d in cleaned]
    checksum = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit

    return checksum % 10 == 0


def validate_pan(value: str) -> bool:
    """Validates synthetic Indian PAN format (5 letters, 4 digits, 1 letter)."""
    val = str(value).strip().upper()
    return bool(REGEX_PATTERNS["PAN"].match(val))


def validate_aadhaar_format(value: str) -> bool:
    """Validates 12-digit synthetic identifier format (digits only, doesn't start with 0/1)."""
    val = str(value).strip().replace(" ", "")
    return bool(REGEX_PATTERNS["AADHAAR"].match(val))


def validate_email(value: str) -> bool:
    return bool(REGEX_PATTERNS["EMAIL"].match(str(value).strip()))


def validate_phone(value: str) -> bool:
    val = str(value).strip().replace(" ", "").replace("-", "")
    return bool(REGEX_PATTERNS["PHONE_IN"].match(val))


def validate_account_number(value: str) -> bool:
    val = str(value).strip()
    return bool(REGEX_PATTERNS["ACCOUNT_NUMBER"].match(val))


VALIDATOR_DISPATCH = {
    "CARD_NUMBER": luhn_check,
    "PAN": validate_pan,
    "AADHAAR": validate_aadhaar_format,
    "EMAIL": validate_email,
    "PHONE_IN": validate_phone,
    "ACCOUNT_NUMBER": validate_account_number,
}
