import os

HMAC_SECRET_SQL = os.getenv("HMAC_SECRET_KEY", "super-secret-hmac-salt-for-pii-hashing-2026").replace("'", "''")


def build_masked_sql_expression(col_expr: str, action: str, dialect: str = "sqlite") -> str:
    """
    Wraps a SQL column expression (e.g., 'c.card_number') inside database-native
    or registered DB-side masking functions for SQLite or PostgreSQL.
    """
    dialect = dialect.lower()

    if action == "UNMASKED":
        return col_expr

    if action == "REDACT":
        return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE '**********' END"

    if dialect == "postgresql":
        # PostgreSQL native SQL / pgcrypto expressions
        if action == "HASH_HMAC":
            # Uses pgcrypto hmac() if available, or sha256 fallback
            return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE 'tok_' || SUBSTRING(ENCODE(DIGEST(CAST({col_expr} AS TEXT) || '{HMAC_SECRET_SQL}', 'sha256'), 'hex'), 1, 16) END"
        elif action == "PARTIAL_CARD":
            return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE LEFT(CAST({col_expr} AS TEXT), 4) || '-XXXX-XXXX-' || RIGHT(CAST({col_expr} AS TEXT), 4) END"
        elif action == "PARTIAL_PHONE":
            return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE 'XXXXXX' || RIGHT(CAST({col_expr} AS TEXT), 4) END"
        elif action == "PARTIAL_ACCOUNT":
            return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE 'XXXXXXXX' || RIGHT(CAST({col_expr} AS TEXT), 4) END"
        elif action == "PARTIAL_EMAIL":
            return f"CASE WHEN {col_expr} IS NULL THEN NULL ELSE LEFT(SPLIT_PART(CAST({col_expr} AS TEXT), '@', 1), 2) || '***@' || SPLIT_PART(CAST({col_expr} AS TEXT), '@', 2) END"

    # SQLite DB-side UDFs registered on connection in backend/database.py
    if action == "HASH_HMAC":
        return f"MASK_HMAC({col_expr})"
    elif action == "PARTIAL_CARD":
        return f"MASK_PARTIAL_CARD({col_expr})"
    elif action == "PARTIAL_PHONE":
        return f"MASK_PARTIAL_PHONE({col_expr})"
    elif action == "PARTIAL_ACCOUNT":
        return f"MASK_PARTIAL_ACCOUNT({col_expr})"
    elif action == "PARTIAL_EMAIL":
        return f"MASK_PARTIAL_EMAIL({col_expr})"

    raise PermissionError(f"Unsupported or denied masking action: {action}")
