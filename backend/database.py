import os
import hmac
import hashlib
import sqlite3
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from dotenv import load_dotenv

load_dotenv()

HMAC_SECRET = os.getenv("HMAC_SECRET_KEY", "super-secret-hmac-salt-for-pii-hashing-2026").encode("utf-8")


# ============================================================================
# DATABASE-SIDE MASKING UDFs (Registered on SQLite Read-Only Connections)
# ============================================================================
def _db_hmac_mask(val) -> str:
    if val is None:
        return None
    digest = hmac.new(HMAC_SECRET, str(val).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"tok_{digest[:16]}"


def _db_redact_mask(val) -> str:
    if val is None:
        return None
    return "**********"


def _db_partial_card(val) -> str:
    if val is None:
        return None
    s = str(val).strip()
    if len(s) >= 8:
        return f"{s[:4]}-XXXX-XXXX-{s[-4:]}"
    return "XXXX-XXXX"


def _db_partial_phone(val) -> str:
    if val is None:
        return None
    s = str(val).strip()
    if len(s) >= 4:
        return f"XXXXXX{s[-4:]}"
    return "XXXXXX"


def _db_partial_email(val) -> str:
    if val is None:
        return None
    s = str(val).strip()
    if "@" in s:
        user, domain = s.split("@", 1)
        prefix = user[:2] if len(user) >= 2 else user[:1]
        return f"{prefix}***@{domain}"
    return "***@***"


def _db_partial_account(val) -> str:
    if val is None:
        return None
    s = str(val).strip()
    if len(s) >= 4:
        return f"XXXXXXXX{s[-4:]}"
    return "XXXXXXXX"


def _register_sqlite_masking_functions(dbapi_connection, connection_record):
    """Registers deterministic DB-side masking UDFs on every SQLite connection."""
    dbapi_connection.create_function("MASK_HMAC", 1, _db_hmac_mask)
    dbapi_connection.create_function("MASK_REDACT", 1, _db_redact_mask)
    dbapi_connection.create_function("MASK_PARTIAL_CARD", 1, _db_partial_card)
    dbapi_connection.create_function("MASK_PARTIAL_PHONE", 1, _db_partial_phone)
    dbapi_connection.create_function("MASK_PARTIAL_EMAIL", 1, _db_partial_email)
    dbapi_connection.create_function("MASK_PARTIAL_ACCOUNT", 1, _db_partial_account)


def get_banking_engine(backend: str = None, readonly: bool = True) -> Engine:
    """
    Returns a SQLAlchemy Engine for either 'sqlite' or 'postgresql'.
    When readonly=True, enforces read-only database access at the driver/URI level.
    """
    backend = (backend or os.getenv("DB_BACKEND", "sqlite")).lower()

    if backend == "postgresql":
        url = os.getenv("POSTGRES_READONLY_URL") if readonly else os.getenv("POSTGRES_ADMIN_URL")
        if not url:
            url = os.getenv("POSTGRES_ADMIN_URL")
        if not url:
            raise ValueError("PostgreSQL URL not configured in .env")
        return create_engine(url, pool_pre_ping=True)

    # Default: SQLite
    db_path = os.path.abspath(os.getenv("SQLITE_DB_PATH", "data/banking_demo.db"))
    if readonly:
        # URI mode=ro strictly prevents INSERT/UPDATE/DELETE at the SQLite C-engine level
        uri = f"file:{db_path}?mode=ro"
        engine = create_engine(
            "sqlite://",
            creator=lambda: sqlite3.connect(uri, uri=True, check_same_thread=False),
        )
    else:
        engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})

    event.listen(engine, "connect", _register_sqlite_masking_functions)
    return engine


def get_audit_engine() -> Engine:
    """Returns SQLAlchemy Engine for the isolated Audit Log database."""
    backend = os.getenv("DB_BACKEND", "sqlite").lower()
    if backend == "postgresql" and os.getenv("POSTGRES_AUDIT_URL"):
        return create_engine(os.getenv("POSTGRES_AUDIT_URL"), pool_pre_ping=True)

    audit_path = os.path.abspath(os.getenv("AUDIT_DB_PATH", "data/audit_logs.db"))
    os.makedirs(os.path.dirname(audit_path), exist_ok=True)
    return create_engine(f"sqlite:///{audit_path}", connect_args={"check_same_thread": False})
