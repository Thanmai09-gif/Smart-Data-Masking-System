import time
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import text, inspect

from backend.models import (
    LoginRequest, TokenResponse, QueryRequest, QueryResponse, ClassificationOverrideRequest
)
from backend.auth import authenticate_user, create_access_token, get_current_user
from backend.database import get_banking_engine, get_audit_engine
from backend.detection.classifier import PIIDetectionEngine
from backend.security.policies import PolicyManager
from backend.security.rbac import RBACEngine
from backend.query_engine.rewriter import SQLMaskingRewriter
from backend.query_engine.parser import QueryParseError
from backend.query_engine.validator import QuerySecurityError
from backend.audit.logger import AuditLogger
from backend.audit.integrity import verify_audit_chain

app = FastAPI(
    title="Smart Data Masking System for PII Protection",
    description="Role-Based Dynamic SQL Masking Gateway for Banking Databases",
    version="1.0.0"
)

audit_engine = get_audit_engine()
audit_logger = AuditLogger(audit_engine)
policy_manager = PolicyManager()


@app.get("/health")
def health_check():
    return {"status": "healthy", "service": "Smart Data Masking Gateway"}


@app.post("/auth/login", response_model=TokenResponse)
def login(req: LoginRequest):
    user = authenticate_user(req.username, req.password)
    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        username=user["username"],
        role=user["role"]
    )


@app.get("/schema/overview")
def schema_overview(db_backend: str = "sqlite", current_user: dict = Depends(get_current_user)):
    engine = get_banking_engine(backend=db_backend, readonly=True)
    inspector = inspect(engine)
    tables_info = []
    total_records = 0

    with engine.connect() as conn:
        for table_name in sorted(inspector.get_table_names()):
            count = conn.execute(text(f'SELECT COUNT(*) FROM "{table_name}"')).fetchone()[0]
            total_records += count
            cols = [
                {"name": c["name"], "type": str(c["type"])}
                for c in inspector.get_columns(table_name)
            ]
            tables_info.append({
                "table_name": table_name,
                "row_count": count,
                "columns": cols
            })

    detector = PIIDetectionEngine(engine)
    catalog = detector.load_catalog()

    return {
        "db_backend": db_backend,
        "total_tables": len(tables_info),
        "total_records": total_records,
        "total_columns": len(catalog),
        "pii_high_count": sum(1 for c in catalog if c["category"] == "PII_HIGH"),
        "financial_confidential_count": sum(1 for c in catalog if c["category"] == "FINANCIAL_CONFIDENTIAL"),
        "tables": tables_info
    }


@app.get("/detection/catalog")
def get_detection_catalog(rescan: bool = False, db_backend: str = "sqlite", current_user: dict = Depends(get_current_user)):
    engine = get_banking_engine(backend=db_backend, readonly=True)
    detector = PIIDetectionEngine(engine)
    catalog = detector.scan_database(preserve_overrides=True) if rescan else detector.load_catalog()
    return {"columns": catalog}


@app.post("/detection/override")
def override_classification(
    req: ClassificationOverrideRequest,
    db_backend: str = "sqlite",
    current_user: dict = Depends(get_current_user)
):
    if current_user["role"] != "DATABASE_ADMIN":
        raise HTTPException(status_code=403, detail="Only DATABASE_ADMIN can modify sensitivity classifications.")

    engine = get_banking_engine(backend=db_backend, readonly=True)
    detector = PIIDetectionEngine(engine)
    try:
        updated = detector.update_classification(req.table_name, req.column_name, req.new_category)
        return {"status": "updated", "column": updated}
    except (ValueError, KeyError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/query/execute", response_model=QueryResponse)
def execute_masked_query(req: QueryRequest, current_user: dict = Depends(get_current_user)):
    # Determine effective role: only an authenticated DATABASE_ADMIN may simulate other roles in demo mode
    effective_role = current_user["role"]
    if req.demo_role_override:
        if current_user["role"] != "DATABASE_ADMIN":
            raise HTTPException(
                status_code=403,
                detail="Privilege Escalation Blocked: Non-admin users cannot switch roles."
            )
        if req.demo_role_override not in {"CUSTOMER_SUPPORT", "DATA_ANALYST", "DATABASE_ADMIN"}:
            raise HTTPException(status_code=400, detail="Invalid role specified.")
        effective_role = req.demo_role_override

    engine = get_banking_engine(backend=req.db_backend, readonly=True)
    detector = PIIDetectionEngine(engine)
    catalog = detector.load_catalog()

    rbac = RBACEngine(policy_manager, catalog)
    rewriter = SQLMaskingRewriter(rbac)

    start_time = time.perf_counter()
    try:
        rewritten_sql, applied_masks = rewriter.rewrite(
            sql=req.sql,
            role=effective_role,
            dialect=req.db_backend or "sqlite"
        )

        with engine.connect() as conn:
            result = conn.execute(text(rewritten_sql)).mappings().all()
            rows = [dict(r) for r in result]

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        audit_logger.log_event(
            user_id=current_user["user_id"],
            user_role=effective_role,
            original_query=req.sql,
            rewritten_query=rewritten_sql,
            masked_columns=applied_masks,
            execution_status="SUCCESS"
        )

        return QueryResponse(
            status="SUCCESS",
            effective_role=effective_role,
            original_query=req.sql,
            rewritten_query=rewritten_sql,
            masked_columns=applied_masks,
            execution_time_ms=elapsed_ms,
            row_count=len(rows),
            rows=rows
        )

    except (QueryParseError, QuerySecurityError, PermissionError) as sec_err:
        audit_logger.log_event(
            user_id=current_user["user_id"],
            user_role=effective_role,
            original_query=req.sql,
            rewritten_query="",
            masked_columns=[],
            execution_status=f"BLOCKED: {str(sec_err)}"
        )
        raise HTTPException(status_code=403, detail=str(sec_err))

    except Exception as e:
        audit_logger.log_event(
            user_id=current_user["user_id"],
            user_role=effective_role,
            original_query=req.sql,
            rewritten_query="",
            masked_columns=[],
            execution_status=f"ERROR: {str(e)}"
        )
        raise HTTPException(status_code=400, detail=f"Query execution error: {str(e)}")


@app.get("/audit/logs")
def get_audit_logs(limit: int = 100, current_user: dict = Depends(get_current_user)):
    logs = audit_logger.fetch_logs(limit=limit)
    integrity = verify_audit_chain(audit_engine)
    return {
        "integrity": integrity,
        "logs": logs
    }
