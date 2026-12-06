from typing import Dict, Any
from sqlalchemy import text
from sqlalchemy.engine import Engine
from backend.audit.logger import AuditLogger, GENESIS_HASH


def verify_audit_chain(audit_engine: Engine) -> Dict[str, Any]:
    """
    Walks the entire audit_logs table in chronological order and verifies
    every SHA-256 hash link to detect unauthorized tampering or deletion.
    """
    with audit_engine.connect() as conn:
        rows = conn.execute(text("SELECT * FROM audit_logs ORDER BY log_id ASC")).mappings().all()

    if not rows:
        return {
            "valid": True,
            "total_records": 0,
            "message": "Audit log is empty. Genesis state intact."
        }

    expected_prev_hash = GENESIS_HASH

    for row in rows:
        if row["prev_hash"] != expected_prev_hash:
            return {
                "valid": False,
                "total_records": len(rows),
                "tampered_log_id": row["log_id"],
                "message": f"HASH CHAIN BROKEN at log_id={row['log_id']}: prev_hash mismatch (possible deletion or reordering)."
            }

        recalculated = AuditLogger.compute_record_hash(
            timestamp=row["timestamp"],
            user_id=row["user_id"],
            user_role=row["user_role"],
            original_query=row["original_query"],
            rewritten_query=row["rewritten_query"],
            sensitive_columns=row["sensitive_columns"],
            masking_operations=row["masking_operations"],
            execution_status=row["execution_status"],
            prev_hash=row["prev_hash"]
        )

        if recalculated != row["record_hash"]:
            return {
                "valid": False,
                "total_records": len(rows),
                "tampered_log_id": row["log_id"],
                "message": f"TAMPERING DETECTED at log_id={row['log_id']}: record content modified after logging."
            }

        expected_prev_hash = row["record_hash"]

    return {
        "valid": True,
        "total_records": len(rows),
        "latest_hash": expected_prev_hash,
        "message": f"All {len(rows)} audit records verified intact. Cryptographic chain valid."
    }
