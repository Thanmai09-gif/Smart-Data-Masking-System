import hashlib
import json
from datetime import datetime, timezone
from typing import List, Dict, Any
from sqlalchemy import text
from sqlalchemy.engine import Engine

GENESIS_HASH = "0" * 64


class AuditLogger:
    """Writes tamper-evident, hash-chained audit logs to an isolated audit database."""

    def __init__(self, audit_engine: Engine):
        self.engine = audit_engine
        self._init_table()

    def _init_table(self):
        ddl = """
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            user_id TEXT NOT NULL,
            user_role TEXT NOT NULL,
            original_query TEXT NOT NULL,
            rewritten_query TEXT,
            sensitive_columns TEXT NOT NULL,
            masking_operations TEXT NOT NULL,
            execution_status TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL
        );
        """
        # Adjust AUTOINCREMENT syntax if running on PostgreSQL
        if self.engine.dialect.name == "postgresql":
            ddl = ddl.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")

        with self.engine.begin() as conn:
            conn.execute(text(ddl))

    @staticmethod
    def compute_record_hash(
        timestamp: str,
        user_id: str,
        user_role: str,
        original_query: str,
        rewritten_query: str,
        sensitive_columns: str,
        masking_operations: str,
        execution_status: str,
        prev_hash: str
    ) -> str:
        payload = "|".join([
            timestamp,
            user_id,
            user_role,
            original_query,
            rewritten_query or "",
            sensitive_columns,
            masking_operations,
            execution_status,
            prev_hash
        ])
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def log_event(
        self,
        user_id: str,
        user_role: str,
        original_query: str,
        rewritten_query: str,
        masked_columns: List[Dict[str, str]],
        execution_status: str
    ) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        sens_cols_json = json.dumps([f"{m['table']}.{m['column']}" for m in masked_columns])
        mask_ops_json = json.dumps(masked_columns)

        with self.engine.begin() as conn:
            last_row = conn.execute(
                text("SELECT record_hash FROM audit_logs ORDER BY log_id DESC LIMIT 1")
            ).fetchone()
            prev_hash = last_row[0] if last_row else GENESIS_HASH

            record_hash = self.compute_record_hash(
                timestamp=timestamp,
                user_id=user_id,
                user_role=user_role,
                original_query=original_query,
                rewritten_query=rewritten_query or "",
                sensitive_columns=sens_cols_json,
                masking_operations=mask_ops_json,
                execution_status=execution_status,
                prev_hash=prev_hash
            )

            conn.execute(text("""
                INSERT INTO audit_logs (
                    timestamp, user_id, user_role, original_query, rewritten_query,
                    sensitive_columns, masking_operations, execution_status, prev_hash, record_hash
                ) VALUES (
                    :timestamp, :user_id, :user_role, :original_query, :rewritten_query,
                    :sensitive_columns, :masking_operations, :execution_status, :prev_hash, :record_hash
                )
            """), {
                "timestamp": timestamp,
                "user_id": user_id,
                "user_role": user_role,
                "original_query": original_query,
                "rewritten_query": rewritten_query or "",
                "sensitive_columns": sens_cols_json,
                "masking_operations": mask_ops_json,
                "execution_status": execution_status,
                "prev_hash": prev_hash,
                "record_hash": record_hash
            })

        return {"timestamp": timestamp, "record_hash": record_hash, "status": execution_status}

    def fetch_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT :limit"),
                {"limit": limit}
            ).mappings().all()
            return [dict(r) for r in rows]
