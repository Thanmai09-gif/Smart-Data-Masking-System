import json
import os
from typing import Dict, List, Any
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from backend.detection.patterns import (
    REGEX_PATTERNS,
    COLUMN_NAME_RULES,
    SAFE_COLUMN_NAMES,
)
from backend.detection.validators import VALIDATOR_DISPATCH

CATALOG_PATH = "data/sensitivity_catalog.json"


class PIIDetectionEngine:
    """
    Automatically inspects database schemas and sample rows to classify
    columns into PII_HIGH, FINANCIAL_CONFIDENTIAL, PUBLIC, or REVIEW_REQUIRED.
    """

    def __init__(self, engine: Engine, catalog_path: str = CATALOG_PATH):
        self.engine = engine
        self.catalog_path = catalog_path

    def _analyze_column_name(self, col_name: str):
        col_lower = col_name.lower()
        if col_lower in SAFE_COLUMN_NAMES:
            return ("PUBLIC", "SAFE_METADATA", 0.95, "Matched known non-sensitive operational column")

        for keyword, (category, sem_type, weight) in COLUMN_NAME_RULES.items():
            if keyword in col_lower:
                return (category, sem_type, weight, f"Column name matched '{keyword}'")

        return ("UNKNOWN", "UNCLASSIFIED", 0.0, "No keyword match")

    def _analyze_data_type(self, data_type_str: str, semantic_type: str) -> float:
        dt = data_type_str.upper()
        if semantic_type in {"BALANCE", "TRANSACTION_AMOUNT", "CREDIT_LIMIT"}:
            if any(t in dt for t in ["NUMERIC", "DECIMAL", "FLOAT", "REAL", "DOUBLE", "INT"]):
                return 0.15
        elif semantic_type in {"PAN", "AADHAAR", "CARD_NUMBER", "EMAIL", "PHONE_IN", "ACCOUNT_NUMBER"}:
            if any(t in dt for t in ["VARCHAR", "TEXT", "CHAR", "STRING"]):
                return 0.10
        return 0.0

    def _inspect_samples(self, table_name: str, col_name: str, semantic_type: str, limit: int = 50):
        """Fetches sample rows and tests regex + validation rules."""
        query = text(f'SELECT "{col_name}" FROM "{table_name}" WHERE "{col_name}" IS NOT NULL LIMIT :limit')
        with self.engine.connect() as conn:
            rows = [row[0] for row in conn.execute(query, {"limit": limit}).fetchall()]

        if not rows:
            return 0.0, None, "No sample data available"

        # If column name didn't identify semantic type, probe all regex patterns
        candidate_types = [semantic_type] if semantic_type in REGEX_PATTERNS else list(REGEX_PATTERNS.keys())

        best_type = semantic_type
        best_ratio = 0.0
        validation_passed = False

        for c_type in candidate_types:
            pattern = REGEX_PATTERNS.get(c_type)
            if not pattern:
                continue

            matches = sum(1 for val in rows if pattern.match(str(val).strip()))
            ratio = matches / len(rows)

            if ratio > best_ratio:
                best_ratio = ratio
                best_type = c_type

        # Run strict validator (e.g., Luhn check for cards) if available
        if best_ratio >= 0.7 and best_type in VALIDATOR_DISPATCH:
            validator_fn = VALIDATOR_DISPATCH[best_type]
            valid_count = sum(1 for val in rows if validator_fn(str(val)))
            if (valid_count / len(rows)) >= 0.8:
                validation_passed = True

        score_boost = 0.0
        reason_parts = []
        if best_ratio >= 0.7:
            score_boost += 0.25
            reason_parts.append(f"{int(best_ratio * 100)}% sample rows matched {best_type} regex")
        if validation_passed:
            score_boost += 0.10
            reason_parts.append(f"passed {best_type} format/checksum validation")

        return score_boost, best_type, "; ".join(reason_parts)

    def scan_database(self, preserve_overrides: bool = True) -> List[Dict[str, Any]]:
        """Scans all tables in the connected database and returns classification metadata."""
        existing_overrides = {}
        if preserve_overrides and os.path.exists(self.catalog_path):
            with open(self.catalog_path, "r") as f:
                old_data = json.load(f)
                for item in old_data:
                    if item.get("manual_override"):
                        existing_overrides[(item["table_name"], item["column_name"])] = item

        inspector = inspect(self.engine)
        results = []

        for table_name in sorted(inspector.get_table_names()):
            columns = inspector.get_columns(table_name)
            for col in columns:
                col_name = col["name"]
                col_type = str(col["type"])

                # Respect manual admin override if enabled
                if (table_name, col_name) in existing_overrides:
                    results.append(existing_overrides[(table_name, col_name)])
                    continue

                # 1. Column Name Analysis
                category, sem_type, base_conf, name_reason = self._analyze_column_name(col_name)

                # If explicitly safe metadata, skip heavy regex probing
                if category == "PUBLIC":
                    results.append({
                        "table_name": table_name,
                        "column_name": col_name,
                        "data_type": col_type,
                        "category": "PUBLIC",
                        "semantic_type": sem_type,
                        "confidence": base_conf,
                        "reason": name_reason,
                        "manual_override": False
                    })
                    continue

                # 2. Data Type Analysis
                type_boost = self._analyze_data_type(col_type, sem_type)

                # 3, 4 & 5. Sample Row Inspection + Regex + Validators
                sample_boost, detected_sem_type, sample_reason = self._inspect_samples(
                    table_name, col_name, sem_type
                )

                # Upgrade UNKNOWN category if sample inspection found strong PII/Financial match
                if category == "UNKNOWN" and sample_boost >= 0.25:
                    if detected_sem_type in {"PAN", "AADHAAR", "CARD_NUMBER", "EMAIL", "PHONE_IN", "CVV"}:
                        category = "PII_HIGH"
                    elif detected_sem_type in {"ACCOUNT_NUMBER"}:
                        category = "FINANCIAL_CONFIDENTIAL"
                    sem_type = detected_sem_type

                # Default-deny rule for unidentifiable columns
                if category == "UNKNOWN":
                    category = "REVIEW_REQUIRED"
                    confidence = 0.40
                    reason = "Unclassified column - denied by default until admin review"
                else:
                    confidence = round(min(base_conf + type_boost + sample_boost, 0.99), 2)
                    reasons = [r for r in [name_reason, sample_reason] if r and r != "No keyword match"]
                    reason = "; ".join(reasons)

                results.append({
                    "table_name": table_name,
                    "column_name": col_name,
                    "data_type": col_type,
                    "category": category,
                    "semantic_type": sem_type,
                    "confidence": confidence,
                    "reason": reason,
                    "manual_override": False
                })

        self.save_catalog(results)
        return results

    def save_catalog(self, catalog: List[Dict[str, Any]]) -> None:
        os.makedirs(os.path.dirname(self.catalog_path), exist_ok=True)
        with open(self.catalog_path, "w") as f:
            json.dump(catalog, f, indent=2)

    def load_catalog(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.catalog_path):
            return self.scan_database()
        with open(self.catalog_path, "r") as f:
            return json.load(f)

    def update_classification(self, table_name: str, column_name: str, new_category: str) -> Dict[str, Any]:
        """Allows a Database Admin to manually override a column's sensitivity classification."""
        allowed_categories = {"PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PUBLIC", "REVIEW_REQUIRED"}
        if new_category not in allowed_categories:
            raise ValueError(f"Invalid category '{new_category}'. Must be one of {allowed_categories}")

        catalog = self.load_catalog()
        updated_item = None
        for item in catalog:
            if item["table_name"] == table_name and item["column_name"] == column_name:
                item["category"] = new_category
                item["confidence"] = 1.0
                item["reason"] = f"Manually classified as {new_category} by Database Administrator"
                item["manual_override"] = True
                updated_item = item
                break

        if not updated_item:
            raise KeyError(f"Column {table_name}.{column_name} not found in catalog")

        self.save_catalog(catalog)
        return updated_item


if __name__ == "__main__":
    from database.seed_data import get_engine
    engine = get_engine("sqlite")
    detector = PIIDetectionEngine(engine)
    findings = detector.scan_database(preserve_overrides=False)

    sensitive = [f for f in findings if f["category"] != "PUBLIC"]
    print(f"\nScanned {len(findings)} total columns. Detected {len(sensitive)} sensitive columns:\n")
    for f in sensitive:
        print(f"[{f['category']:22s}] {f['table_name']}.{f['column_name']:20s} | Conf: {f['confidence']:.2f} | {f['reason']}")
