import os
import yaml
from typing import Dict, Any

POLICY_FILE_PATH = "config/masking_policies.yaml"


class PolicyManager:
    """Loads and resolves YAML-based role masking policies."""

    def __init__(self, policy_path: str = POLICY_FILE_PATH):
        self.policy_path = policy_path
        self.policies = self._load_policies()

    def _load_policies(self) -> Dict[str, Any]:
        if not os.path.exists(self.policy_path):
            raise FileNotFoundError(f"Masking policy file not found: {self.policy_path}")
        with open(self.policy_path, "r") as f:
            return yaml.safe_load(f)

    def get_role_policy(self, role: str) -> Dict[str, Any]:
        roles = self.policies.get("roles", {})
        if role not in roles:
            raise PermissionError(f"Role '{role}' is not defined in masking policies.")
        return roles[role]

    def resolve_column_action(self, role: str, table_name: str, column_name: str, category: str) -> str:
        """
        Determines the exact masking action for a given (role, table, column, sensitivity_category).
        Returns one of: UNMASKED, PARTIAL_CARD, PARTIAL_PHONE, PARTIAL_EMAIL,
                        PARTIAL_ACCOUNT, HASH_HMAC, REDACT, DENY
        """
        role_cfg = self.get_role_policy(role)

        # 1. Check table-level access
        allowed_tables = [t.lower() for t in role_cfg.get("allowed_tables", [])]
        if table_name.lower() not in allowed_tables:
            return "DENY"

        # 2. Check explicit column override first (e.g., "cards.card_number")
        col_key = f"{table_name.lower()}.{column_name.lower()}"
        overrides = {k.lower(): v for k, v in role_cfg.get("column_overrides", {}).items()}
        if col_key in overrides:
            return overrides[col_key]

        # 3. Handle unknown/unreviewed columns using default-deny rule
        if category == "REVIEW_REQUIRED":
            return role_cfg.get("default_unknown_column", "DENY")

        # 4. Fall back to category-level policy
        cat_policies = role_cfg.get("category_policies", {})
        action = cat_policies.get(category, "DENY")
        if action == "PARTIAL_OR_REDACT":
            return "REDACT"
        return action
