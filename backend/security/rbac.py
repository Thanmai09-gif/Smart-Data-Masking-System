from typing import Dict, List
from backend.security.policies import PolicyManager
from backend.detection.classifier import PIIDetectionEngine


class RBACEngine:
    """Evaluates column permissions and builds masking plans per authenticated role."""

    def __init__(self, policy_manager: PolicyManager, catalog: List[Dict]):
        self.policy_manager = policy_manager
        # Map (table_name.lower(), column_name.lower()) -> catalog entry
        self.catalog_map = {
            (item["table_name"].lower(), item["column_name"].lower()): item
            for item in catalog
        }

    def get_column_policy(self, role: str, table_name: str, column_name: str) -> Dict[str, str]:
        t_low = table_name.lower()
        c_low = column_name.lower()
        entry = self.catalog_map.get((t_low, c_low))

        category = entry["category"] if entry else "REVIEW_REQUIRED"
        action = self.policy_manager.resolve_column_action(role, t_low, c_low, category)

        return {
            "table_name": t_low,
            "column_name": c_low,
            "category": category,
            "action": action
        }

    def get_table_columns(self, table_name: str) -> List[str]:
        """Returns ordered column names for safe SELECT * expansion."""
        t_low = table_name.lower()
        return [
            item["column_name"]
            for item in self.catalog_map.values()
            if item["table_name"].lower() == t_low
        ]
