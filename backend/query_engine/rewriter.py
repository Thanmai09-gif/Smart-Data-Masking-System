from typing import Tuple, List, Dict
import sqlglot
from sqlglot import exp

from backend.query_engine.parser import parse_sql_ast
from backend.query_engine.validator import (
    validate_select_only,
    extract_table_aliases,
    resolve_column_table,
    prevent_masked_column_leakage,
    QuerySecurityError,
)
from backend.security.rbac import RBACEngine
from backend.security.masking import build_masked_sql_expression


class SQLMaskingRewriter:
    """Intercepts SQL SELECT queries, enforces RBAC, and rewrites AST with DB-side masking."""

    def __init__(self, rbac: RBACEngine, max_rows: int = 500):
        self.rbac = rbac
        self.max_rows = max_rows

    def rewrite(self, sql: str, role: str, dialect: str = "sqlite") -> Tuple[str, List[Dict[str, str]]]:
        ast = parse_sql_ast(sql, dialect=dialect)
        validate_select_only(ast)

        alias_map = extract_table_aliases(ast)
        if not alias_map:
            raise QuerySecurityError("Query must reference at least one valid database table.")

        # Verify table-level permissions for every referenced table
        for real_table in set(alias_map.values()):
            role_cfg = self.rbac.policy_manager.get_role_policy(role)
            allowed = [t.lower() for t in role_cfg.get("allowed_tables", [])]
            if real_table not in allowed:
                raise QuerySecurityError(
                    f"Access Denied: Role '{role}' is not authorized to query table '{real_table}'."
                )

        # Prevent WHERE / ORDER BY / GROUP BY / JOIN leakage on masked columns
        prevent_masked_column_leakage(ast, alias_map, role, self.rbac)

        # Step 1: Expand SELECT * safely (excluding DENY columns for this role)
        expanded_expressions = []
        for proj in ast.expressions:
            if isinstance(proj, exp.Star):
                for alias_or_table, real_table in self._unique_table_refs(ast):
                    for col_name in self.rbac.get_table_columns(real_table):
                        pol = self.rbac.get_column_policy(role, real_table, col_name)
                        if pol["action"] != "DENY":
                            expanded_expressions.append(
                                exp.column(col_name, table=alias_or_table)
                            )
            elif isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star):
                t_ref = proj.table.lower()
                real_table = alias_map.get(t_ref)
                if not real_table:
                    raise QuerySecurityError(f"Unknown table alias '{proj.table}' in wildcard.")
                for col_name in self.rbac.get_table_columns(real_table):
                    pol = self.rbac.get_column_policy(role, real_table, col_name)
                    if pol["action"] != "DENY":
                        expanded_expressions.append(exp.column(col_name, table=proj.table))
            else:
                expanded_expressions.append(proj)

        if not expanded_expressions:
            raise QuerySecurityError(f"No permitted columns available for role '{role}'.")

        ast.set("expressions", expanded_expressions)

        # Step 2: Rewrite each projected column with its DB-side masking expression
        new_projections = []
        applied_masks: List[Dict[str, str]] = []

        for proj in ast.expressions:
            target_expr = proj.this if isinstance(proj, exp.Alias) else proj
            output_alias = proj.alias if isinstance(proj, exp.Alias) else None

            # Check if projection contains sensitive columns
            cols_in_expr = list(target_expr.find_all(exp.Column))
            if isinstance(target_expr, exp.Column):
                real_table = resolve_column_table(target_expr, alias_map, self.rbac)
                col_name = target_expr.name
                pol = self.rbac.get_column_policy(role, real_table, col_name)

                if pol["action"] == "DENY":
                    raise QuerySecurityError(
                        f"Access Denied: Column '{real_table}.{col_name}' is restricted for role '{role}'."
                    )

                raw_col_sql = target_expr.sql(dialect=dialect)
                masked_sql = build_masked_sql_expression(raw_col_sql, pol["action"], dialect=dialect)
                final_alias = output_alias or col_name

                if pol["action"] != "UNMASKED":
                    applied_masks.append({
                        "table": real_table,
                        "column": col_name,
                        "category": pol["category"],
                        "masking_applied": pol["action"]
                    })
                    masked_node = sqlglot.parse_one(masked_sql, read=dialect)
                    new_projections.append(exp.alias_(masked_node, final_alias))
                else:
                    new_projections.append(proj)
            else:
                # Aggregate or function expression (e.g., SUM(amount), COUNT(*))
                for c in cols_in_expr:
                    real_table = resolve_column_table(c, alias_map, self.rbac)
                    pol = self.rbac.get_column_policy(role, real_table, c.name)
                    if pol["action"] != "UNMASKED":
                        raise QuerySecurityError(
                            f"Access Denied: Cannot aggregate or compute functions over restricted/masked "
                            f"column '{real_table}.{c.name}' for role '{role}'."
                        )
                new_projections.append(proj)

        ast.set("expressions", new_projections)

        # Enforce row limit cap for interactive dashboard safety
        if not ast.args.get("limit"):
            ast = ast.limit(self.max_rows)

        rewritten_sql = ast.sql(dialect=dialect)
        return rewritten_sql, applied_masks

    def _unique_table_refs(self, ast: exp.Select):
        refs = []
        seen = set()
        for table in ast.find_all(exp.Table):
            real_name = table.name.lower()
            ref_name = table.alias if table.alias else table.name
            if ref_name.lower() not in seen:
                seen.add(ref_name.lower())
                refs.append((ref_name, real_name))
        return refs
