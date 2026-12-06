from typing import Dict, Set
from sqlglot import exp
from backend.security.rbac import RBACEngine


class QuerySecurityError(Exception):
    pass


def validate_select_only(ast: exp.Expression) -> None:
    """Ensures the root AST node is strictly a SELECT query with no write operations."""
    if not isinstance(ast, exp.Select):
        raise QuerySecurityError(
            f"Security Violation: Only SELECT queries are permitted. Blocked operation: {type(ast).__name__}"
        )

    forbidden_nodes = (
        exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Create,
        exp.Alter, exp.Command, exp.Grant, exp.Revoke
    )
    for node in ast.walk():
        if isinstance(node, forbidden_nodes):
            raise QuerySecurityError(f"Security Violation: Forbidden SQL construct '{type(node).__name__}' detected.")


def extract_table_aliases(ast: exp.Select) -> Dict[str, str]:
    """Maps table aliases (and table names) to actual table names."""
    alias_map: Dict[str, str] = {}
    for table in ast.find_all(exp.Table):
        real_name = table.name.lower()
        alias_name = table.alias.lower() if table.alias else real_name
        alias_map[alias_name] = real_name
        alias_map[real_name] = real_name
    return alias_map


def resolve_column_table(col: exp.Column, alias_map: Dict[str, str], rbac: RBACEngine) -> str:
    """Resolves which table a column belongs to."""
    if col.table:
        t_ref = col.table.lower()
        if t_ref not in alias_map:
            raise QuerySecurityError(f"Unknown table or alias '{col.table}' referenced in query.")
        return alias_map[t_ref]

    # Unqualified column name: infer from referenced tables
    unique_tables = set(alias_map.values())
    if len(unique_tables) == 1:
        return next(iter(unique_tables))

    # Search catalog among referenced tables
    matches = [
        t for t in unique_tables
        if (t, col.name.lower()) in rbac.catalog_map
    ]
    if len(matches) == 1:
        return matches[0]
    elif len(matches) > 1:
        raise QuerySecurityError(f"Ambiguous column '{col.name}'. Please qualify it with a table alias.")
    else:
        raise QuerySecurityError(f"Column '{col.name}' not found in referenced tables.")


def prevent_masked_column_leakage(
    ast: exp.Select,
    alias_map: Dict[str, str],
    role: str,
    rbac: RBACEngine
) -> None:
    """
    Blocks filtering (WHERE/HAVING), sorting (ORDER BY), grouping (GROUP BY),
    or joining (JOIN ON) on columns that are masked or denied for the active role.
    """
    sensitive_clauses = []
    where_clause = ast.args.get("where")
    if where_clause:
        sensitive_clauses.append(("WHERE", where_clause))

    having_clause = ast.args.get("having")
    if having_clause:
        sensitive_clauses.append(("HAVING", having_clause))

    order_clause = ast.args.get("order")
    if order_clause:
        sensitive_clauses.append(("ORDER BY", order_clause))

    group_clause = ast.args.get("group")
    if group_clause:
        sensitive_clauses.append(("GROUP BY", group_clause))

    for join in ast.find_all(exp.Join):
        if join.args.get("on"):
            sensitive_clauses.append(("JOIN ON", join.args["on"]))

    for clause_name, clause_node in sensitive_clauses:
        for col in clause_node.find_all(exp.Column):
            table_name = resolve_column_table(col, alias_map, rbac)
            policy = rbac.get_column_policy(role, table_name, col.name)
            # Allow JOIN/GROUP BY on HASH_HMAC columns (consistent tokens support safe joins),
            # but block WHERE/ORDER BY inference and block REDACT/PARTIAL/DENY everywhere.
            if policy["action"] == "DENY":
                raise QuerySecurityError(
                    f"Access Denied: Column '{table_name}.{col.name}' is restricted for role '{role}'."
                )
            if policy["action"] != "UNMASKED":
                if not (policy["action"] == "HASH_HMAC" and clause_name in {"JOIN ON", "GROUP BY"}):
                    raise QuerySecurityError(
                        f"Inference Protection: Cannot use masked column '{table_name}.{col.name}' "
                        f"({policy['action']}) inside {clause_name} clause."
                    )
