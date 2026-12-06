import sqlglot
from sqlglot import exp


class QueryParseError(Exception):
    pass


def parse_sql_ast(sql: str, dialect: str = "sqlite") -> exp.Expression:
    """Parses a single SQL statement into a SQLGlot AST."""
    if not sql or not sql.strip():
        raise QueryParseError("Empty SQL query provided.")

    try:
        statements = sqlglot.parse(sql.strip(), read=dialect)
    except Exception as e:
        raise QueryParseError(f"SQL syntax error: {str(e)}")

    # Block stacked queries (e.g., "SELECT 1; DROP TABLE customers;")
    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        raise QueryParseError("Multiple or stacked SQL statements are strictly prohibited.")

    return statements[0]
