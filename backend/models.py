from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


class QueryRequest(BaseModel):
    sql: str = Field(..., min_length=5, description="SELECT SQL query to execute")
    db_backend: Optional[str] = Field(default="sqlite", description="sqlite or postgresql")
    demo_role_override: Optional[str] = Field(
        default=None,
        description="Optional demo role switcher (allowed only when authenticated as DATABASE_ADMIN)"
    )


class QueryResponse(BaseModel):
    status: str
    effective_role: str
    original_query: str
    rewritten_query: str
    masked_columns: List[Dict[str, str]]
    execution_time_ms: float
    row_count: int
    rows: List[Dict[str, Any]]


class ClassificationOverrideRequest(BaseModel):
    table_name: str
    column_name: str
    new_category: str
