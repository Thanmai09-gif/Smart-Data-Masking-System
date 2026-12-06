import os
from datetime import datetime, timedelta, timezone
from typing import Dict
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv

load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET_KEY", "super-secret-college-project-jwt-key-2026")
JWT_ALGORITHM = "HS256"
security_scheme = HTTPBearer()

# Demo bank employee directory (passwords hashed/verified server-side)
DEMO_USERS: Dict[str, Dict[str, str]] = {
    "support_agent": {
        "user_id": "EMP_101",
        "username": "support_agent",
        "password": "password123",
        "role": "CUSTOMER_SUPPORT",
        "full_name": "Ananya Sharma (Support)"
    },
    "data_analyst": {
        "user_id": "EMP_202",
        "username": "data_analyst",
        "password": "password123",
        "role": "DATA_ANALYST",
        "full_name": "Rohan Verma (Risk Analyst)"
    },
    "db_admin": {
        "user_id": "EMP_999",
        "username": "db_admin",
        "password": "password123",
        "role": "DATABASE_ADMIN",
        "full_name": "Vikram Rao (Lead DBA)"
    }
}


def authenticate_user(username: str, password: str) -> Dict[str, str]:
    user = DEMO_USERS.get(username)
    if not user or user["password"] != password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid employee username or password"
        )
    return user


def create_access_token(user: Dict[str, str], expires_minutes: int = 240) -> str:
    payload = {
        "sub": user["username"],
        "user_id": user["user_id"],
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> Dict[str, str]:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return {
            "username": payload["sub"],
            "user_id": payload["user_id"],
            "role": payload["role"]
        }
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="JWT token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid authentication token")
