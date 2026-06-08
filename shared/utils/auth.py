"""
ClaimShield AI — Shared Auth Utilities
JWT tokens, password hashing, role-based access control.
"""
from datetime import datetime, timedelta
from typing import Optional, List
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import httpx

from shared.config import settings
from shared.models.database import get_db
from shared.models.models import User

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    """Extract and validate JWT, return User object."""
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")

    payload = decode_token(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload")

    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found or deactivated")

    return user


def require_role(allowed_roles: List[str]):
    """Dependency: restrict endpoint to specific roles."""
    async def checker(user: User = Depends(get_current_user)):
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Access denied. Required roles: {allowed_roles}. Your role: {user.role}"
            )
        return user
    return checker


# Convenience role checkers
require_admin = require_role(["super_admin"])
require_org_admin = require_role(["super_admin", "org_admin"])
require_analyst = require_role(["super_admin", "org_admin", "analyst"])

async def verify_google_token(id_token: str) -> dict:
    """Verify Google OAuth ID token. SSL verify disabled for corporate proxies."""
    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.get(
            f"https://oauth2.googleapis.com/tokeninfo?id_token={id_token}"
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid Google token")

        data = resp.json()
        return {
            "google_id": data.get("sub"),
            "email": data.get("email"),
            "name": data.get("name"),
            "image": data.get("picture"),
        }

def user_to_dict(user: User) -> dict:
    """Serialize User to response dict."""
    result = {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "image": user.image,
        "phone": user.phone,
        "role": user.role,
        "auth_provider": user.auth_provider,
        "organization_id": user.organization_id,
        "is_active": user.is_active,
        "email_verified": user.email_verified,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }
    if user.organization:
        result["organization"] = {
            "id": user.organization.id,
            "name": user.organization.name,
            "slug": user.organization.slug,
        }
    return result
