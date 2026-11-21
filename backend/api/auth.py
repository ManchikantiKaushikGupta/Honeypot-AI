from fastapi import Request, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from typing import Optional
import secrets
from backend.config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_admin_key(
    request: Request,
    api_key: Optional[str] = Security(api_key_header)
) -> bool:
    """
    Verifies administrative API authentication.
    If ADMIN_API_KEY is not configured (None or empty), authentication is bypassed (configurable).
    If configured, validates against X-API-Key header or Authorization: Bearer <token>.
    """
    admin_key = settings.admin_api_key
    if not admin_key:
        return True

    candidate = api_key

    # Fallback to Authorization header if X-API-Key is not set
    if not candidate:
        auth_header = request.headers.get("Authorization")
        if auth_header:
            if auth_header.startswith("Bearer "):
                candidate = auth_header.split(" ", 1)[1].strip()
            else:
                candidate = auth_header.strip()

    if not candidate or not secrets.compare_digest(candidate, admin_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Missing or invalid administrative API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return True
