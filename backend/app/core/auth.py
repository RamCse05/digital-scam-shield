import os
from typing import Any, Dict, List, Optional
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

security = HTTPBearer(auto_error=False)
_JWKS_CLIENT: Optional[jwt.PyJWKClient] = None


def _get_jwks_client(tenant_id: str) -> jwt.PyJWKClient:
    global _JWKS_CLIENT
    if _JWKS_CLIENT is None:
        jwks_uri = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
        _JWKS_CLIENT = jwt.PyJWKClient(jwks_uri, cache_keys=True)
    return _JWKS_CLIENT


def _auth_enabled() -> bool:
    return bool(os.getenv("ENTRA_TENANT_ID", "").strip())


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Dict[str, Any]:
    if not _auth_enabled():
        return {"preferred_username": "local-test-admin", "roles": ["SOC.Admin"]}

    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Microsoft Entra ID Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    tenant_id = os.getenv("ENTRA_TENANT_ID", "").strip()
    client_id = os.getenv("ENTRA_CLIENT_ID", "").strip()
    token = credentials.credentials

    try:
        signing_key = _get_jwks_client(tenant_id).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        )
        return claims
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid Microsoft Entra ID token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require_admin_role(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if not _auth_enabled():
        return user
    roles: List[str] = user.get("roles") or []
    if "SOC.Admin" not in roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requires 'SOC.Admin' role to delete scan incidents.",
        )
    return user
