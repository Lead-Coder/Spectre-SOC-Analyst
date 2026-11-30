import hashlib
import hmac
import os

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic(auto_error=False)


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1).hex()


def require_user(credentials: HTTPBasicCredentials | None = Depends(basic)):
    if os.getenv("SOC_REQUIRE_AUTH") != "1":
        return "admin"
    if credentials and len(credentials.password) <= 256:
        for role in ("admin", "analyst"):
            name = os.getenv(f"SOC_{role.upper()}_USER", "")
            stored = os.getenv(f"SOC_{role.upper()}_PASSWORD_HASH", "")
            if name and credentials.username == name and stored:
                try:
                    salt, digest = stored.split(":", 1)
                    if hmac.compare_digest(password_hash(credentials.password, bytes.fromhex(salt)), digest):
                        return role
                except ValueError:
                    break
    raise HTTPException(401, "Authentication required.", headers={"WWW-Authenticate": "Basic"})


def require_admin(role: str = Depends(require_user)):
    if role != "admin":
        raise HTTPException(403, "Administrator access required.")
