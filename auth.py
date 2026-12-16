import os
import hashlib
import hmac
import secrets
import json
from datetime import datetime, timezone, timedelta
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt

bearer = HTTPBearer(auto_error=False)

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()
    return salt + ":" + digest

def authenticate(username, password):
    try:
        users = json.loads(os.getenv("SOC_USERS_JSON", "{}"))
        if not isinstance(users, dict):
            return None
        user = users.get(username)
        if not isinstance(user, dict):
            return None
        stored = user["password_hash"]
        if not hmac.compare_digest(stored, password_hash(password, stored.split(":")[0])):
            return None
        if user["role"] not in ("admin","analyst","viewer"):
            return None
        return {"sub":username,"role":user["role"]}
    except (ValueError, KeyError, TypeError):
        return None

def secret():
    key = os.getenv("SOC_JWT_SECRET", "")
    if len(key) < 32:
        raise HTTPException(503,"Authentication not configured")
    return key

def token_for(user):
    now = datetime.now(timezone.utc)
    return jwt.encode({**user,"iat":now,"exp":now+timedelta(minutes=30),"aud":"soc-api"},secret(),algorithm="HS256")

def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not credentials:
        raise HTTPException(401,"Authentication required",headers={"WWW-Authenticate":"Bearer"})
    try:
        claims = jwt.decode(credentials.credentials,secret(),algorithms=["HS256"],audience="soc-api",options={"require":["exp","iat","sub","role"]})
        user = json.loads(os.getenv("SOC_USERS_JSON","{}")).get(claims["sub"])
        if not user or user["role"] != claims["role"] or claims["role"] not in ("admin","analyst","viewer"):
            raise ValueError("Invalid user")
        return claims
    except (jwt.InvalidTokenError,ValueError,KeyError,TypeError):
        raise HTTPException(401,"Invalid token",headers={"WWW-Authenticate":"Bearer"})

def writer(user=Depends(current_user)):
    if user["role"] not in ("admin","analyst"):
        raise HTTPException(403,"Insufficient permissions")
    return user
