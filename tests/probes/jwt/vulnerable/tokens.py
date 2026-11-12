import os
from datetime import datetime, timedelta
import jwt

JWT_ACCESS_TOKEN_EXPIRES = timedelta(days=90)
SIMPLE_JWT = {"ACCESS_TOKEN_LIFETIME": timedelta(days=365), "SIGNING_KEY": "insecure-signing-key"}


def issue(user):
    return jwt.encode({"sub": user.id, "password": user.pw, "exp": datetime.utcnow() + timedelta(days=400)}, "secret123",
                      algorithm="HS256")


def check(t):
    return jwt.decode(t, os.getenv("JWT_SECRET", "fallback"), options={"verify_aud": False})


def check2(t, k):
    return jwt.decode(t, k, algorithms=["HS256", "RS256"])
