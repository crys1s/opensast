import os
from datetime import datetime, timedelta
import jwt

JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)


def issue(user):
    return jwt.encode({"sub": user.id, "exp": datetime.utcnow() + timedelta(minutes=15)}, os.environ["JWT_SECRET"],
                      algorithm="HS256")


def check(t):
    return jwt.decode(t, os.environ["JWT_SECRET"], algorithms=["HS256"], audience="api")
