# The same settings and views, done safely: nothing here may be reported
import os
from datetime import timedelta
import jwt
from flask import Flask, make_response

app = Flask(__name__)
app.config["WTF_CSRF_ENABLED"] = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 60 * 60 * 8
PERMANENT_SESSION_LIFETIME = timedelta(days=1)

SAML_SETTINGS = {
    "strict": True,
    "idp": {"entityId": "https://idp.example.com"},
    "security": {"wantAssertionsSigned": True},
}


def issue(user_id):
    return jwt.encode({"sub": user_id}, os.environ["JWT_KEY"], algorithm="HS256")


def login(request):
    resp = make_response("ok")
    resp.set_cookie("sessionid", request.args["s"], secure=True, httponly=True, samesite="Lax")
    return resp


def register(request):
    password = request.form["password"]
    if len(password) < 12:
        return "too short"
    form = SignupForm(request.POST)
    if form.is_valid():
        form.save()
