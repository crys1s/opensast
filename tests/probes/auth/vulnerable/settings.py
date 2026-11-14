# Django / Flask settings and views: session, CSRF and SAML (expect: lines must be reported)
from datetime import timedelta
import jwt
from flask import Flask, make_response

app = Flask(__name__)
app.config["WTF_CSRF_ENABLED"] = False                     # expect: SAST-AUTHZ-001
SESSION_COOKIE_SAMESITE = "None"                           # expect: SAST-SESS-002
SESSION_COOKIE_AGE = 60 * 60 * 24 * 90                     # expect: SAST-JWT-004
PERMANENT_SESSION_LIFETIME = timedelta(days=365)           # expect: SAST-JWT-004
SECRET = "change-me"                                       # expect: SAST-SECRET-001

SAML_SETTINGS = {
    "strict": False,                                       # expect: SAST-SAML-001
    "idp": {"entityId": "https://idp.example.com"},
    "security": {"wantAssertionsSigned": False},           # expect: SAST-SAML-001
}


def issue(user_id):
    return jwt.encode({"sub": user_id}, SECRET, algorithm="HS256")   # expect: SAST-JWT-002


def login(request):
    resp = make_response("ok")
    resp.set_cookie("sessionid", request.args["s"])         # expect: SAST-CONF-004, SAST-CONF-007
    return resp


def register(request):
    password = request.form["password"]
    if len(password) < 6:                                  # expect: SAST-AUTH-002
        return "too short"
    User.objects.create(**request.POST)                    # expect: SAST-INTEG-004
