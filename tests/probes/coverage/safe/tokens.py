import secrets
import time

from flask import Flask, make_response

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    resp = make_response("ok")
    resp.set_cookie("session_id", secrets.token_urlsafe(32) + str(time.time()), secure=True, httponly=True)
    resp.set_cookie("last_visit", str(time.time()), secure=True, httponly=True)
    return resp
