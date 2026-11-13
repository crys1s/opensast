import hashlib
import time

from flask import Flask, make_response

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    resp = make_response("ok")
    resp.set_cookie("session_id", hashlib.md5(str(time.time()).encode()).hexdigest())  # expect: SAST-SESS-001
    return resp
