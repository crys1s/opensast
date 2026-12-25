import os

from flask import Flask, request

app = Flask(__name__)


def abort(code):
    print(code)


@app.route("/own")
def own():
    c = request.args.get("c")
    if c not in ("ls", "pwd"):
        abort(400)
    os.system(c)  # expect: SAST-CMDI-001
