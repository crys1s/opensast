import os

from fastapi import FastAPI
from flask import Flask, abort, request

app = Flask(__name__)
api = FastAPI()


@app.route("/caught")
def caught():
    c = request.args.get("c")
    try:
        if c not in ("ls", "pwd"):
            abort(400)
    except Exception:
        pass
    os.system(c)  # expect: SAST-CMDI-001


@app.route("/stored")
def stored():
    d = {"a": request.args.get("c")}
    os.system(d.get(request.args.get("k"), "ls"))  # expect: SAST-CMDI-001


@app.route("/default")
def default():
    d = {"a": "ls"}
    os.system(d.get("b", request.args.get("c")))  # expect: SAST-CMDI-001


@app.route("/n/<n>")
def flask_ignores_annotations(n: int):
    os.system("id %s" % n)  # expect: SAST-CMDI-001


@api.get("/m")
def text(n: str):
    os.system("id %s" % n)  # expect: SAST-CMDI-001
