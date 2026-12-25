import os
from flask import Flask, request

app = Flask(__name__)


def apply(fn, v):
    return fn(v)


def each(v, fn):
    fn(v)


@app.route("/a")
def a():
    apply(os.system, request.args.get("c"))  # expect: SAST-CMDI-001


@app.route("/b")
def b():
    each(request.args.get("c"), lambda x: os.system(x))  # expect: SAST-CMDI-001
