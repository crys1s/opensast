import os
from flask import Flask, request

app = Flask(__name__)


def apply(fn, v):
    return fn(v)


def each(v, fn):
    fn(v)


@app.route("/a")
def a():
    apply(os.system, "ls -l")
    apply(print, request.args.get("c"))


@app.route("/b")
def b():
    each(request.args.get("c"), lambda x: print(x))
    each("ls", lambda x: os.system(x))
