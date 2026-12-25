import os
import sqlite3
from uuid import UUID

from fastapi import FastAPI
from flask import Flask, abort, request

app = Flask(__name__)
api = FastAPI()
ALLOWED = {"a": "ls", "b": "pwd"}


@app.route("/abort")
def checked():
    c = request.args.get("c")
    if c not in ("ls", "pwd"):
        abort(400)
    os.system(c)


@app.route("/get")
def lookup():
    os.system(ALLOWED.get(request.args.get("c"), "ls"))


@app.route("/n/<int:n>")
def converted(n):
    sqlite3.connect("x").execute("SELECT * FROM t WHERE id=%s" % n)


@api.get("/m")
def validated(n: int, u: UUID, o: "int | None" = None):
    sqlite3.connect("x").execute("SELECT * FROM t WHERE id=%s AND u='%s' AND o=%s" % (n, u, o))
