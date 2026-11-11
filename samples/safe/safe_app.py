"""The same features written safely; the scanner should report nothing here."""
import hashlib
import html
import os
import secrets
import shlex
import sqlite3
import subprocess

import yaml
from flask import Flask, abort, jsonify, render_template, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
SECRET_KEY = os.environ["SECRET_KEY"]
PASSWORD_PLACEHOLDER = "changeme"


@app.route("/user")
def user():
    uid = int(request.args.get("id", "0"))
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return jsonify(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.form["host"]
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/ping2")
def ping2():
    host = shlex.quote(request.form["host"])
    return subprocess.check_output("ping -c 1 " + host, shell=True)  # nosec - quoted


@app.route("/files/<name>")
def download(name):
    path = os.path.join("/srv/uploads", secure_filename(name))
    with open(path) as fh:
        return fh.read()


@app.route("/hello")
def hello():
    name = html.escape(request.args.get("name", ""))
    return f"<h1>Hello {name}</h1>"


@app.route("/page")
def page():
    return render_template("page.html", name=request.args.get("name"))


@app.route("/load", methods=["POST"])
def load():
    return jsonify(yaml.safe_load(request.form["cfg"]))


def make_token():
    session_token = secrets.token_hex(32)
    return hashlib.sha256(session_token.encode()).hexdigest()


def checksum(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
