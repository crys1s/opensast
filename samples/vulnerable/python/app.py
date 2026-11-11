"""Deliberately vulnerable Flask app used to test the scanner. Do not deploy."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request

from db_helpers import find_user, run_report

app = Flask(__name__)
SECRET_KEY = "s3cr3t-Pa55w0rd-2024"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


@app.route("/user")
def user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)          # SQL injection
    return str(cur.fetchall())


@app.route("/search")
def search():
    term = request.args.get("q", "")
    query = f"SELECT * FROM items WHERE name LIKE '%{term}%'"
    if len(term) > 3:
        query = query + " LIMIT 10"
    return find_user(query)                                           # SQLi via helper module


@app.route("/ping")
def ping():
    host = request.form["host"]
    return subprocess.check_output("ping -c 1 " + host, shell=True)  # command injection


@app.route("/files/<name>")
def download(name):
    path = os.path.join("/srv/uploads", name)
    with open(path) as fh:                                             # path traversal (route param)
        return fh.read()


@app.route("/calc")
def calc():
    expr = request.args["expr"]
    return str(eval(expr))                                             # code injection


@app.route("/load", methods=["POST"])
def load():
    data = request.get_data()
    obj = pickle.loads(data)                                           # unsafe deserialisation
    cfg = yaml.load(request.form["cfg"])                               # unsafe yaml
    return str(obj) + str(cfg)


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url, verify=False).text                        # SSRF + TLS off


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return f"<h1>Hello {name}</h1>"                                    # reflected XSS


@app.route("/tpl")
def tpl():
    return render_template_string(request.args.get("t"))               # SSTI


@app.route("/next")
def next_page():
    return redirect(request.args.get("next"))                          # open redirect


@app.route("/report")
def report():
    run_report(request.args.get("name"))                               # cmd injection two hops deep
    return "ok"


def make_token():
    session_token = str(random.random())                               # insecure random
    return hashlib.md5(session_token.encode()).hexdigest()             # weak hash


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
