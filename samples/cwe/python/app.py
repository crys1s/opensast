"""Deliberately vulnerable Flask app: one example per CWE on the Mend list for Python."""
import getpass
import hashlib
import logging
import os
import pickle
import re
import smtplib
import socket
import ssl
import subprocess
import tempfile
import time

import ldap
import memcache
import requests
import yaml
from Crypto.Cipher import DES
from flask import Flask, make_response, redirect, render_template_string, request
from lxml import etree
from pymongo import MongoClient

app = Flask(__name__)
log = logging.getLogger(__name__)
mc = memcache.Client(["127.0.0.1:11211"])
db = MongoClient().shop
DB_PASSWORD = "hunter2-prod"                                       # CWE-798


@app.route("/file")
def read_file():
    return open(os.path.join("/srv/data", request.args["name"])).read()     # CWE-22


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c1 " + request.args["host"], shell=True)  # CWE-78


@app.route("/hello")
def hello():
    return make_response("<h1>Hello " + request.args["name"] + "</h1>")    # CWE-79


@app.route("/user")
def user(cursor):
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % request.args["id"])  # CWE-89


@app.route("/ldap")
def ldap_lookup(conn):
    conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(uid=" + request.args["uid"] + ")")  # CWE-90


@app.route("/calc")
def calc():
    return str(eval(request.args["expr"]))                               # CWE-94


@app.route("/lang")
def lang():
    resp = make_response("ok")
    resp.headers["Content-Language"] = request.args["lang"]              # CWE-113
    resp.set_cookie("session", "abc", secure=False)                      # CWE-614
    return resp


@app.route("/login", methods=["POST"])
def login():
    log.info("login attempt for %s", request.form["user"])               # CWE-117
    try:
        return do_login()
    except Exception as exc:
        return str(exc), 500                                             # CWE-209


def do_login():
    password = getpass.getpass()                                         # CWE-244
    requests.get("https://internal.example.net", verify=False)          # CWE-295
    DES.new(os.urandom(8), DES.MODE_ECB)                                 # CWE-327
    return hashlib.md5(password.encode()).hexdigest()                    # CWE-328


def write_cache():
    with open("/tmp/report.txt", "w") as fh:                             # CWE-377
        fh.write(tempfile.mktemp())
    os.chmod("/srv/data/report.txt", 0o777)                              # CWE-732


@app.route("/wait")
def wait():
    time.sleep(int(request.args["seconds"]))                             # CWE-400


@app.route("/buy", methods=["POST"])
def buy():
    price = request.form["price"]                                        # CWE-472
    return f"charged {price}"


@app.route("/load", methods=["POST"])
def load():
    return pickle.loads(request.data)                                    # CWE-502


@app.route("/go")
def go():
    return redirect(request.args["next"])                                # CWE-601


@app.route("/xml", methods=["POST"])
def xml():
    parser = etree.XMLParser(resolve_entities=True)                      # CWE-611
    doc = etree.fromstring(request.data, parser)
    return str(doc.xpath("//user[@name='" + request.args["n"] + "']"))   # CWE-643


def legacy(host):
    return ssl.wrap_socket(socket.socket())                              # CWE-676


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"]).text                        # CWE-918


@app.route("/connect")
def connect():
    return socket.create_connection((request.args["host"], 25))          # CWE-941


@app.route("/notify")
def notify():
    smtplib.SMTP("localhost").sendmail("shop@example.com", request.args["to"], "hi")  # CWE-20 (mail relay)
    mc.set(request.args["key"], "v")                                     # CWE-20 (memcache injection)


@app.route("/search", methods=["POST"])
def search():
    return str(list(db.products.find(request.get_json())))               # CWE-943


@app.route("/grep")
def grep():
    return str(re.search(request.args["pattern"], "text"))               # CWE-1333


@app.route("/greet")
def greet():
    return render_template_string("Hello " + request.args["name"])       # CWE-1336
