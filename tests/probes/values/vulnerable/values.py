import subprocess
import tempfile

import duckdb
from flask import request

from app.state import session_store


def sql_string(value):
    return "'" + str(value) + "'"


def upload():
    with tempfile.NamedTemporaryFile(prefix=request.args["p"], delete=False) as tmp:
        tmp.write(b"x")
    return open(tmp.name).read()  # expect: SAST-PATH-001


def content():
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(request.data)
        text = tmp.read()
    subprocess.run(text, shell=True)  # expect: SAST-CMDI-001


def fallback():
    path = session_store.get("path", request.args["id"])
    return open(path).read()  # expect: SAST-PATH-001


def tables(connection, table):
    connection.execute(f"DELETE FROM {table} WHERE old")  # expect: SAST-SQLI-002


def quoted(connection, name):
    connection.execute(f"SELECT * FROM t WHERE name = {sql_string(name)}")  # expect: SAST-SQLI-002
