import argparse
import math
import os
import subprocess
import tempfile

import duckdb
from flask import request, send_file

from app.state import session_store

TABLES = ("logs", "events")


def sql_string(value):
    return "'" + str(value).replace("'", "''") + "'"


def upload():
    data = request.files["f"].read()
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(data)
    subprocess.run(["tshark", "-r", tmp.name])
    return open(tmp.name).read()


def stored():
    session = session_store.get(request.args["id"])
    return open(session.path).read()


def tables(connection):
    for table in TABLES:
        connection.execute(f"DELETE FROM {table} WHERE old")


def main():
    args = argparse.ArgumentParser().parse_args()
    connection = duckdb.connect()
    connection.execute(f"SET threads={max(1, int(os.environ.get('N', '4')))}")
    connection.execute(f"SELECT * FROM read_csv({sql_string(args.input)}) LIMIT {math.ceil(args.n)}")
