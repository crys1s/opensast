import os
import sqlite3


def find_user(sql):
    conn = sqlite3.connect("app.db")
    rows = conn.execute(sql).fetchall()
    return str(rows)


def build_cmd(name):
    return "tar czf /tmp/report.tgz /reports/" + name


def run_report(name):
    cmd = build_cmd(name)
    os.system(cmd)


def connect():
    return sqlite3.connect("app.db", timeout=5)


DB_URL = "postgresql://admin:hunter2pass@db.internal:5432/prod"
