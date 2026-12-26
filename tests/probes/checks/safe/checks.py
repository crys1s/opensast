import os
import re

from flask import request

NAME = re.compile(r"^[a-z0-9_]+$")
KINDS = {"day": "daily", "week": "weekly"}


def name_ok(name):
    return bool(NAME.match(name))


def check_name(name):
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise ValueError(name)


def a():
    n = request.args["n"]
    if not name_ok(n):
        return
    os.system("ls " + n)


def b():
    n = request.args["n"]
    check_name(n)
    os.system("ls " + n)
