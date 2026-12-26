import os
import re

from flask import request

NAME = re.compile(r"[a-z0-9_]+")


def name_ok(name):
    return bool(NAME.search(name))


def check_name(name):
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise ValueError(name)


def a():
    n = request.args["n"]
    if not name_ok(n):
        return
    os.system("ls " + n)  # expect: SAST-CMDI-001


def b():
    n = request.args["n"]
    try:
        check_name(n)
    except ValueError:
        os.system("ls " + n)  # expect: SAST-CMDI-001


def c():
    n = request.args["n"]
    if request.args.get("fast"):
        check_name(n)
    os.system("ls " + n)  # expect: SAST-CMDI-001
