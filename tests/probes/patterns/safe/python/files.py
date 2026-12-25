import os

from flask import request

BASE = os.path.abspath("data")


def early_return():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if p != BASE and not p.startswith(BASE + os.sep):
        return ""
    return open(p).read()


def inside():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if p == BASE or p.startswith(BASE + os.sep):
        return open(p).read()
    return ""
