import os

from flask import request

BASE = os.path.abspath("data")


def wrong_way_round():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if p != BASE and p.startswith(BASE + os.sep):
        return ""
    return open(p).read()  # expect: SAST-PATH-001


def one_half_proves_nothing():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if p.startswith(BASE + os.sep) or request.args.get("raw"):
        return open(p).read()  # expect: SAST-PATH-001
    return ""


def compared_with_input():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if p == request.args["g"] or p.startswith(BASE + os.sep):
        return open(p).read()  # expect: SAST-PATH-001
    return ""
