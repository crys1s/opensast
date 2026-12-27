from flask import Flask, redirect, request
app = Flask(__name__)


def _greeting(name):
    return "<p>" + name + "</p>"


def _mixed(name):
    if name == "home":
        return redirect("/")
    return "<p>" + name + "</p>"


@app.route("/hello")
def hello():
    return _greeting(request.args["name"])  # expect: SAST-XSS-001


@app.route("/mixed")
def mixed():
    return _mixed(request.args["name"])  # expect: SAST-XSS-001


@app.route("/slash")
def slash():
    return redirect("/" + request.args["next"])  # expect: SAST-REDIR-001
