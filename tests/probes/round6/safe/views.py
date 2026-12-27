from flask import Flask, Response, redirect, request
app = Flask(__name__)


def _local_redirect(target):
    if not target:
        target = "start"
    return redirect("/items/" + target)


def _csv(text):
    return Response(text, mimetype="text/csv")


@app.route("/go")
def go():
    return _local_redirect(request.args["next"])


@app.route("/csv")
def export():
    return _csv(request.args["row"])
