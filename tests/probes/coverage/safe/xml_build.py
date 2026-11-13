from flask import Flask, request
from xml.etree import ElementTree
from xml.sax.saxutils import escape

app = Flask(__name__)


@app.route("/x", methods=["POST"])
def x():
    name = request.form["name"]
    doc = ElementTree.fromstring(f"<user><name>{escape(name)}</name><role>user</role></user>")
    ElementTree.fromstring(request.get_data())
    user = ElementTree.Element("user")
    ElementTree.SubElement(user, "name").text = name
    return doc.tag
