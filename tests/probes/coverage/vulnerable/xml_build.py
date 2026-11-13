from flask import Flask, request
from xml.etree import ElementTree

app = Flask(__name__)


@app.route("/x", methods=["POST"])
def x():
    name = request.form["name"]
    doc = ElementTree.fromstring(f"<user><name>{name}</name><role>user</role></user>")  # expect: SAST-XMLI-001
    xml = "<user><name>" + name + "</name></user>"
    ElementTree.fromstring(xml)  # expect: SAST-XMLI-001
    return doc.tag
