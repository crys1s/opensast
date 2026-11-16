from flask import Flask, request, jsonify
from flask_login import login_required, current_user

from models import Invoice, db

app = Flask(__name__)


@app.route("/account")
@login_required
def account():
    return jsonify(name=current_user.name)


@app.route("/login", methods=["POST"])
def login():
    return do_login(request.form["user"], request.form["password"])


@app.post("/invoices")
def create_invoice():
    db.session.add(Invoice(amount=request.json["amount"]))
    db.session.commit()
    return "", 201


@app.get("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    return jsonify(Invoice.query.get(invoice_id).to_dict())


@app.route("/admin/purge", methods=["POST"])
@login_required
def purge():
    Invoice.query.delete()
    return "", 204
@app.post("/profile/update")
@login_required
def update_profile():
    user = User.query.get(request.form["user_id"])
    user.email = request.form["email"]
    db.session.commit()
    return "", 204
