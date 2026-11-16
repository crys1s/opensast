from flask import Flask, request, jsonify, abort
from flask_limiter import Limiter
from flask_login import login_required, current_user

from models import Invoice, db

app = Flask(__name__)
limiter = Limiter(app)


@app.route("/account")
@login_required
def account():
    return jsonify(name=current_user.name)


@app.route("/login", methods=["POST"])
@limiter.limit("5/minute")
def login():
    return do_login(request.form["user"], request.form["password"])


@app.post("/invoices")
@login_required
def create_invoice():
    db.session.add(Invoice(amount=request.json["amount"], owner_id=current_user.id))
    db.session.commit()
    return "", 201


@app.get("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    return jsonify(Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404().to_dict())


@app.route("/admin/purge", methods=["POST"])
@login_required
def purge():
    if not current_user.is_admin:
        abort(403)
    Invoice.query.delete()
    return "", 204
@app.post("/profile/update")
@login_required
def update_profile():
    user = User.query.get(request.form["user_id"])
    if user.id != current_user.id:
        abort(403)
    user.email = request.form["email"]
    db.session.commit()
    return "", 204
