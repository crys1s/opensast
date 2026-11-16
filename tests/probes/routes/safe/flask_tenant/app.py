from flask import Flask, jsonify
from flask_login import login_required, current_user

from models import Invoice

app = Flask(__name__)


@app.get("/invoices")
@login_required
def list_invoices():
    rows = Invoice.query.filter_by(tenant_id=current_user.tenant_id).all()
    return jsonify([r.to_dict() for r in rows])


@app.get("/invoices/overdue")
@login_required
def overdue():
    rows = Invoice.query.filter_by(tenant_id=current_user.tenant_id, overdue=True).all()
    return jsonify([r.to_dict() for r in rows])


@app.get("/invoices/export")
@login_required
def export():
    rows = Invoice.query.filter_by(tenant_id=current_user.tenant_id, status="open").all()
    return jsonify([r.to_dict() for r in rows])
