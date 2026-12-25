import hashlib
import smtplib

from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/billing")
def billing(request: Request):
    _check_auth(request)
    return {}


@app.get("/orders")
def orders(request: Request):
    _check_auth(request)
    return {}


@app.post("/orders")  # expect: SAST-ACL-002
def add_order(request: Request, body: dict):
    _check_input(body)
    app.state.db.save(body)
    return {}


def derive(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()  # expect: SAST-CRYPTO-013


def reset_token(email: str) -> str:
    return hashlib.md5(email.encode()).hexdigest()  # expect: SAST-CRYPTO-001


def notify(text):
    with smtplib.SMTP("mail.example.com") as mail:  # expect: SAST-NET-001
        mail.sendmail("a@example.com", ["b@example.com"], text)
