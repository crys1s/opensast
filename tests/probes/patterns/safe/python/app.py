import hashlib
import smtplib

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
sources = {}


def _check_auth(request):
    if request.headers.get("x-api-key") != app.state.key:
        raise RuntimeError("no")


@app.get("/billing")
def billing(request: Request):
    _check_auth(request)
    return {}


@app.get("/orders")
def orders(request: Request):
    _check_auth(request)
    return {}


@app.post("/orders")
def add_order(request: Request, body: dict):
    _check_auth(request)
    app.state.db.save(body)
    return {}


@app.api_route("/{path:path}", methods=["GET", "POST", "DELETE"])
def fallback(path=""):
    return JSONResponse({"detail": "Not Found"}, status_code=404)


def derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)


def cache_name(url: str) -> str:
    return hashlib.md5(url.encode()).hexdigest() + ".svg"


def notify(text):
    with smtplib.SMTP("localhost", 2525) as mail:
        mail.sendmail("a@example.com", ["b@example.com"], text)


sources["api_key"] = "default"
