import os

from flask import Flask, request
from fastapi.staticfiles import StaticFiles

app = Flask(__name__, static_folder="static")
assets = StaticFiles(directory="public")

X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
PUBLIC_URL = os.environ["PUBLIC_URL"]


@app.post("/forgot")
def forgot_password():
    token = make_token(request.form["email"])
    link = f"{PUBLIC_URL}/reset/{token}"
    send_mail(request.form["email"], link)
    return "sent"


@app.get("/whoami")
def whoami():
    return f"you reached {request.host}"
