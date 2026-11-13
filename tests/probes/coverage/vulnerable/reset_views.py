from flask import Flask, request
from fastapi.staticfiles import StaticFiles

app = Flask(__name__, static_folder=".")  # expect: SAST-CONF-009
assets = StaticFiles(directory=".")  # expect: SAST-CONF-009

X_FRAME_OPTIONS = "ALLOWALL"  # expect: SAST-HDR-001
SECURE_CONTENT_TYPE_NOSNIFF = False  # expect: SAST-HDR-002
DATA_UPLOAD_MAX_MEMORY_SIZE = None  # expect: SAST-DOS-003


@app.post("/forgot")
def forgot_password():
    token = make_token(request.form["email"])
    link = f"{request.host_url}reset/{token}"  # expect: SAST-RESET-001
    send_mail(request.form["email"], link)
    return "sent"
