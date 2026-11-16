# PyJWT: header fields used before verification (expect: lines must be reported)
import jwt
import requests


def key_for(db, token):
    kid = jwt.get_unverified_header(token)["kid"]
    row = db.execute(f"SELECT pem FROM signing_keys WHERE kid = '{kid}'").fetchone()  # expect: SAST-JWT-006
    return row[0]


def keys_from(token):
    header = jwt.get_unverified_header(token)
    return requests.get(header["jku"]).json()  # expect: SAST-JWT-006


def callback_ok(client, redirect_uri):
    return redirect_uri.startswith(client.redirect_base)  # expect: SAST-OAUTH-002
