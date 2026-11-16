# The same code, done safely: nothing here may be reported
import jwt

JWKS_URL = "https://login.example.com/.well-known/jwks.json"
jwks = jwt.PyJWKClient(JWKS_URL)


def key_for(db, token):
    kid = jwt.get_unverified_header(token)["kid"]
    row = db.execute("SELECT pem FROM signing_keys WHERE kid = ?", (kid,)).fetchone()
    return row[0]


def keys_from(token):
    return jwks.get_signing_key_from_jwt(token).key


def callback_ok(client, redirect_uri):
    return redirect_uri in client.redirect_uris
