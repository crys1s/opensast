"""Opt-in live verification of found credentials (``--verify``).

Each verifier makes one read-only request to the provider's own API with the credential
and maps the response to:

* ``verified`` - the provider accepted it: the credential is live, rotate it now.
* ``invalid``  - the provider rejected it (revoked, rotated, or never real).
* ``unknown``  - the check could not decide (network error, rate limit, unexpected status).

Verification sends the secret to the provider it belongs to and nowhere else. Requests use
only documented "who am I" / list endpoints, and never create, change or send anything.
The exception is the Slack webhook check, which posts an empty payload that Slack rejects
without delivering a message, as TruffleHog does. Nothing is sent unless ``--verify`` is
given.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

from .scanner import SecretHit

TIMEOUT = 10
USER_AGENT = "opensast-secret-verifier/0.4.0"

Response = Tuple[int, bytes]     # (status, body); status 0 = network error


def _http(method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None) -> Response:
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536) if e.fp else b""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, b""


# Tests replace this with a fake; nothing else should call _http directly.
transport: Callable[..., Response] = _http


def _basic(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def _json(body: bytes) -> dict:
    try:
        v = json.loads(body.decode("utf-8", "replace"))
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _by_status(status: int, ok=(200,), bad=(401,), detail: str = "") -> Tuple[str, str]:
    if status in ok:
        return "verified", detail
    if status in bad:
        return "invalid", f"HTTP {status}"
    return "unknown", "network error" if status == 0 else f"HTTP {status}"


def _bearer(url: str, token: str, ok=(200,), bad=(401,), extra_headers=None, who: Optional[str] = None):
    status, body = transport("GET", url, {"Authorization": f"Bearer {token}", **(extra_headers or {})})
    detail = ""
    if status in ok and who:
        detail = str(_json(body).get(who, "") or "")
    return _by_status(status, ok, bad, detail)


# ---------------------------------------------------------------------------------------------
# Provider verifiers: (hit) -> (status, detail)
# ---------------------------------------------------------------------------------------------

def github(h):
    status, body = transport("GET", "https://api.github.com/user", {"Authorization": f"token {h.secret}",
                                                                   "Accept": "application/vnd.github+json"})
    return _by_status(status, detail=f"login: {_json(body).get('login', '')}" if status == 200 else "")


def gitlab(h):
    status, body = transport("GET", "https://gitlab.com/api/v4/user", {"PRIVATE-TOKEN": h.secret})
    return _by_status(status, bad=(401, 403), detail=f"user: {_json(body).get('username', '')}" if status == 200 else "")


def slack(h):
    status, body = transport("POST", "https://slack.com/api/auth.test", {"Authorization": f"Bearer {h.secret}"}, b"")
    data = _json(body)
    if status == 200 and data.get("ok"):
        return "verified", f"team: {data.get('team', '')}, user: {data.get('user', '')}"
    if status == 200 and data.get("error") in ("invalid_auth", "account_inactive", "token_revoked", "token_expired",
                                               "not_authed"):
        return "invalid", data.get("error")
    return _by_status(status, ok=(), bad=())


def slack_webhook(h):
    # An empty JSON object is rejected with "invalid_payload"/"no_text" by a live webhook and
    # 403/404 by a dead one; no message is delivered either way.
    status, body = transport("POST", h.secret, {"Content-Type": "application/json"}, b"{}")
    text = body.decode("utf-8", "replace")
    if status in (400, 200) and ("invalid_payload" in text or "no_text" in text or "missing_text" in text):
        return "verified", ""
    return _by_status(status, ok=(), bad=(403, 404, 410))


def discord_webhook(h):
    status, body = transport("GET", h.secret)  # GET only reads the webhook's metadata
    return _by_status(status, bad=(401, 404), detail=f"channel: {_json(body).get('channel_id', '')}" if status == 200 else "")


def telegram(h):
    status, body = transport("GET", f"https://api.telegram.org/bot{h.secret}/getMe")
    data = _json(body).get("result") or {}
    return _by_status(status, bad=(401, 404), detail=f"bot: @{data.get('username', '')}" if status == 200 else "")


def stripe(h):
    status, _ = transport("GET", "https://api.stripe.com/v1/charges?limit=1", {"Authorization": _basic(h.secret, "")})
    # 403 = a live restricted key without permission for this endpoint
    return _by_status(status, ok=(200, 403))


def openai(h):
    return _bearer("https://api.openai.com/v1/models", h.secret, ok=(200, 403, 429))


def anthropic(h):
    status, _ = transport("GET", "https://api.anthropic.com/v1/models",
                          {"x-api-key": h.secret, "anthropic-version": "2023-06-01"})
    return _by_status(status, ok=(200, 403, 429))


def huggingface(h):
    return _bearer("https://huggingface.co/api/whoami-v2", h.secret, who="name")


def replicate(h):
    return _bearer("https://api.replicate.com/v1/account", h.secret, who="username")


def groq(h):
    return _bearer("https://api.groq.com/openai/v1/models", h.secret, ok=(200, 429))


def sendgrid(h):
    return _bearer("https://api.sendgrid.com/v3/scopes", h.secret, bad=(401, 403))


def npm(h):
    return _bearer("https://registry.npmjs.org/-/whoami", h.secret, who="username")


def digitalocean(h):
    return _bearer("https://api.digitalocean.com/v2/account", h.secret)


def linear(h):
    status, _ = transport("POST", "https://api.linear.app/graphql",
                          {"Authorization": h.secret, "Content-Type": "application/json"},
                          b'{"query":"{ viewer { id } }"}')
    return _by_status(status, bad=(400, 401))


def notion(h):
    return _bearer("https://api.notion.com/v1/users/me", h.secret, extra_headers={"Notion-Version": "2022-06-28"})


def postman(h):
    status, _ = transport("GET", "https://api.getpostman.com/me", {"X-Api-Key": h.secret})
    return _by_status(status)


def sentry(h):
    return _bearer("https://sentry.io/api/0/organizations/", h.secret, bad=(401, 403))


def datadog(h):
    status, body = transport("GET", "https://api.datadoghq.com/api/v1/validate", {"DD-API-KEY": h.secret})
    if status == 200 and _json(body).get("valid"):
        return "verified", ""
    return _by_status(status, ok=(), bad=(403,))


def mailchimp(h):
    dc = h.secret.rsplit("-", 1)[-1]
    status, _ = transport("GET", f"https://{dc}.api.mailchimp.com/3.0/", {"Authorization": _basic("opensast", h.secret)})
    return _by_status(status)


def twilio(h):
    sid = h.companions.get("sid")
    if not sid:
        return "unknown", "account SID not found next to the token"
    status, _ = transport("GET", f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json",
                          {"Authorization": _basic(sid, h.secret)})
    return _by_status(status)


def aws(h):
    """STS GetCallerIdentity, signed with SigV4. It needs no IAM permissions and changes nothing."""
    secret = h.companions.get("aws_secret")
    if not secret:
        return "unknown", "secret access key not found next to the key ID"
    host, region, service = "sts.amazonaws.com", "us-east-1", "sts"
    body = b"Action=GetCallerIdentity&Version=2011-06-15"
    now = _dt.datetime.now(_dt.timezone.utc)
    amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    headers = {"content-type": "application/x-www-form-urlencoded; charset=utf-8", "host": host, "x-amz-date": amz_date}
    signed = ";".join(sorted(headers))
    canonical = "\n".join(["POST", "/", "", "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed,
                           hashlib.sha256(body).hexdigest()])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret).encode()
    for part in (date, region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={h.secret}/{scope}, SignedHeaders={signed}, Signature={sig}"
    status, resp = transport("POST", f"https://{host}/", {**{k: v for k, v in headers.items() if k != "host"},
                                                          "Authorization": auth}, body)
    text = resp.decode("utf-8", "replace")
    if status == 200:
        arn = text.split("<Arn>")[1].split("</Arn>")[0] if "<Arn>" in text else ""
        return "verified", f"arn: {arn}"
    if status == 403 and ("InvalidClientTokenId" in text or "SignatureDoesNotMatch" in text):
        return "invalid", "InvalidClientTokenId" if "InvalidClientTokenId" in text else "SignatureDoesNotMatch"
    return _by_status(status, ok=(), bad=())


VERIFIERS: Dict[str, Callable[[SecretHit], Tuple[str, str]]] = {
    f.__name__: f for f in (
        aws, github, gitlab, slack, slack_webhook, discord_webhook, telegram, stripe, openai, anthropic,
        huggingface, replicate, groq, sendgrid, npm, digitalocean, linear, notion, postman, sentry, datadog,
        mailchimp, twilio,
    )
}


def verify_all(hits: List[SecretHit], workers: int = 8) -> None:
    """Verify hits in place. Each distinct credential is sent at most once."""
    todo: Dict[tuple, List[SecretHit]] = {}
    for h in hits:
        if h.detector.verifier in VERIFIERS:
            key = (h.detector.verifier, h.secret, tuple(sorted(h.companions.items())))
            todo.setdefault(key, []).append(h)
        else:
            h.verification_detail = "no live check exists for this detector"

    def run(key):
        try:
            return key, VERIFIERS[key[0]](todo[key][0])
        except Exception as exc:  # a verifier bug must not abort the scan
            return key, ("unknown", f"verifier error: {type(exc).__name__}")

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for key, (status, detail) in pool.map(run, list(todo)):
            for h in todo[key]:
                h.verification, h.verification_detail = status, detail
