"""Secret detectors, in the style of TruffleHog.

Each detector has:

* ``keywords`` - cheap lower-case substrings. A chunk of text is only matched against a
  detector's regex if one of its keywords occurs in it (TruffleHog's Aho-Corasick prefilter).
  This keeps hundreds of regexes fast on large repositories and histories.
* ``pattern`` - the regex. The ``secret`` group (or group 1) is the credential itself.
* ``companions`` - other values a credential needs to be usable or verified, searched for in
  the same chunk (an AWS secret key next to its access key ID, a Mailchimp key's datacenter).
* ``verifier`` - name of a function in :mod:`sast.secrets.verify` that checks, with
  ``--verify``, whether the credential is live.
* ``min_entropy`` - Shannon entropy (bits per character) the secret must reach; filters
  out words and repeated characters.

Custom detectors can be loaded from JSON with ``--detectors-config`` (see ``load_custom``).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple

from ..models import Severity

SIG = "SAST-SECRET-002"      # recognisable provider credential
GENERIC = "SAST-SECRET-001"  # password / generic token / credentials in URL
KEY = "SAST-SECRET-003"      # private key material
DEFAULT = "SAST-SECRET-004"  # a password left at a vendor or framework default


@dataclass(frozen=True)
class Detector:
    name: str
    keywords: Tuple[str, ...]
    pattern: Pattern
    rule_id: str = SIG
    min_entropy: float = 0.0
    verifier: Optional[str] = None
    companions: Tuple[Tuple[str, Pattern], ...] = ()
    severity: Optional[Severity] = None
    custom: bool = False

    def secret_of(self, m: "re.Match") -> str:
        return m.group("secret") if "secret" in self.pattern.groupindex else m.group(1)


def d(name, keywords, regex, *, rule=SIG, entropy=0.0, verify=None, companions=None, flags=0, severity=None):
    comp = tuple((k, re.compile(v)) for k, v in (companions or {}).items())
    kws = tuple(k.lower() for k in ([keywords] if isinstance(keywords, str) else keywords))
    return Detector(name, kws, re.compile(regex, flags), rule, entropy, verify, comp, severity)


B = r"(?<![A-Za-z0-9_\-])"   # left boundary that also refuses '-' and '_' (tokens use them)
E = r"(?![A-Za-z0-9_\-])"
I = re.I

DETECTORS: List[Detector] = [
    # ---- Cloud providers --------------------------------------------------------------------
    d("AWS access key", ["akia", "asia", "abia", "acca"], r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b",
      verify="aws", companions={"aws_secret": r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"}),
    d("AWS secret access key", ["aws_secret", "aws-secret", "awssecret", "secret_access_key", "secretaccesskey"],
      r"(?i)(?:aws)?_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", entropy=3.5),
    d("AWS session token", ["aws_session_token", "x-amz-security-token"],
      r"(?i)(?:aws_session_token|x-amz-security-token)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{100,})"),
    d("GCP service account key", ["service_account"],
      r"\"private_key_id\"\s*:\s*\"([a-f0-9]{40})\"", companions={"client_email": r"\"client_email\"\s*:\s*\"([^\"]+)\""}),
    d("Google API key", ["aiza"], B + r"(AIza[0-9A-Za-z_\-]{35})" + E),
    d("Google OAuth client secret", ["gocspx"], B + r"(GOCSPX-[A-Za-z0-9_\-]{28})" + E),
    d("Google OAuth access token", ["ya29."], B + r"(ya29\.[0-9A-Za-z_\-]{50,})"),
    d("Azure storage account key", ["accountkey"], r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)"),
    d("Azure AD client secret", ["q~"], B + r"([A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.\-]{31,34})" + E),
    d("Azure SAS token", ["sig="], r"[?&]sv=\d{4}-\d{2}-\d{2}[^\s\"']*?&sig=([A-Za-z0-9%+/=]{30,})"),
    d("Alibaba Cloud access key", ["ltai"], r"\b(LTAI[A-Za-z0-9]{12,20})\b"),
    d("DigitalOcean token", ["dop_v1_", "doo_v1_", "dor_v1_"], B + r"(do[opr]_v1_[a-f0-9]{64})" + E, verify="digitalocean"),
    d("Heroku API key", ["hrku-"], B + r"(HRKU-[A-Za-z0-9_\-]{60})" + E),
    d("Heroku API key (legacy)", ["heroku"],
      r"(?i)heroku[\w\-]*[\"']?\s*[:=]\s*[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    d("Cloudflare API token", ["cloudflare", "cf_api_token"],
      r"(?i)(?:cloudflare|cf)[\w\-]*(?:token|key)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{40})\b", entropy=3.5),
    d("Fly.io token", ["fo1_", "fm2_"], B + r"((?:fo1|fm2)_[A-Za-z0-9_\-+/=]{40,})"),
    d("Supabase token", ["sbp_"], B + r"(sbp_[a-f0-9]{40})" + E),
    d("PlanetScale token", ["pscale_"], B + r"(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-.]{32,64})" + E),
    d("Databricks token", ["dapi"], r"\b(dapi[a-f0-9]{32}(?:-\d)?)\b"),
    d("HashiCorp Vault token", ["hvs.", "hvb."], B + r"(hv[sb]\.[A-Za-z0-9_\-]{90,})"),
    d("Terraform Cloud token", ["atlasv1"], r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70})"),
    d("Pulumi access token", ["pul-"], r"\b(pul-[a-f0-9]{40})\b"),
    d("Doppler token", ["dp.pt.", "dp.st.", "dp.sa."], r"\b(dp\.(?:pt|st|sa|ct|scim)\.[A-Za-z0-9]{40,44})\b"),
    # ---- Source control / package registries ----------------------------------------------
    d("GitHub token", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], B + r"((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})" + E,
      verify="github"),
    d("GitHub fine-grained token", ["github_pat_"], B + r"(github_pat_[A-Za-z0-9_]{82})" + E, verify="github"),
    d("GitLab token", ["glpat-", "gldt-", "glrt-", "glptt-", "glsoat-", "glcbt-"],
      B + r"((?:glpat|gldt|glrt|glptt|glsoat|glcbt)-[A-Za-z0-9_\-]{20,})" + E, verify="gitlab"),
    d("GitLab runner registration token", ["gr1348941"], r"\b(GR1348941[A-Za-z0-9_\-]{20})\b"),
    d("npm token", ["npm_"], B + r"(npm_[A-Za-z0-9]{36})" + E, verify="npm"),
    d("PyPI token", ["pypi-ageichlwas5vcmc"], r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
    d("RubyGems API key", ["rubygems_"], B + r"(rubygems_[a-f0-9]{48})" + E),
    d("NuGet API key", ["oy2"], r"\b(oy2[a-z0-9]{43})\b"),
    d("Docker Hub token", ["dckr_pat_", "dckr_oat_"], B + r"(dckr_(?:pat|oat)_[A-Za-z0-9_\-]{27,})"),
    d("Artifactory API key", ["akcp"], r"\b(AKCp[A-Za-z0-9]{69})\b"),
    d("Atlassian API token", ["atatt3"], B + r"(ATATT3[A-Za-z0-9_\-=]{180,})"),
    d("Bitbucket app password", ["atbb"], r"\b(ATBB[A-Za-z0-9_=.\-]{32})\b"),
    # ---- Chat / collaboration ---------------------------------------------------------------
    d("Slack token", ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe"],
      B + r"(xox(?:[bpos]-(?=\d{8,}-)|[ar]-|e(?:\.xox[bp])?-)[0-9A-Za-z\-]{10,250})" + E, verify="slack"),
    d("Slack app token", ["xapp-"], B + r"(xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]+)" + E),
    d("Slack webhook", ["hooks.slack.com"],
      r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})", verify="slack_webhook"),
    d("Discord bot token", ["discord", "bot "],
      r"(?i)(?:discord|bot)[\w\- ]*[\"']?\s*[:=]\s*[\"']?([MNO][A-Za-z\d_\-]{23,26}\.[\w\-]{6}\.[\w\-]{27,40})"),
    d("Discord webhook", ["discord.com/api/webhooks", "discordapp.com/api/webhooks"],
      r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]{60,70})", verify="discord_webhook"),
    d("Telegram bot token", ["telegram", "bot", "tg_"], r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})" + E, verify="telegram"),
    d("Microsoft Teams webhook", ["webhook.office.com"],
      r"(https://[\w\-]+\.webhook\.office\.com/webhookb2/[\w@\-]+/IncomingWebhook/[\w\-]+/[\w\-]+)"),
    d("Linear API key", ["lin_api_"], B + r"(lin_api_[A-Za-z0-9]{40})" + E, verify="linear"),
    d("Notion integration token", ["secret_", "ntn_"], B + r"((?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46}))" + E,
      verify="notion", entropy=4.0),
    d("Postman API key", ["pmak-"], r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b", verify="postman"),
    # ---- Payments / commerce ----------------------------------------------------------------
    d("Stripe secret key", ["sk_live_", "rk_live_"], B + r"((?:sk|rk)_live_[0-9a-zA-Z]{20,247})" + E, verify="stripe"),
    d("Stripe test key", ["sk_test_", "rk_test_"], B + r"((?:sk|rk)_test_[0-9a-zA-Z]{20,247})" + E, verify="stripe",
      severity=Severity.LOW),
    d("Stripe webhook secret", ["whsec_"], B + r"(whsec_[A-Za-z0-9]{32,})" + E),
    d("Square access token", ["eaaa", "sq0atp-"], B + r"((?:EAAA[A-Za-z0-9_\-]{60}|sq0atp-[A-Za-z0-9_\-]{22}))" + E),
    d("Square OAuth secret", ["sq0csp-"], B + r"(sq0csp-[A-Za-z0-9_\-]{43})" + E),
    d("Braintree access token", ["access_token$production$"], r"(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})"),
    d("Shopify access token", ["shpat_", "shpca_", "shppa_", "shpss_"], r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
    # ---- Email / messaging ------------------------------------------------------------------
    d("SendGrid API key", ["sg."], r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})" + E, verify="sendgrid"),
    d("Mailgun API key", ["mailgun", "key-"], r"(?i)mailgun[\w\-]*[\"']?\s*[:=]\s*[\"']?(key-[0-9a-z]{32})\b"),
    d("Mailchimp API key", ["-us"], r"\b([0-9a-f]{32}-us\d{1,2})\b", verify="mailchimp"),
    d("Twilio API key", ["twilio", "sk"], r"(?i)twilio[\s\S]{0,40}?\b(SK[0-9a-fA-F]{32})\b"),
    d("Twilio auth token", ["twilio"], r"(?i)twilio[\w\-]*(?:auth)?_?token[\"']?\s*[:=]\s*[\"']?([0-9a-f]{32})\b",
      verify="twilio", companions={"sid": r"\b(AC[0-9a-f]{32})\b"}),
    d("Postmark server token", ["postmark"],
      r"(?i)postmark[\w\-]*[\"']?\s*[:=]\s*[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    # ---- AI / ML ----------------------------------------------------------------------------
    d("OpenAI API key", ["t3blbkfj"],
      B + r"(sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_\-]{20,74}T3BlbkFJ[A-Za-z0-9_\-]{20,74})" + E, verify="openai"),
    d("OpenAI project key", ["sk-proj-", "sk-svcacct-"], B + r"(sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{40,200})" + E,
      verify="openai"),
    d("Anthropic API key", ["sk-ant-"], B + r"(sk-ant-(?:api|admin)\d\d-[A-Za-z0-9_\-]{80,120})" + E, verify="anthropic"),
    d("Hugging Face token", ["hf_"], B + r"(hf_[A-Za-z]{34})" + E, verify="huggingface"),
    d("Replicate API token", ["r8_"], B + r"(r8_[A-Za-z0-9]{37})" + E, verify="replicate"),
    d("Groq API key", ["gsk_"], B + r"(gsk_[A-Za-z0-9]{52})" + E, verify="groq"),
    d("Perplexity API key", ["pplx-"], B + r"(pplx-[A-Za-z0-9]{48})" + E),
    d("Cohere API key", ["cohere", "co_api_key"],
      r"(?i)(?:cohere|co_api)[\w\-]*key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9]{40})\b", entropy=3.5),
    # ---- Observability / SaaS ---------------------------------------------------------------
    d("Datadog API key", ["datadog", "dd_api_key", "dd-api-key"],
      r"(?i)(?:datadog|dd)[\w\-]*api[_\-]?key[\"']?\s*[:=]\s*[\"']?([a-f0-9]{32})\b", verify="datadog"),
    d("New Relic user API key", ["nrak-"], r"\b(NRAK-[A-Z0-9]{27})\b"),
    d("Sentry auth token", ["sntrys_", "sntryu_"], B + r"(sntry[su]_[A-Za-z0-9+/=_\-]{60,})", verify="sentry"),
    d("Grafana token", ["glc_", "glsa_"], B + r"((?:glc_[A-Za-z0-9+/]{32,400}={0,2}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}))"),
    d("Okta API token", ["okta"], r"(?i)okta[\w\-]*(?:token|key)[\"']?\s*[:=]\s*[\"']?(00[A-Za-z0-9_\-]{40})\b"),
    d("Algolia admin key", ["algolia"], r"(?i)algolia[\w\-]*(?:admin|api)?_?key[\"']?\s*[:=]\s*[\"']?([a-f0-9]{32})\b"),
    d("Mapbox secret token", ["sk.eyj"], r"\b(sk\.eyJ[A-Za-z0-9_\-]{50,}\.[A-Za-z0-9_\-]{20,})"),
    d("Age secret key", ["age-secret-key-1"], r"(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})"),
    # ---- Keys, tokens, credentials ----------------------------------------------------------
    d("Private key", ["private key", "private key block"],
      r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |SSH2 ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", rule=KEY),
    d("PuTTY private key", ["putty-user-key-file"], r"(PuTTY-User-Key-File-\d: [\w\-]+)", rule=KEY),
    d("JSON Web Token", ["eyj"],
      r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})", rule=GENERIC),
    d("HTTP basic auth header", ["basic "], r"(?i)authorization[\"']?\s*[:=]\s*[\"']?basic\s+([A-Za-z0-9+/]{16,}={0,2})",
      rule=GENERIC, entropy=3.0),
    d("Credentials in URL", ["://"],
      r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|ftp|sftp|https?|ldaps?|smtps?)"
      r"://[^:@\s/\"'<>]{1,64}:(?P<secret>[^@\s\"'/$<>{}]{3,128})@[\w.\-]+", rule=GENERIC),
]

# Self-identifying detectors ported from TruffleHog (AGPL-3.0; THIRD_PARTY.md), after OpenSAST's own.
# scripts/import_trufflehog.py regenerates them and sets OPENSAST_OWN_DETECTORS_ONLY to read only these.
OWN_DETECTORS = list(DETECTORS)
if os.environ.get("OPENSAST_OWN_DETECTORS_ONLY") != "1":
    from .trufflehog_detectors import TRUFFLEHOG_DETECTORS  # noqa: E402
    DETECTORS.extend(TRUFFLEHOG_DETECTORS)

# Values that look like credentials but are documentation, tests or templates. A hit lowers
# confidence instead of dropping the finding, because real secrets are sometimes named this way.
FALSE_POSITIVE_WORDS = re.compile(
    r"example|sample|dummy|placeholder|fake|xxxxx|00000|11111|12345|abcdef|change_?-?(?:me|this)|your[_\-]?|redacted|"
    r"goes_?-?here|not-a-secret|random_?chars|"
    r"insert|replace|test(?:ing)?key|default|development|demo", re.I)
# A value that asks to be replaced: rated LOW (engine._demote_sample_secret).
FILL_IN = re.compile(r"example|placeholder|dummy|change_?-?(?:me|this|it)|your[_\-]|redacted|goes_?-?here|replace_?-?me|"
                     r"\b(?:my|mock|some|no)[_\- ]?(?:secret|password|key|token)|should have a secret|^\[\w+\]$|"
                     # the samples of RFC 6749 and jwt.io, copied into documentation everywhere
                     r"czZCaGRSa3F0Mzpn|eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9l", re.I)
# Generic (keyword = value) hits in these places are usually sample values.
NON_PRODUCTION_PATH = re.compile(
    r"(?:^|/)(?:docs?|_?examples?|samples?|demos?|tests?|__tests__|testing|testsuite|specs?|fixtures?|testdata|e2e|"
    r"cypress|playwright|stories|mocks?|__mocks__|benchmarks?|\.devcontainer|[\w.]*(?:\.|unit|integration|functional)tests?)/|"
    r"(?:^|/)settings/(?:ci|local|local_?dev|dev|development)\.py$|"
    r"(?:^|/)(?:test_[^/]*|tests\.py|conftest\.py|[^/]*_test\.\w+|[^/]*[.\-](?:test|spec|stories|e2e)s?\.\w+|cypress\.config\.\w+|"
    r"[^/]*\.(?:md|rst|txt|example|sample|template|dist)|[^/]*[.\-_](?:example|sample|template|demo)s?(?:\.\w+)?)$", re.I)


def load_custom(path: str) -> List[Detector]:
    """Load user-defined detectors from JSON:

    ``[{"name": "Acme token", "keywords": ["acme_"], "regex": "\\\\b(acme_[a-z0-9]{32})\\\\b",
        "entropy": 3.0, "severity": "high"}]``
    """
    with open(path, encoding="utf-8") as fh:
        items = json.load(fh)
    if isinstance(items, dict):
        items = items.get("detectors", [])
    out = []
    for it in items:
        sev = Severity.parse(it["severity"]) if it.get("severity") else None
        det = d(it["name"], it.get("keywords") or [""], it["regex"], entropy=float(it.get("entropy", 0)), severity=sev)
        out.append(Detector(det.name, det.keywords, det.pattern, det.rule_id, det.min_entropy, None, (), sev, True))
    return out


def select(include: Optional[List[str]] = None, exclude: Optional[List[str]] = None,
           extra: Optional[List[Detector]] = None) -> List[Detector]:
    dets = DETECTORS + list(extra or [])
    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    if include:
        want = {norm(n) for n in include}
        dets = [x for x in dets if norm(x.name) in want or any(norm(x.name).startswith(w) for w in want)]
    if exclude:
        drop = {norm(n) for n in exclude}
        dets = [x for x in dets if norm(x.name) not in drop and not any(norm(x.name).startswith(w) for w in drop)]
    return dets


def catalogue() -> List[Dict[str, str]]:
    return [{"name": x.name, "rule": x.rule_id, "verifiable": "yes" if x.verifier else "no",
             "keywords": ", ".join(x.keywords)} for x in DETECTORS]
