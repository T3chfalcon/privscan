"""PII / secret recognisers with format validation and false-positive guards."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from .models import Confidence

JS_ESCAPE_RE = re.compile(r"\\u00([0-9a-fA-F]{2})|\\x([0-9a-fA-F]{2})")
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24})(?![A-Za-z0-9\-])"
)
PLACEHOLDER_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "example.edu", "example.co.uk", "test.com",
    "domain.com", "email.com", "yourdomain.com", "yourcompany.com", "company.com", "sample.com",
    "website.com", "yoursite.com", "acme.test", "localhost", "invalid", "test", "example",
})
SERVICE_DOMAIN_SUFFIXES = ("sentry.io", "sentry-next.wixpress.com", "wixpress.com", "ingest.sentry.io")
PLACEHOLDER_LOCALS = frozenset({
    "you", "your", "yourname", "your.name", "your_email", "youremail", "your-email", "name",
    "email", "user", "username", "someone", "somebody", "john.doe", "jane.doe", "johndoe",
    "janedoe", "first.last", "firstname.lastname", "firstname", "test", "example", "foo",
    "bar", "abc", "xxx", "me", "info.example",
})
ROLE_LOCALS = frozenset({
    "support", "info", "contact", "hello", "hi", "sales", "help", "admin", "administrator",
    "privacy", "dpo", "gdpr", "press", "media", "careers", "jobs", "team", "office", "billing",
    "legal", "security", "abuse", "webmaster", "postmaster", "hostmaster", "marketing",
    "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "notifications",
    "newsletter", "feedback", "service", "customerservice", "enquiries", "inquiries", "accounts",
    "partners", "investors", "compliance",
})
FILE_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "bmp", "avif", "mp4",
    "woff", "woff2", "ttf", "otf", "json", "map", "html", "php",
})

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")
HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PHONE_KEY_RE = re.compile(
    r"^(phone|phone_?number|phonenumber|tel|telephone|mobile|mobile_?number|msisdn|cell|cellphone|ph|contact_?number)$",
    re.I,
)
SSN_RE = re.compile(r"^\d{3}-?\d{2}-?\d{4}$")


@dataclass(frozen=True)
class ApiKeyPattern:
    name: str
    regex: re.Pattern[str]
    secret: bool


# A key must not start or end inside a larger token: ``\b`` treats "-" as a boundary, so base64url
# blobs such as "...6S6-sk-YFNO..." (ad-server tokens) used to match. Forbid key characters on both sides.
_B = r"(?<![A-Za-z0-9_\-])"
_E = r"(?![A-Za-z0-9_\-])"

API_KEY_PATTERNS: tuple[ApiKeyPattern, ...] = (
    ApiKeyPattern("aws_access_key_id", re.compile(_B + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _E), True),
    ApiKeyPattern("stripe_secret_key", re.compile(_B + r"(?:sk|rk)_live_[0-9a-zA-Z]{20,}" + _E), True),
    ApiKeyPattern("github_token", re.compile(_B + r"gh[pousr]_[A-Za-z0-9]{36,}" + _E), True),
    ApiKeyPattern("github_fine_grained_pat", re.compile(_B + r"github_pat_[A-Za-z0-9_]{60,}" + _E), True),
    ApiKeyPattern("slack_token", re.compile(_B + r"xox[baprs]-[0-9]{6,}-[A-Za-z0-9\-]{8,}" + _E), True),
    ApiKeyPattern("anthropic_api_key", re.compile(_B + r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{40,}" + _E), True),
    # Real OpenAI key shapes only: project/service/admin prefixes, or the legacy T3BlbkFJ marker.
    ApiKeyPattern("openai_api_key", re.compile(
        _B + r"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})" + _E), True),
    ApiKeyPattern("sendgrid_api_key", re.compile(_B + r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}" + _E), True),
    ApiKeyPattern("mailgun_api_key", re.compile(_B + r"key-[0-9a-f]{32}" + _E), True),
    ApiKeyPattern("twilio_api_key", re.compile(_B + r"SK[0-9a-f]{32}" + _E), True),
    ApiKeyPattern("google_api_key", re.compile(_B + r"AIza[0-9A-Za-z_\-]{35}" + _E), False),
)


# --------------------------------------------------------------------------- helpers


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def normalize_key(key: str) -> str:
    """`ud[em]` -> `em`, `user.email` -> `email`, `Email-Address` -> `email_address`."""
    tokens = [t for t in re.split(r"[\[\].]", key or "") if t]
    last = tokens[-1] if tokens else (key or "")
    return re.sub(r"[^a-z0-9]+", "_", last.lower()).strip("_")


def compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", normalize_key(key))


def normalize_email(email: str) -> str:
    return email.strip().lower()


def is_valid_email(email: str) -> bool:
    email = email.strip()
    if email.count("@") != 1 or len(email) > 254:
        return False
    local, domain = email.rsplit("@", 1)
    local_l, domain_l = local.lower(), domain.lower()
    if not local or ".." in local or local.startswith(".") or local.endswith("."):
        return False
    tld = domain_l.rsplit(".", 1)[-1]
    if tld in FILE_TLDS or not tld.isalpha():
        return False
    if domain_l in PLACEHOLDER_DOMAINS or any(domain_l.endswith("." + d) for d in PLACEHOLDER_DOMAINS):
        return False
    if any(domain_l == s or domain_l.endswith("." + s) for s in SERVICE_DOMAIN_SUFFIXES):
        return False
    if local_l in PLACEHOLDER_LOCALS:
        return False
    if HEX_RE.match(local) and len(local) >= 24:  # e.g. Sentry DSN public keys
        return False
    if re.fullmatch(r"\d+x", local_l):  # retina asset names: logo@2x.png
        return False
    return True


def is_role_email(email: str) -> bool:
    local = email.split("@", 1)[0].lower()
    base = local.split("+", 1)[0]
    return base in ROLE_LOCALS


def is_personal_email(email: str) -> bool:
    return is_valid_email(email) and not is_role_email(email)


def find_emails(text: str, personal_only: bool = True) -> list[str]:
    if not text or "@" not in text and "%40" not in text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    candidates = [text]
    if "\\u00" in text or "\\x" in text:
        # inline JSON / JS strings: "\u003Cjane@x.com" must not become "u003Cjane@x.com"
        candidates[0] = JS_ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)
    if "%40" in text or "%2540" in text:
        decoded = unquote(text)
        candidates.append(decoded)
        if "%40" in decoded:
            candidates.append(unquote(decoded))
    for cand in candidates:
        for m in EMAIL_RE.finditer(cand):
            e = m.group(1)
            ok = is_personal_email(e) if personal_only else is_valid_email(e)
            if ok and normalize_email(e) not in seen:
                seen.add(normalize_email(e))
                out.append(e)
    return out


def email_hashes(email: str) -> dict[str, str]:
    norm = normalize_email(email).encode()
    return {
        hashlib.md5(norm).hexdigest(): "md5",
        hashlib.sha1(norm).hexdigest(): "sha1",
        hashlib.sha256(norm).hexdigest(): "sha256",
    }


def _b64url_json(segment: str) -> Any:
    pad = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    return json.loads(raw.decode("utf-8"))


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = _b64url_json(parts[0])
        payload = _b64url_json(parts[1])
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header or not isinstance(payload, dict):
        return None
    return header, payload


def is_valid_phone(value: str) -> bool:
    v = value.strip()
    if re.search(r"[A-Za-z]", v):
        return False
    digits = re.sub(r"[\s().\-]", "", v)
    if digits.startswith("+"):
        digits = digits[1:]
    if not digits.isdigit() or not (10 <= len(digits) <= 15):
        return False
    if len(set(digits)) <= 2:
        return False
    if digits in "01234567890123456789" or digits in "98765432109876543210":
        return False
    return True


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"[\s\-]", "", number) if d.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --------------------------------------------------------------------------- scanning


@dataclass(frozen=True)
class PiiHit:
    kind: str  # email | hashed_email | phone | jwt | api_key
    value: str
    confidence: Confidence
    detail: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


def scan_field(
    key: str,
    value: str,
    known_hashes: dict[str, tuple[str, str]] | None = None,
    hashed_email_keys: frozenset[str] = frozenset(),
) -> list[PiiHit]:
    hits: list[PiiHit] = []
    if not value:
        return hits
    nkey = normalize_key(key)
    ckey = compact_key(key)

    for email in find_emails(value):
        hits.append(PiiHit("email", email, Confidence.CONFIRMED, {"key": key}))

    for m in JWT_RE.finditer(value):
        tok = m.group(0)
        decoded = decode_jwt(tok)
        if decoded:
            header, payload = decoded
            hits.append(PiiHit(
                "jwt", tok, Confidence.CONFIRMED,
                {"key": key, "alg": header.get("alg"), "claims": sorted(payload.keys())[:16], "payload": payload},
            ))

    for pat in API_KEY_PATTERNS:
        for m in pat.regex.finditer(value):
            hits.append(PiiHit(
                "api_key", m.group(0), Confidence.HIGH if pat.secret else Confidence.MEDIUM,
                {"key": key, "pattern": pat.name, "secret": pat.secret},
            ))

    if PHONE_KEY_RE.match(nkey) and is_valid_phone(value):
        hits.append(PiiHit("phone", value.strip(), Confidence.HIGH, {"key": key}))

    stripped = value.strip().lower()
    if len(stripped) in HASH_ALGOS and HEX_RE.match(stripped):
        if known_hashes and stripped in known_hashes:
            email, algo = known_hashes[stripped]
            hits.append(PiiHit(
                "hashed_email", stripped, Confidence.CONFIRMED,
                {"key": key, "algo": algo, "matched_email": email, "method": "correlated"},
            ))
        elif nkey in hashed_email_keys or ckey in hashed_email_keys:
            hits.append(PiiHit(
                "hashed_email", stripped, Confidence.HIGH,
                {"key": key, "algo": HASH_ALGOS[len(stripped)], "method": "parameter-name"},
            ))
    return hits
