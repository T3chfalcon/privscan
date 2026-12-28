"""Unauthenticated PII exposure in JSON/XHR responses and SSR hydration blobs."""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from typing import Any

from ..analysis import iter_json_leaves
from ..models import (
    NetworkEvent,
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    Party,
    Phase,
    SensitiveValue,
    Severity,
)
from ..pii import (
    SSN_RE,
    compact_key,
    find_emails,
    is_personal_email,
    is_valid_phone,
    luhn_ok,
    shannon_entropy,
)
from .base import Detector, DetectorContext

HYDRATION_JSON = (
    ("__NEXT_DATA__", re.compile(r"<script[^>]*\bid=[\"']__NEXT_DATA__[\"'][^>]*>(.*?)</script>", re.S | re.I)),
    ("__NUXT_DATA__", re.compile(r"<script[^>]*\bid=[\"']__NUXT_DATA__[\"'][^>]*>(.*?)</script>", re.S | re.I)),
)
HYDRATION_JS = (
    ("__NUXT__", re.compile(r"window\.__NUXT__\s*=\s*(.*?)</script>", re.S)),
    ("__INITIAL_STATE__", re.compile(r"window\.__INITIAL_STATE__\s*=\s*(.*?)</script>", re.S)),
    ("__PRELOADED_STATE__", re.compile(r"window\.__PRELOADED_STATE__\s*=\s*(.*?)</script>", re.S)),
    ("__APOLLO_STATE__", re.compile(r"window\.__APOLLO_STATE__\s*=\s*(.*?)</script>", re.S)),
    ("__remixContext", re.compile(r"window\.__remixContext\s*=\s*(.*?)</script>", re.S)),
)
KV_RE = re.compile(r"[\"']?([A-Za-z_][A-Za-z0-9_]{1,40})[\"']?\s*:\s*[\"']([^\"'\\]{3,200})[\"']")

EMAIL_KEYS = {"email", "emailaddress", "mail", "useremail", "contactemail", "primaryemail", "emailid"}
PHONE_KEYS = {"phone", "phonenumber", "mobile", "mobilenumber", "tel", "telephone", "cellphone", "msisdn"}
CREDENTIAL_KEYS = {"password", "passwordhash", "passwd", "pwd", "hashedpassword", "passwordsalt", "salt", "pwdhash"}
SSN_KEYS = {"ssn", "socialsecuritynumber", "nationalid", "taxid", "nin", "sin"}
DOB_KEYS = {"dob", "dateofbirth", "birthdate", "birthday"}
ADDRESS_KEYS = {"address", "streetaddress", "street", "addressline1", "homeaddress", "billingaddress"}
CARD_KEYS = {"creditcard", "cardnumber", "ccnumber", "pan", "card"}
SECRET_KEYS = {"apikey", "secret", "secretkey", "accesstoken", "refreshtoken", "privatekey", "clientsecret", "sessiontoken"}
IP_KEYS = {"ip", "ipaddress", "lastloginip", "signupip"}
#: the requester's own address echoed back (geo / login-guidance endpoints): not someone else's data
SELF_IP_KEYS = {"clientip", "remoteip", "requestip", "requesterip", "yourip", "myip", "visitorip", "remoteaddr"}
CRITICAL_KINDS = {"credential", "ssn", "card", "secret"}
#: Token-issuing endpoints: a credential in *their* response is the requester's own session.
TOKEN_ISSUER_RE = re.compile(
    r"[/_-](?:auth|oauth2?|sessions?|token|tokens|login|signin|sign-in|refresh|sso)(?:[/?._-]|$)", re.I)
OWN_SESSION_KINDS = {"secret"}
DOB_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$|^\d{2}/\d{2}/\d{4}$")


@dataclass
class Exposure:
    hits: list[tuple[str, str, str]] = field(default_factory=list)  # (kind, json_path, value)
    keyed: bool = False
    #: emails that appeared only inside free text (docs, articles, search indexes): content, not records
    prose: bool = False

    @property
    def kinds(self) -> set[str]:
        return {k for k, _, _ in self.hits}

    @property
    def emails(self) -> set[str]:
        return {v.lower() for k, _, v in self.hits if k == "email"}


def classify_leaf(key: str, value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    v = str(value).strip()
    if not v:
        return None
    ck = compact_key(key)
    if ck in EMAIL_KEYS:
        return "email" if is_personal_email(v) else None
    if ck in PHONE_KEYS:
        return "phone" if is_valid_phone(v) else None
    if ck in CREDENTIAL_KEYS:
        return "credential" if len(v) >= 8 else None
    if ck in SSN_KEYS:
        return "ssn" if SSN_RE.match(v) else None
    if ck in DOB_KEYS:
        return "dob" if DOB_RE.match(v) else None
    if ck in ADDRESS_KEYS:
        return "address" if len(v) >= 8 and any(c.isdigit() for c in v) and " " in v else None
    if ck in CARD_KEYS:
        return "card" if luhn_ok(v) else None
    if ck in SECRET_KEYS:
        return "secret" if len(v) >= 20 and shannon_entropy(v) >= 3.5 else None
    if ck in SELF_IP_KEYS:
        return None
    if ck in IP_KEYS:
        try:
            ip = ipaddress.ip_address(v)
            return "ip_address" if ip.is_global else None
        except ValueError:
            return None
    return None


def _per_visitor_values(ctx: DetectorContext, ev: NetworkEvent, paths: set[str]) -> dict[str, set[str]]:
    """Values the *same* endpoint returned at the same JSON paths to the other isolated browser
    profiles. A leaked secret (API key, service credential) is identical for every visitor; a token
    that differs between fresh profiles was minted for each visitor - their own session."""
    from ..analysis import ISOLATION_GROUPS
    group = ISOLATION_GROUPS.get(ev.phase)
    target = urlsplit(ev.url)
    out: dict[str, set[str]] = {}
    for other in ctx.events():
        if ISOLATION_GROUPS.get(other.phase) == group or not other.response_body or other.method != ev.method:
            continue
        o = urlsplit(other.url)
        if (o.hostname, o.path) != (target.hostname, target.path):
            continue
        try:
            obj = json.loads(other.response_body)
        except ValueError:
            continue
        for path, _key, value in iter_json_leaves(obj):
            if path in paths and value is not None:
                out.setdefault(path, set()).add(str(value))
    return out


def scan_json(obj: Any) -> Exposure:
    exp = Exposure()
    for path, key, value in iter_json_leaves(obj):
        kind = classify_leaf(key, value)
        if kind:
            exp.hits.append((kind, path, str(value)))
            exp.keyed = True
        elif isinstance(value, str) and "@" in value:
            found = find_emails(value)
            for e in found:
                exp.hits.append(("email", path, e))
            if found and (is_prose(value) or is_user_text_key(key)):
                exp.prose = True
    return exp


#: free-text fields people write and publish themselves (a creator's bio, a caption): an address
#: typed there is published content, however short the field
USER_TEXT_KEYS = {"bio", "about", "desc", "description", "signature", "caption", "text", "content",
                  "comment", "summary", "headline", "tagline", "status"}
USER_TEXT_SUFFIXES = ("bio", "description", "caption", "signature")


def is_user_text_key(key: str) -> bool:
    ck = compact_key(key)
    return ck in USER_TEXT_KEYS or ck.endswith(USER_TEXT_SUFFIXES)


def is_prose(value: str) -> bool:
    """Free text (sentences) rather than a field holding an address."""
    return len(value) > 120 or len(value.split()) >= 8


def scan_js_text(text: str) -> Exposure:
    exp = Exposure()
    for m in KV_RE.finditer(text):
        kind = classify_leaf(m.group(1), m.group(2))
        if kind:
            exp.hits.append((kind, m.group(1), m.group(2)))
            exp.keyed = True
    known = {v.lower() for _, _, v in exp.hits}
    for e in find_emails(text):
        if e.lower() not in known:
            exp.hits.append(("email", "(free text)", e))
    return exp


def _parse_js_assignment(expr: str) -> Any:
    expr = expr.strip().rstrip(";").strip()
    m = re.match(r"^JSON\.parse\((['\"])(.*)\1\)$", expr, re.S)
    if m:
        try:
            return json.loads(json.loads(f'"{m.group(2)}"'))
        except ValueError:
            return None
    try:
        return json.loads(expr)
    except ValueError:
        return None


class ResponseOverfetchDetector(Detector):
    _authenticated: bool = False

    name = "response_overfetch"
    description = "PII exposed to unauthenticated visitors in API responses or SSR hydration data."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        self._authenticated = ctx.capture.authenticated
        findings: list[Finding] = []
        for doc in ctx.documents():
            if ctx.identity.classify_url(doc.url) != Party.FIRST:
                continue
            for blob, rx in HYDRATION_JSON:
                for m in rx.finditer(doc.html):
                    try:
                        exp = scan_json(json.loads(m.group(1)))
                    except ValueError:
                        exp = scan_js_text(m.group(1))
                    f = self._finding(doc.phase, doc.url, f"inline {blob}", exp, doc.url, None)
                    if f:
                        findings.append(f)
            for blob, rx in HYDRATION_JS:
                for m in rx.finditer(doc.html):
                    parsed = _parse_js_assignment(m.group(1))
                    exp = scan_json(parsed) if parsed is not None else scan_js_text(m.group(1))
                    f = self._finding(doc.phase, doc.url, f"inline {blob}", exp, doc.url, None)
                    if f:
                        findings.append(f)
        for ev in ctx.events():
            if ev.party != Party.FIRST or not ev.response_body or ev.resource_type not in ("xhr", "fetch"):
                continue
            if "json" not in (ev.mime_type or "") and ev.response_body.lstrip()[:1] not in "{[":
                continue
            try:
                obj = json.loads(ev.response_body)
            except ValueError:
                continue
            # Logged in (storage-state scan, or explicit credentials on the request): the account
            # owner's own profile, tokens and keys are expected in responses - not over-fetch.
            authed = ctx.capture.authenticated or "authorization" in ev.request_headers
            exp = self._drop_own_session_tokens(ctx, ev, scan_json(obj))
            f = self._finding(ev.phase, ev.page_url, f"JSON response {ev.url.split('?', 1)[0]}", exp,
                              ev.url, ev.method, authed)
            if f:
                findings.append(f)
        return findings

    @staticmethod
    def _drop_owner_data(exp: Exposure) -> Exposure:
        """Authenticated response: keep only what can be *other people's* data - several distinct
        personal emails (team/contact lists leaking beyond the owner) or hard identifiers
        (credentials, SSNs, card numbers). A single email, the owner's own (encrypted) keys and
        session tokens are the logged-in user's own data."""
        hard = [h for h in exp.hits if h[0] in ("credential", "ssn", "card")]
        emails = {v.lower() for k, _, v in exp.hits if k == "email"}
        if not hard and len(emails) < 2:
            return Exposure(hits=[], keyed=False)
        keep = [h for h in exp.hits if h[0] not in ("secret",)]
        return Exposure(hits=keep, keyed=exp.keyed and bool(keep), prose=exp.prose)

    @staticmethod
    def _drop_own_session_tokens(ctx: DetectorContext, ev: NetworkEvent, exp: Exposure) -> Exposure:
        """Session/access tokens returned to the client that requested them are not over-fetch.

        Evidence, either of: the response answers a token-issuing request (POST to an
        auth/session/token/login/refresh endpoint), or the browser later sends the same value
        back (Authorization header, cookie or body) - proving it was issued *to this client*.
        Personal data in the same response is still reported.
        """
        secrets = [(k, p, v) for k, p, v in exp.hits if k in OWN_SESSION_KINDS]
        if not secrets:
            return exp
        issuer = ev.method.upper() == "POST" and bool(TOKEN_ISSUER_RE.search(urlsplit(ev.url).path))
        later = [e for e in ctx.events(ev.phase) if e.ts_ms >= ev.ts_ms and e.id != ev.id and e.party == Party.FIRST]

        def reused(value: str) -> bool:
            for e in later:
                hdrs = " ".join(e.request_headers.get(h, "") for h in ("authorization", "cookie", "x-pm-uid"))
                if value in hdrs or (e.post_data and value in e.post_data):
                    return True
            return False

        minted = _per_visitor_values(ctx, ev, {path for k, path, _ in secrets})
        keep = [h for h in exp.hits
                if h[0] not in OWN_SESSION_KINDS or not (issuer or reused(h[2]) or minted.get(h[1], set()) - {h[2]})]
        return Exposure(hits=keep, keyed=exp.keyed and bool(keep), prose=exp.prose)

    def _finding(self, phase: Phase, page_url: str, source: str, exp: Exposure, url: str,
                 method: str | None, authed: bool = False) -> Finding | None:
        authed = authed or self._authenticated
        if authed:  # JSON responses *and* hydration blobs of logged-in pages
            exp = self._drop_owner_data(exp)
        if not exp.hits:
            return None
        kinds = exp.kinds
        distinct_emails = exp.emails
        conf = Confidence.CONFIRMED if exp.keyed else Confidence.HIGH
        if not exp.keyed and exp.prose:
            # e.g. a docs search index: example/support addresses in published text are content
            conf = Confidence.MEDIUM
        if authed:
            conf = Confidence.MEDIUM
        critical = bool(kinds & CRITICAL_KINDS) or len(distinct_emails) >= 2
        severity = Severity.CRITICAL if critical else Severity.HIGH
        if authed:
            severity = Severity.MEDIUM
        fields = sorted({p for _, p, _ in exp.hits})[:15]
        summary = ", ".join(f"{k}×{sum(1 for kk, _, _ in exp.hits if kk == k)}" for k in sorted(kinds))
        items = [EvidenceItem(
            kind="document" if source.startswith("inline") else "network_request",
            summary=f"{source} exposes: {summary}",
            url=url,
            excerpt="\n".join(f"{p} = {v[:80]}" for _, p, v in exp.hits[:10]),
            data={"source": source, "fields": fields, "distinct_emails": len(distinct_emails),
                  "kinds": sorted(kinds), "method": method or "GET", "url": url,
                  "headers": {}, "authenticated": authed},
        )]
        return Finding(
            detector=self.name,
            title=f"PII over-fetch in {source.split(' http')[0]} ({', '.join(sorted(kinds))})",
            description=(
                f"{source} on {page_url} delivered personal data ({summary}) to a fresh, unauthenticated browser "
                f"context. {len(distinct_emails)} distinct personal email address(es) were present. The UI does not need "
                "these fields; any visitor or scraper can harvest them from the page source."
            ),
            severity=severity,
            confidence=conf,
            phase=phase,
            page_url=page_url,
            target=url,
            party=Party.FIRST,
            cwe="CWE-213",
            tags=["overfetch", "pii", *sorted(kinds)],
            evidence=EvidenceChain(items=items),
            remediation=(
                "Shape server responses/getServerSideProps output to the fields the view renders (allow-list DTOs); "
                "never serialize credentials or other users' contact data into hydration state."
            ),
            dedupe_key=f"{url.split('?', 1)[0]}|{source}",
            sensitive_values=[SensitiveValue(kind=k, value=v) for k, _, v in exp.hits],
        )
