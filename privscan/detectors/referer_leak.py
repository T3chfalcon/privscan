"""Sensitive URL tokens leaking to third-party origins via the Referer header (or via
page-URL fields copied into third-party payloads)."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from ..analysis import extract_fields, request_evidence
from ..models import (
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    Party,
    SensitiveValue,
    Severity,
)
from ..pii import JWT_RE, find_emails, normalize_key, shannon_entropy
from .base import Detector, DetectorContext

SENSITIVE_KEY_RE = re.compile(
    r"^(token|access_?token|id_?token|refresh_?token|auth|auth_?token|authorization|code|session|sess|sid|"
    r"session_?id|key|api_?key|apikey|secret|client_?secret|password|passwd|pwd|reset|reset_?token|otp|"
    r"invite|invite_?code|invitation|signature|sig|magic|magic_?link|login_?token|jwt|ticket|state|"
    r"verification_?code|verify|confirm|confirmation_?token)$",
    re.I,
)
SENSITIVE_PATH_RE = re.compile(r"/(reset|verify|confirm|invite|magic|login|token|activate|unsubscribe)[^/]*/([A-Za-z0-9_\-]{20,})", re.I)
CREDENTIAL_KEYS = re.compile(r"(token|session|sess|sid|password|passwd|pwd|secret|key|jwt|otp|magic|reset|auth|code|ticket|sig)", re.I)


def sensitive_parts(url: str) -> list[tuple[str, str, str]]:
    """Return (kind, key, value) for sensitive material in *url*."""
    out: list[tuple[str, str, str]] = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return out
    for k, v in parse_qsl(parts.query, keep_blank_values=False):
        nk = normalize_key(k)
        if SENSITIVE_KEY_RE.match(nk) and len(v) >= 8 and (shannon_entropy(v) >= 2.5 or any(c.isdigit() for c in v)):
            out.append(("credential" if CREDENTIAL_KEYS.search(nk) else "token", k, v))
        for e in find_emails(v):
            out.append(("email", k, e))
        for m in JWT_RE.finditer(v):
            out.append(("credential", k, m.group(0)))
    for m in SENSITIVE_PATH_RE.finditer(parts.path):
        if shannon_entropy(m.group(2)) >= 3.0:
            out.append(("credential", f"path:/{m.group(1)}/", m.group(2)))
    return out


class RefererLeakDetector(Detector):
    name = "referer_leak"
    description = "Sensitive tokens in page URLs disclosed to third parties."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for ev in ctx.events():
            if ev.party == Party.FIRST:
                continue
            channels: list[tuple[str, str]] = []
            referer = ev.request_headers.get("referer")
            if referer and ctx.identity.classify_url(referer) == Party.FIRST:
                channels.append(("Referer header", referer))
            for f in extract_fields(ev):
                if f.value.startswith(("http://", "https://")) and ctx.identity.classify_url(f.value) == Party.FIRST:
                    channels.append((f"payload field '{f.key}'", f.value))
            for channel, leaked_url in channels:
                for kind, key, value in sensitive_parts(leaked_url):
                    page = leaked_url
                    page_path = urlsplit(page).path or "/"
                    policy = ctx.referrer_policy_for(page)
                    severity = Severity.HIGH if kind == "credential" else Severity.MEDIUM
                    is_header = channel == "Referer header"
                    items = [
                        request_evidence(ev, f"Third-party request carries the full page URL in its {channel}",
                                         excerpt=f"{channel}: {leaked_url}"),
                        EvidenceItem(
                            kind="document",
                            summary=f"Effective Referrer-Policy of the source page: {policy}",
                            url=page,
                            data={"referrer_policy": policy, "parameter": key},
                        ),
                    ]
                    findings.append(Finding(
                        detector=self.name,
                        title=f"{'Credential/token' if kind == 'credential' else kind.capitalize()} in URL leaked to {ev.host} via {channel}",
                        description=(
                            f"The page {page_path} carries sensitive data in '{key}'. The browser disclosed the full URL "
                            f"to third party {ev.host} via the {channel}"
                            + (f" because the page's Referrer-Policy is '{policy}'." if is_header else
                               " because a script copied the page URL into the tracking payload.")
                            + " Anyone with access to that third party's logs can replay the token."
                        ),
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        phase=ev.phase,
                        page_url=page,
                        target=ev.host,
                        party=ev.party,
                        cwe="CWE-200",
                        tags=["referer", "token-leak", "third-party"],
                        evidence=EvidenceChain(items=items),
                        remediation=(
                            "Do not place secrets in URLs (use POST bodies or fragments consumed then cleared). "
                            "Set 'Referrer-Policy: no-referrer' (or strict-origin-when-cross-origin) on sensitive pages, "
                            "and keep third-party scripts off authentication/reset flows."
                        ),
                        dedupe_key=f"{ev.site}:{page_path}:{key}:{'header' if is_header else 'payload'}",
                        sensitive_values=[SensitiveValue(kind=kind, value=value)],
                    ))
        return findings
