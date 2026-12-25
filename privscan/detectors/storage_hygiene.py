"""Cookie and Web Storage hygiene, restricted to risky (auth / tracking / PII) values."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from ..analysis import cookie_lifetime_days, looks_like_identifier
from ..models import (
    Confidence,
    CookieRecord,
    EvidenceChain,
    EvidenceItem,
    Finding,
    Party,
    Phase,
    SensitiveValue,
    Severity,
    StorageSnapshot,
)
from ..pii import JWT_RE, decode_jwt, find_emails, shannon_entropy
from .base import Detector, DetectorContext

AUTH_NAME_RE = re.compile(
    r"^(?:.*[_.\-])?(?:sess|session|sessid|sessionid|sid|auth|auth_?token|access_?token|refresh_?token|"
    r"jwt|id_?token|remember_?me|remember_?token|login_?token)(?:[_.\-].*)?$|"
    r"^(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|_session_id|__Secure-.*session.*)$",
    re.I,
)
CSRF_RE = re.compile(r"csrf|xsrf", re.I)
MAX_TRACKING_DAYS = 395  # 13 months (CNIL / EDPB guidance)


def _is_auth_cookie(c: CookieRecord) -> bool:
    if CSRF_RE.search(c.name):
        return False
    value = unquote(c.value)
    if JWT_RE.fullmatch(value) and decode_jwt(value):
        return True
    return bool(AUTH_NAME_RE.match(c.name)) and len(value) >= 16 and shannon_entropy(value) >= 3.0


def _cookie_item(c: CookieRecord, summary: str, snap: StorageSnapshot) -> EvidenceItem:
    days = cookie_lifetime_days(c, snap.epoch_s)
    return EvidenceItem(
        kind="cookie",
        summary=summary,
        url=snap.page_url,
        excerpt=f"{c.name}={c.value[:80]}; Domain={c.domain}; Path={c.path}; "
                f"{'HttpOnly; ' if c.http_only else ''}{'Secure; ' if c.secure else ''}SameSite={c.same_site}",
        data={"name": c.name, "domain": c.domain, "http_only": c.http_only, "secure": c.secure,
              "same_site": c.same_site, "lifetime_days": round(days, 1) if days is not None else None,
              "phase": snap.phase.value},
    )


class StorageHygieneDetector(Detector):
    name = "storage_hygiene"
    description = "Risky cookies (auth/tracking) and plaintext PII in Web Storage."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        https = urlsplit(ctx.capture.target_url).scheme == "https"
        cookies: dict[tuple[str, str, str], tuple[CookieRecord, StorageSnapshot]] = {}
        for phase in Phase:
            pc = ctx.phase(phase)
            if not pc:
                continue
            for snap in pc.storage:
                for c in snap.cookies:
                    cookies.setdefault((c.name, c.domain, c.path), (c, snap))
        for (name, _domain, _path), (c, snap) in sorted(cookies.items()):
            if ctx.knowledge.is_allowlisted_cookie(name):
                continue
            findings.extend(self._auth_checks(c, snap, https))
            findings.extend(self._tracking_checks(ctx, c, snap))
        findings.extend(self._web_storage(ctx))
        return findings

    # ---------------------------------------------------------------- auth cookies
    def _auth_checks(self, c: CookieRecord, snap: StorageSnapshot, https: bool) -> list[Finding]:
        if c.party != Party.FIRST or not _is_auth_cookie(c):
            return []
        out: list[Finding] = []
        problems: list[tuple[str, Severity, Confidence, str]] = []
        if not c.http_only:
            problems.append(("HttpOnly", Severity.HIGH, Confidence.CONFIRMED,
                             "readable by any script on the page, so a single XSS or malicious third-party script can steal the session"))
        if https and not c.secure:
            problems.append(("Secure", Severity.HIGH, Confidence.CONFIRMED,
                             "sent over plaintext HTTP connections and exposed to network attackers"))
        if (c.same_site or "").lower() == "none":
            problems.append(("SameSite", Severity.MEDIUM, Confidence.HIGH,
                             "attached to cross-site requests (SameSite=None), enabling CSRF and cross-site correlation"))
        for attr, sev, conf, why in problems:
            out.append(Finding(
                detector=self.name,
                title=f"Session/auth cookie '{c.name}' missing {attr} protection",
                description=f"Cookie '{c.name}' looks like an authentication credential and is {why}.",
                severity=sev,
                confidence=conf,
                phase=snap.phase,
                page_url=snap.page_url,
                target=c.domain,
                party=c.party,
                cwe="CWE-1004" if attr == "HttpOnly" else ("CWE-614" if attr == "Secure" else "CWE-1275"),
                tags=["cookie", "auth"],
                evidence=EvidenceChain(items=[_cookie_item(c, f"Cookie attributes observed via CDP ({attr} missing)", snap)]),
                remediation=f"Set the {attr} attribute on '{c.name}' (recommended: HttpOnly; Secure; SameSite=Lax).",
                dedupe_key=f"auth:{c.name}:{c.domain}:{attr}",
                sensitive_values=[SensitiveValue(kind="token", value=c.value)],
            ))
        return out

    # ---------------------------------------------------------------- tracking cookies
    def _tracking_checks(self, ctx: DetectorContext, c: CookieRecord, snap: StorageSnapshot) -> list[Finding]:
        value = unquote(c.value)
        known_name = ctx.knowledge.is_tracking_cookie_name(c.name)
        sent_to = sorted(ctx.index.transmitted_to_third_party(value)) if looks_like_identifier(value) else []
        sent_to = [h for h in sent_to if not ctx.knowledge.is_allowlisted_host(h)]
        if not (known_name or sent_to):
            return []
        conf = Confidence.CONFIRMED if sent_to else Confidence.HIGH
        items = [_cookie_item(c, "Tracking cookie observed in browser cookie jar", snap)]
        if sent_to:
            items.append(EvidenceItem(kind="correlation", summary=f"Cookie value transmitted to third parties: {', '.join(sent_to)}",
                                      data={"third_parties": sent_to}))
        out: list[Finding] = []
        days = cookie_lifetime_days(c, snap.epoch_s)
        sensitive = [SensitiveValue(kind="identifier", value=value)]
        if days is not None and days > MAX_TRACKING_DAYS:
            out.append(Finding(
                detector=self.name,
                title=f"Tracking cookie '{c.name}' persists for {days:.0f} days",
                description=(f"Tracking cookie '{c.name}' (domain {c.domain}) expires in {days:.0f} days, exceeding the "
                             f"13-month ({MAX_TRACKING_DAYS} days) maximum recommended by EU regulators."),
                severity=Severity.MEDIUM,
                confidence=conf,
                phase=snap.phase,
                page_url=snap.page_url,
                target=c.domain,
                party=c.party,
                cwe="CWE-359",
                tags=["cookie", "tracking", "retention"],
                evidence=EvidenceChain(items=items),
                remediation="Cap tracking cookie lifetime at 13 months and re-request consent on expiry.",
                dedupe_key=f"ttl:{c.name}:{c.domain}",
                sensitive_values=sensitive,
            ))
        if snap.phase in (Phase.BASELINE, Phase.ACTIVE) and sent_to:
            out.append(Finding(
                detector=self.name,
                title=f"Tracking identifier '{c.name}' persisted before consent",
                description=(f"Before any consent interaction, cookie '{c.name}' was set with a persistent identifier that "
                             f"was then transmitted to {', '.join(sent_to)}."),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                phase=snap.phase,
                page_url=snap.page_url,
                target=c.domain,
                party=c.party,
                cwe="CWE-359",
                tags=["cookie", "tracking", "consent"],
                evidence=EvidenceChain(items=items),
                remediation="Do not write tracking identifiers to cookies/storage until the user opts in.",
                dedupe_key=f"preconsent-cookie:{c.name}:{c.domain}",
                sensitive_values=sensitive,
            ))
        return out

    # ---------------------------------------------------------------- web storage
    def _web_storage(self, ctx: DetectorContext) -> list[Finding]:
        out: list[Finding] = []
        seen: set[tuple[str, str, str, str]] = set()
        for pc in ctx.capture.phases.values():
            for snap in pc.storage:
                for area, store in (("localStorage", snap.local_storage), ("sessionStorage", snap.session_storage)):
                    for origin, items in store.items():
                        if ctx.identity.classify_url(origin) != Party.FIRST:
                            continue
                        for key, value in items.items():
                            for email in find_emails(value):
                                k = (area, origin, key, "email")
                                if k in seen:
                                    continue
                                seen.add(k)
                                out.append(self._storage_finding(
                                    snap, area, origin, key, value, "email", email, Severity.MEDIUM,
                                    f"Plaintext email address stored in {area}",
                                    "Web Storage is readable by every script on the origin (including third-party tags) and persists on shared devices.",
                                    "Do not persist PII in Web Storage; keep it server-side or in memory.",
                                ))
                            for m in JWT_RE.finditer(value):
                                if not decode_jwt(m.group(0)):
                                    continue
                                k = (area, origin, key, "jwt")
                                if k in seen:
                                    continue
                                seen.add(k)
                                out.append(self._storage_finding(
                                    snap, area, origin, key, value, "jwt", m.group(0), Severity.LOW,
                                    f"Bearer token (JWT) stored in {area}",
                                    "Tokens in Web Storage are exfiltratable by any injected or third-party script.",
                                    "Prefer HttpOnly, Secure, SameSite cookies for session tokens.",
                                ))
        return out

    def _storage_finding(self, snap: StorageSnapshot, area: str, origin: str, key: str, value: str, kind: str,
                         secret: str, severity: Severity, title: str, why: str, fix: str) -> Finding:
        return Finding(
            detector=self.name,
            title=f"{title} (key '{key}')",
            description=f"{area} on {origin} contains a {kind.replace('_', ' ')} under key '{key}'. {why}",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            phase=snap.phase,
            page_url=snap.page_url,
            target=origin,
            party=Party.FIRST,
            cwe="CWE-922",
            tags=["web-storage", kind],
            evidence=EvidenceChain(items=[EvidenceItem(kind="storage", summary=f"{area}['{key}'] on {origin}", url=snap.page_url,
                                                       excerpt=value[:300], data={"area": area, "origin": origin, "key": key})]),
            remediation=fix,
            dedupe_key=f"webstorage:{area}:{origin}:{key}:{kind}",
            sensitive_values=[SensitiveValue(kind=kind, value=secret)],
        )
