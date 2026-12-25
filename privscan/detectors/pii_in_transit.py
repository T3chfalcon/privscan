"""PII and secrets in URLs, query strings, beacons and POST bodies.

Performs claim-level JWT inspection, cross-context variance checks, corporate/affiliate
ownership awareness, and sink-accurate descriptions/remediations to eliminate false
positives (such as flagging static SDK/app JWTs as CRITICAL user PII leaks).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from ..analysis import ISOLATION_GROUPS, extract_fields, request_evidence
from ..identity import is_external_third_party
from ..models import (
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    Party,
    SensitiveValue,
    Severity,
)
from ..pii import JWT_RE, find_emails, scan_field
from .base import Detector, DetectorContext

LABELS = {
    "email": "Email address",
    "hashed_email": "Hashed email address",
    "phone": "Phone number",
    "jwt": "JSON Web Token",
    "api_key": "API key / secret",
}
LOCATION_LABEL = {"query": "URL query string", "path": "URL path", "body": "request body"}

THIRD_PARTY_SEVERITY = {
    "email": Severity.HIGH,
    "hashed_email": Severity.HIGH,
    "phone": Severity.HIGH,
    "jwt": Severity.CRITICAL,
    "api_key": Severity.CRITICAL,
}
FIRST_PARTY_URL_SEVERITY = {
    "email": Severity.MEDIUM,
    "phone": Severity.MEDIUM,
    "jwt": Severity.HIGH,
    "api_key": Severity.HIGH,
}

USER_PII_CLAIMS = frozenset({
    "sub", "email", "email_hash", "emailhash", "hem", "uid", "user_id", "userid",
    "phone", "phone_number", "phonenumber", "device_id", "deviceid", "session_id",
    "sessionid", "name", "full_name", "given_name", "family_name", "first_name",
    "last_name", "username", "preferred_username", "visitor_id", "visitorid", "cid",
})
AUTH_PRIVILEGE_CLAIMS = frozenset({
    "role", "roles", "admin", "permissions", "perms", "is_admin", "auth_time", "sid", "jti",
})
STATIC_APP_CLAIMS = frozenset({
    "appid", "app_id", "app", "tenant", "tenant_id", "iss", "aud", "env", "environment",
    "brand", "org", "organization", "scope", "scopes", "site", "property", "region",
    "version", "ver", "sdk", "client", "platform", "iat", "nbf", "exp", "typ", "kid",
})

CONFIG_KEY_RE = re.compile(
    r"(?:^|[.\[\]_])(?:initconfig\.appid|appid|app_id|sdkkey|sdk_key|publickey|public_key|"
    r"clienttoken|client_token|publishablekey|publishable_key|sitekey|site_key|"
    r"config\.token|library\..*\.appid)$",
    re.I,
)


def classify_jwt(payload: dict[str, Any], field_key: str, contexts_seen: set[str]) -> tuple[str, list[str]]:
    """Classify a decoded JWT payload into ``user_pii``, ``auth_session``, ``static_config``, or ``opaque``."""
    reasons: list[str] = []
    lower_keys = {str(k).strip().lower() for k in payload}
    user_hits = sorted(lower_keys & USER_PII_CLAIMS)
    auth_hits = sorted(lower_keys & AUTH_PRIVILEGE_CLAIMS)
    email_in_values = False
    for val in payload.values():
        if isinstance(val, str) and "@" in val and find_emails(val):
            email_in_values = True
            break
    if user_hits or email_in_values:
        if user_hits:
            reasons.append(f"contains user/visitor claim(s): {', '.join(user_hits)}")
        if email_in_values:
            reasons.append("contains personal email value in claims")
        return "user_pii", reasons
    if auth_hits:
        reasons.append(f"contains auth/session claim(s): {', '.join(auth_hits)}")
        return "auth_session", reasons

    static_only = bool(lower_keys) and lower_keys <= STATIC_APP_CLAIMS
    config_key = bool(CONFIG_KEY_RE.search(field_key or ""))
    identical_across_contexts = len(contexts_seen) >= 2
    if static_only:
        reasons.append(f"claims are limited to static app/tenant metadata ({', '.join(sorted(lower_keys))})")
    if config_key:
        reasons.append(f"field '{field_key}' matches SDK/app config parameter")
    if identical_across_contexts:
        reasons.append(
            f"identical token appeared across {len(contexts_seen)} isolated browser contexts "
            f"({', '.join(sorted(contexts_seen))})"
        )
    if static_only or (config_key and not user_hits):
        return "static_config", reasons
    if identical_across_contexts:
        return "static_config", reasons
    reasons.append("decoded claims lack user-level or session identifiers")
    return "opaque", reasons


def _sink_description(
    *,
    label: str,
    hit_kind: str,
    jwt_class: str | None,
    location: str,
    where: str,
    key_txt: str,
    method: str,
    resource_type: str,
    base_url: str,
    host: str,
    party: Party,
) -> str:
    if hit_kind == "jwt" and jwt_class == "static_config":
        owner = "corporate/affiliate endpoint" if party == Party.AFFILIATE else "endpoint"
        return (
            f"A static SDK/application JWT was sent in the {where}{key_txt} of a {method} "
            f"{resource_type} request to {owner} {base_url}. "
            "Decoded claims contain only non-personal app/tenant metadata and do not identify an individual visitor."
        )
    lead = (
        f"A {label.lower()} was transmitted in the {where}{key_txt} of a {method} "
        f"{resource_type} request to {base_url}."
    )
    if party == Party.AFFILIATE:
        return f"{lead} The destination ({host}) is classified as corporate/affiliate telemetry sharing the site's parent entity."
    if party == Party.FIRST:
        return (
            f"{lead} Values placed in URLs are persisted in server/proxy logs and browser history "
            "and may leak externally via the Referer header."
        )
    if location == "body":
        return f"{lead} External third parties receiving personal identifiers can link visitor activity across sites."
    return (
        f"{lead} Transmitting sensitive values in a URL exposes them to logs, history, and Referer headers, "
        "and external third parties receiving them can link visitor activity across sites."
    )


def _sink_remediation(hit_kind: str, jwt_class: str | None, location: str, party: Party) -> str:
    if hit_kind == "jwt" and jwt_class == "static_config":
        return (
            "No urgent PII fix required: confirm the token contains only public, non-secret app/tenant metadata "
            "and document the endpoint in your telemetry inventory. Rotate it if it ever grants write or account privileges."
        )
    if hit_kind == "hashed_email":
        if location in ("query", "path"):
            return (
                "Move hashed email identifiers out of URLs and enforce a strict Referrer-Policy. "
                "Hashing an email is pseudonymisation, not anonymisation: hashed emails remain personal data and require lawful consent."
            )
        return (
            "Strip hashed email fields from outbound request payloads unless strictly consented. "
            "Hashing an email is pseudonymisation, not anonymisation: hashed emails remain personal data."
        )
    if hit_kind == "jwt":
        if location in ("query", "path"):
            return (
                "Stop placing user/session JWTs in URL query strings or paths where logs and Referer headers expose them; "
                "use HttpOnly cookies or Authorization headers and set a strict Referrer-Policy."
            )
        if party == Party.AFFILIATE:
            return (
                "Minimize JWT claims sent in corporate telemetry request payloads and strip user-level identifiers "
                "unless covered by your privacy policy and consent state."
            )
        return (
            "Minimize outbound POST/request payloads by removing user/session JWTs or unnecessary personal claims "
            "before sending events to external endpoints."
        )
    if hit_kind == "api_key":
        if location in ("query", "path"):
            return (
                "Rotate the exposed key and move credentials out of URLs; authenticate server-to-server "
                "instead of passing secrets from browser requests."
            )
        return (
            "Rotate the exposed key and remove secret credentials from client-side request payloads; "
            "proxy authenticated calls through a backend endpoint."
        )
    if location in ("query", "path"):
        return (
            "Move personal identifiers out of URL query strings/paths to avoid exposure in logs, browser history, "
            "and Referer headers, and enforce 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer')."
        )
    return (
        "Minimize request payloads by stripping personal data fields before transmitting events "
        "unless strictly necessary and explicitly consented."
    )


class PiiInTransitDetector(Detector):
    name = "pii_in_transit"
    description = "Personal data or credentials transmitted in URLs or to third parties."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []

        # Pre-compute cross-context variance for every JWT observed across isolated contexts.
        jwt_contexts: dict[str, set[str]] = defaultdict(set)
        for ev in ctx.events():
            iso = ISOLATION_GROUPS.get(ev.phase, ev.phase.value)
            raw_hay = f"{ev.url}\n{ev.post_data or ''}"
            for m in JWT_RE.finditer(raw_hay):
                jwt_contexts[m.group(0)].add(iso)

        for ev in ctx.events():
            base_party = ev.party
            third = base_party != Party.FIRST
            fields = extract_fields(ev)
            if not third:
                # First-party POST bodies are normal form submissions; URLs leak via logs/Referer/history.
                fields = [f for f in fields if f.location in ("query", "path")]
            for f in fields:
                for hit in scan_field(f.key, f.value, ctx.index.email_hashes, ctx.knowledge.hashed_email_keys):
                    if not third and hit.kind == "hashed_email":
                        continue
                    if hit.kind == "api_key" and not hit.detail.get("secret") and not third:
                        continue

                    eff_party = base_party
                    jwt_class: str | None = None
                    rationale_parts: list[str] = []
                    extra_tags: list[str] = []
                    confidence: Confidence = hit.confidence
                    severity = (THIRD_PARTY_SEVERITY if third else FIRST_PARTY_URL_SEVERITY).get(hit.kind, Severity.MEDIUM)
                    if not third and ev.resource_type != "document" and hit.kind in ("email", "phone"):
                        # A background first-party request (API call, image) never enters browser
                        # history and never becomes a page's Referer; only the site's own logs see it.
                        severity = Severity.LOW
                        rationale_parts.append("Downgraded: first-party subresource URL (not a page navigation)")

                    if hit.kind == "jwt":
                        payload = hit.detail.get("payload") if isinstance(hit.detail.get("payload"), dict) else {}
                        contexts_seen = jwt_contexts.get(hit.value, {ISOLATION_GROUPS.get(ev.phase, ev.phase.value)})
                        jwt_class, jwt_reasons = classify_jwt(payload, f.key, contexts_seen)

                        if jwt_class == "static_config":
                            extra_tags.extend(["static-jwt", "sdk-config"])
                            if len(contexts_seen) >= 2:
                                extra_tags.append("cross-context-identical")
                            if eff_party == Party.AFFILIATE:
                                severity = Severity.INFO
                            elif f.location in ("query", "path") and not is_external_third_party(eff_party):
                                severity = Severity.INFO
                            elif eff_party == Party.FIRST:
                                severity = Severity.INFO
                            else:
                                severity = Severity.LOW if len(contexts_seen) < 2 else Severity.INFO
                            rationale_parts.append(
                                "Downgraded: " + "; ".join(jwt_reasons or ["JWT lacks user-level claims"])
                            )
                            if eff_party == Party.AFFILIATE:
                                rationale_parts.append(f"destination {ev.host} is affiliate/sister-company telemetry")
                        elif jwt_class == "opaque":
                            severity = Severity.LOW if eff_party == Party.AFFILIATE else Severity.MEDIUM
                            confidence = Confidence.MEDIUM
                            rationale_parts.append("Capped: " + "; ".join(jwt_reasons))
                        elif jwt_class in ("user_pii", "auth_session"):
                            if eff_party == Party.FIRST:
                                severity = Severity.HIGH
                            elif eff_party == Party.AFFILIATE:
                                severity = Severity.HIGH if jwt_class == "auth_session" else Severity.MEDIUM
                                rationale_parts.append(f"destination {ev.host} is corporate/affiliate telemetry")
                            else:
                                severity = Severity.CRITICAL
                    elif hit.kind == "api_key" and not hit.detail.get("secret"):
                        severity = Severity.MEDIUM
                        rationale_parts.append("Capped: matched key format is typically a public/client-side identifier")
                    elif eff_party == Party.AFFILIATE and hit.kind in ("email", "hashed_email", "phone"):
                        severity = Severity.MEDIUM
                        rationale_parts.append(f"Capped: destination {ev.host} is corporate/affiliate telemetry")

                    if eff_party == Party.AFFILIATE:
                        extra_tags.append("affiliate")

                    label = (
                        "Static SDK/app JWT"
                        if (hit.kind == "jwt" and jwt_class == "static_config")
                        else LABELS[hit.kind]
                    )
                    where = LOCATION_LABEL.get(f.location, f.location)
                    if eff_party == Party.AFFILIATE:
                        dest = f"affiliate endpoint {ev.host}"
                    elif is_external_third_party(eff_party):
                        dest = f"third party {ev.host}"
                    else:
                        dest = f"first-party URL on {ev.host}"
                    key_txt = f" (parameter '{f.key}')" if f.key else ""
                    base_url = ev.url.split("?", 1)[0]

                    items = [
                        request_evidence(
                            ev,
                            f"{label} found in {where}{key_txt}",
                            excerpt=f"{f.key}={hit.value}" if f.key else hit.value,
                        )
                    ]
                    sensitive = [SensitiveValue(kind=hit.kind, value=hit.value)]
                    if hit.kind == "hashed_email" and hit.detail.get("method") == "correlated":
                        matched = hit.detail["matched_email"]
                        source = ctx.index.emails.get(matched, "observed content")
                        items.append(EvidenceItem(
                            kind="correlation",
                            summary=f"Value equals {hit.detail['algo'].upper()}(lowercase email) of an address seen in {source}",
                            excerpt=f"{hit.detail['algo']}('{matched}') = {hit.value}",
                            data={"algo": hit.detail["algo"], "source": source},
                        ))
                        sensitive.append(SensitiveValue(kind="email", value=matched))
                    if hit.kind == "jwt":
                        contexts_seen = sorted(jwt_contexts.get(hit.value, {ISOLATION_GROUPS.get(ev.phase, ev.phase.value)}))
                        items.append(EvidenceItem(
                            kind="correlation",
                            summary=f"Token decodes as a JWT (classification: {jwt_class})",
                            data={
                                "alg": hit.detail.get("alg"),
                                "claims": hit.detail.get("claims"),
                                "classification": jwt_class,
                                "contexts_seen": contexts_seen,
                            },
                        ))
                    if hit.kind == "api_key":
                        items.append(EvidenceItem(
                            kind="correlation",
                            summary=f"Matches {hit.detail.get('pattern')} format",
                            data={"pattern": hit.detail.get("pattern")},
                        ))

                    party_tag = (
                        "affiliate"
                        if eff_party == Party.AFFILIATE
                        else "third-party"
                        if is_external_third_party(eff_party)
                        else "first-party"
                    )
                    findings.append(Finding(
                        detector=self.name,
                        title=f"{label} sent to {dest} via {where}",
                        description=_sink_description(
                            label=label,
                            hit_kind=hit.kind,
                            jwt_class=jwt_class,
                            location=f.location,
                            where=where,
                            key_txt=key_txt,
                            method=ev.method,
                            resource_type=ev.resource_type,
                            base_url=base_url,
                            host=ev.host,
                            party=eff_party,
                        ),
                        severity=severity,
                        confidence=confidence,
                        phase=ev.phase,
                        page_url=ev.page_url,
                        target=ev.host,
                        party=eff_party,
                        cwe="CWE-598" if f.location in ("query", "path") else ("CWE-200" if jwt_class == "static_config" else "CWE-359"),
                        tags=sorted({"pii" if jwt_class != "static_config" else "telemetry", hit.kind, party_tag, *extra_tags}),
                        evidence=EvidenceChain(items=items),
                        remediation=_sink_remediation(hit.kind, jwt_class, f.location, eff_party),
                        rationale="; ".join(rationale_parts),
                        classification=jwt_class,
                        dedupe_key=f"{hit.kind}:{ev.host}:{f.location}:{f.key}",
                        sensitive_values=sensitive,
                    ))
        return findings
