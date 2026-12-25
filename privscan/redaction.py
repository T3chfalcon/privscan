"""Pure, non-destructive redaction sanitizer applied strictly on export or UI toggle.

During capture, detection, and verification, privscan keeps raw evidence intact locally
for accurate triage and debugging. This module provides pure functions that return
deep-copied, redacted versions of strings, dicts, or ``ScanReport`` instances without
ever mutating the caller's input.
"""

from __future__ import annotations

import copy
import re
from typing import Any, overload
from urllib.parse import quote, quote_plus, unquote

from .models import ScanReport, SensitiveValue
from .pii import API_KEY_PATTERNS, EMAIL_RE, JWT_RE, is_valid_email, is_valid_phone

REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"
REDACTED_CANARY = "[REDACTED_CANARY]"
REDACTED_COOKIE = "[REDACTED_COOKIE]"
REDACTED_PHONE = "[REDACTED_PHONE]"
REDACTED_HASH = "[REDACTED_HASH]"
REDACTED_SESSION = "[REDACTED_SESSION]"

# Raw and URL-encoded synthetic canary values (does not match ``pvscn…<canary>``).
CANARY_RAW_RE = re.compile(
    r"pvscn[0-9a-f]{3,16}(?:f\d+)?(?:(?:@|%40)example\.invalid|-Pw!9)?",
    re.I,
)

# URL-encoded emails (``user%40domain.tld``), validated after decoding.
EMAIL_ENC_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}%40(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9\-])",
    re.I,
)

# Authorization headers and standalone Bearer tokens.
AUTH_HEADER_RE = re.compile(
    r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s\"'<>\\,;\[\]\r\n]{6,})"
)
BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=\-]{12,})")

# Cookie / Set-Cookie headers and JSON cookie fields.
COOKIE_HEADER_LINE_RE = re.compile(r"(?im)\b((?:Set-)?Cookie\s*:\s*)([^\r\n\"']+)")
COOKIE_JSON_RE = re.compile(r'(?i)("(?:cookie|set-cookie)"\s*:\s*")([^"\[\]]+)(")')
_COOKIE_ATTRS = frozenset({
    "path", "domain", "expires", "max-age", "samesite", "httponly", "secure", "partitioned", "priority",
})

# URL query / fragment secrets (excluding ``[``, ``]``, ``<``, ``>`` so placeholders stay intact).
_SECRET_KEYS = (
    r"token|access_token|id_token|refresh_token|auth|auth_token|code|session|sess|sid|session_id|"
    r"key|api_key|apikey|secret|client_secret|password|passwd|pwd|reset|reset_token|otp|signature|sig|jwt|ticket"
)
URL_SECRET_RE = re.compile(r"(?i)([?&;](?:" + _SECRET_KEYS + r")=)([^&#;\s\"'<>\\\[\]]{6,})")
URL_SECRET_ENC_RE = re.compile(r"(?i)((?:%3F|%26)(?:" + _SECRET_KEYS + r")%3D)([^&%;\s\"'<>\\\[\]]{6,})")

# Keyed phone numbers in query strings, headers, or JSON-like payloads.
PHONE_FIELD_RE = re.compile(
    r"(?i)(\b(?:phone|phone_?number|tel|telephone|mobile|msisdn)(?:\s*[\"']?\s*[:=]\s*[\"']?))"
    r"(\+?[0-9][0-9\s().\-]{8,18})"
)

# UUID-style identifiers (tracking/device IDs); never part of privscan's own IDs.
UUID_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z])")

# Long hex digests (MD5/SHA-1/SHA-256/SHA-512). Finding IDs (``PS-<16 hex>``) are untouched.
LONG_HEX_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,128}(?![0-9A-Za-z])")

_COOKIE_DICT_KEYS = frozenset({"cookie", "set-cookie", "set_cookie"})
_TOKEN_DICT_KEYS = frozenset({
    "authorization",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "api_key",
    "apikey",
    "client_secret",
    "secret",
    "password",
    "passwd",
    "token",
})

_KIND_TO_PLACEHOLDER = {
    "email": REDACTED_EMAIL,
    "hashed_email": REDACTED_HASH,
    "canary": REDACTED_CANARY,
    "phone": REDACTED_PHONE,
    "jwt": REDACTED_TOKEN,
    "api_key": REDACTED_TOKEN,
    "token": REDACTED_TOKEN,
    "credential": REDACTED_TOKEN,
    "secret": REDACTED_TOKEN,
    "cookie": REDACTED_COOKIE,
    "identifier": REDACTED_TOKEN,
}


def _is_already_masked(value: str) -> bool:
    return "[REDACTED_" in value or "<redacted" in value


def _scrub_cookie_header(match: re.Match[str]) -> str:
    prefix, value = match.group(1), match.group(2)
    is_set_cookie = prefix.lower().startswith("set-cookie")
    parts = value.split(";")
    scrubbed_parts: list[str] = []
    for idx, part in enumerate(parts):
        stripped = part.strip()
        if "=" not in stripped:
            scrubbed_parts.append(part)
            continue
        name, _, val = stripped.partition("=")
        name_l = name.strip().lower()
        if is_set_cookie and idx > 0 and name_l in _COOKIE_ATTRS:
            scrubbed_parts.append(part)
        elif val.strip() == REDACTED_COOKIE or val.strip().startswith("<redacted"):
            scrubbed_parts.append(part)
        else:
            lead = part[: len(part) - len(part.lstrip())]
            scrubbed_parts.append(f"{lead}{name}={REDACTED_COOKIE}")
    return prefix + ";".join(scrubbed_parts)


def _scrub_enc_email(match: re.Match[str]) -> str:
    raw = match.group(1)
    if is_valid_email(unquote(raw)):
        return REDACTED_EMAIL
    return raw


def _scrub_plain_email(match: re.Match[str]) -> str:
    raw = match.group(1)
    if is_valid_email(raw):
        return REDACTED_EMAIL
    return match.group(0)


def _scrub_phone(match: re.Match[str]) -> str:
    prefix, raw = match.group(1), match.group(2)
    trimmed = raw.rstrip(" \t")
    trail = raw[len(trimmed):]
    if is_valid_phone(trimmed):
        return f"{prefix}{REDACTED_PHONE}{trail}"
    return match.group(0)


def _placeholder_for_kind(kind: str) -> str:
    return _KIND_TO_PLACEHOLDER.get(kind.lower(), REDACTED_TOKEN)


def _apply_replacements(text: str, replacements: dict[str, str]) -> str:
    if not text or not replacements:
        return text
    for raw in sorted(replacements, key=len, reverse=True):
        if raw in text:
            text = text.replace(raw, replacements[raw])
    return text


def sanitize_text(text: str, replacements: dict[str, str] | None = None) -> str:
    """Apply centralized export redaction to *text* (pure and idempotent)."""
    if not text:
        return text
    if replacements:
        text = _apply_replacements(text, replacements)
    # 1. Canaries first so synthetic ``pvscn...@example.invalid`` gets REDACTED_CANARY.
    text = CANARY_RAW_RE.sub(REDACTED_CANARY, text)
    # 2. JWTs and known provider API keys.
    text = JWT_RE.sub(REDACTED_TOKEN, text)
    for pat in API_KEY_PATTERNS:
        text = pat.regex.sub(REDACTED_TOKEN, text)
    # 3. Authorization headers and Bearer tokens.
    text = AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{REDACTED_TOKEN}", text)
    text = BEARER_RE.sub(lambda m: f"{m.group(1)}{REDACTED_TOKEN}", text)
    # 4. Cookie / Set-Cookie headers and JSON cookie fields.
    text = COOKIE_HEADER_LINE_RE.sub(_scrub_cookie_header, text)
    text = COOKIE_JSON_RE.sub(lambda m: f"{m.group(1)}{REDACTED_COOKIE}{m.group(3)}", text)
    # 5. URL-encoded and plain email addresses.
    text = EMAIL_ENC_RE.sub(_scrub_enc_email, text)
    text = EMAIL_RE.sub(_scrub_plain_email, text)
    # 6. URL secret query parameters (raw and percent-encoded).
    text = URL_SECRET_RE.sub(lambda m: f"{m.group(1)}{REDACTED_TOKEN}", text)
    text = URL_SECRET_ENC_RE.sub(lambda m: f"{m.group(1)}{REDACTED_TOKEN}", text)
    # 7. Keyed phone numbers.
    text = PHONE_FIELD_RE.sub(_scrub_phone, text)
    # 8. UUID-style identifiers, then long hex digests (32-128 hex chars).
    text = UUID_RE.sub(REDACTED_TOKEN, text)
    text = LONG_HEX_RE.sub(REDACTED_HASH, text)
    return text


def sanitize_obj(obj: Any, replacements: dict[str, str] | None = None) -> Any:
    """Recursively return a deep-copied, redacted JSON-compatible structure."""
    if isinstance(obj, str):
        return sanitize_text(obj, replacements)
    if isinstance(obj, list):
        return [sanitize_obj(item, replacements) for item in obj]
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            k_lower = str(k).strip().lower()
            if k_lower in _COOKIE_DICT_KEYS:
                if isinstance(v, str):
                    out[k] = v if (not v or _is_already_masked(v)) else REDACTED_COOKIE
                elif isinstance(v, list):
                    out[k] = [
                        (item if (not item or _is_already_masked(item)) else REDACTED_COOKIE)
                        if isinstance(item, str) else sanitize_obj(item, replacements)
                        for item in v
                    ]
                else:
                    out[k] = sanitize_obj(v, replacements)
            elif k_lower in _TOKEN_DICT_KEYS and isinstance(v, str):
                out[k] = v if (len(v) < 4 or _is_already_masked(v)) else REDACTED_TOKEN
            else:
                out[k] = sanitize_obj(v, replacements)
        return out
    return copy.deepcopy(obj)


def _collect_sensitive_replacements(report: ScanReport) -> dict[str, str]:
    """Raw value -> placeholder for every known secret.

    Sources: the report's pre-filter ``sensitive_registry`` (secrets from *all* raw findings,
    including ones dropped by --min-confidence/allowlist, plus typed canaries), the surviving
    findings, and cross-context identifiers in the consent matrix.
    """
    values = [*report.sensitive_registry, *(sv for f in report.findings for sv in f.sensitive_values)]
    if report.matrix is not None:
        values += [SensitiveValue(kind="identifier", value=s.value) for s in report.matrix.stable_identifiers]
    replacements: dict[str, str] = {}
    for sv in values:
        raw = sv.value.strip()
        if len(raw) < 4 or _is_already_masked(raw):
            continue
        placeholder = _placeholder_for_kind(sv.kind)
        replacements.setdefault(raw, placeholder)
        for enc in (quote(raw, safe=""), quote_plus(raw), quote(raw, safe="@")):
            if enc != raw:
                replacements.setdefault(enc, placeholder)
    return replacements


def _mask_structural(data: dict[str, Any]) -> None:
    """Fields that hold tracking values by definition are masked unconditionally, so a report
    reloaded from disk (no registry) still cannot leak them."""
    matrix = data.get("matrix")
    if isinstance(matrix, dict):
        for sid in matrix.get("stable_identifiers") or []:
            if isinstance(sid, dict) and isinstance(sid.get("value"), str) and not _is_already_masked(sid["value"]):
                sid["value"] = REDACTED_TOKEN


@overload
def redact_report(report: ScanReport) -> ScanReport: ...


@overload
def redact_report(report: dict[str, Any]) -> dict[str, Any]: ...


def redact_report(report: ScanReport | dict[str, Any]) -> ScanReport | dict[str, Any]:
    """Pure, non-destructive redaction of a ``ScanReport`` or raw report dict.

    Never mutates the input object. Returns a deep-copied redacted instance with
    ``redacted=True``.
    """
    if isinstance(report, ScanReport):
        replacements = _collect_sensitive_replacements(report)
        data = sanitize_obj(report.model_dump(mode="json"), replacements)
        _mask_structural(data)
        data["redacted"] = True
        return ScanReport.model_validate(data)
    data = sanitize_obj(copy.deepcopy(report))
    _mask_structural(data)
    data["redacted"] = True
    return data


def mask_session_values(report: ScanReport, values: list[str]) -> ScanReport:
    """Replace authenticated-session cookie/storage values everywhere in *report*, without
    any other redaction. Applied to every report of an authenticated scan - raw local JSON
    included - because they are live credentials, not evidence."""
    if not values:
        return report
    replacements: dict[str, str] = {}
    for raw in values:
        if len(raw) < 6:
            continue
        replacements.setdefault(raw, REDACTED_SESSION)
        for enc in (quote(raw, safe=""), quote_plus(raw)):
            if enc != raw:
                replacements.setdefault(enc, REDACTED_SESSION)

    def walk(obj: Any) -> Any:
        if isinstance(obj, str):
            return _apply_replacements(obj, replacements)
        if isinstance(obj, list):
            return [walk(o) for o in obj]
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        return obj

    out = ScanReport.model_validate(walk(report.model_dump(mode="json")))
    out.sensitive_registry = [*report.sensitive_registry,
                              *(SensitiveValue(kind="cookie", value=v) for v in values if len(v) >= 6)]
    return out


def sanitize_report(report: ScanReport, *, force: bool = False) -> ScanReport:
    """Return a redacted copy when ``report.redacted`` or *force* is True."""
    if not report.redacted and not force:
        return report
    return redact_report(report)


def sanitize_export_text(text: str, redacted: bool) -> str:
    """Sanitize final rendered export text when *redacted* is True."""
    return sanitize_text(text) if redacted else text


redact_text = sanitize_text
redact_obj = sanitize_obj

__all__ = [
    "REDACTED_CANARY",
    "REDACTED_COOKIE",
    "REDACTED_EMAIL",
    "REDACTED_HASH",
    "REDACTED_PHONE",
    "REDACTED_SESSION",
    "REDACTED_TOKEN",
    "mask_session_values",
    "redact_obj",
    "redact_report",
    "redact_text",
    "sanitize_export_text",
    "sanitize_obj",
    "sanitize_report",
    "sanitize_text",
]
