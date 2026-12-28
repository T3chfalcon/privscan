"""Bug-bounty mode: program scope, identification headers, rate limiting and payout-oriented
finding filtering.

A program file (YAML) describes what a bounty program allows and pays for::

    name: Example Corp
    platform: hackerone
    handle: yourhandle
    scope:
      in: ["example.com", "*.example.com"]
      out: ["status.example.com", "*/careers/*"]
    headers: {X-Bug-Bounty: yourhandle}
    user_agent_suffix: "privscan-research (HackerOne: yourhandle)"
    rate_limit_rps: 2
    exclude_preset: standard        # typical "won't pay" list (tracking, headers, cookie flags, ...)
    exclude_categories: []          # extra categories to drop
    include_categories: []          # categories to keep even if the preset excludes them
    min_confidence: HIGH
    allow_form_submit: false

Scope is enforced *before* any request is made: an out-of-scope target is refused, the crawl
never leaves scope, and identification headers are attached only to in-scope requests (never
leaked to third-party trackers).
"""

from __future__ import annotations

import asyncio
import fnmatch
import time
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .identity import host_of
from .models import BountySummary, Confidence, ExcludedFinding, Finding, Party, Severity

# ------------------------------------------------------------------------------ categories

#: category -> human description (also the vocabulary for exclude/include lists)
CATEGORIES: dict[str, str] = {
    "data_leak": "Personal data sent to a third party (PII, hashed email, canary input)",
    "credential_leak": "Credentials or session tokens exposed (JWT, API key, token in Referer/URL)",
    "sdk_config": "Static SDK/app configuration tokens (public by design)",
    "pii_exposure": "Personal data exposed to unauthenticated visitors or persisted insecurely",
    "url_pii": "Personal data placed in first-party URLs (logs, history)",
    "tracking_consent": "Tracking before consent / after opt-out, ignored GPC",
    "do_not_track": "Do Not Track ignored",
    "fingerprinting": "Browser fingerprinting and stateless device identifiers",
    "session_replay": "Session-replay recorders and masking gaps",
    "fourth_party": "Indirectly loaded (fourth-party) vendors",
    "third_party_assets": "Third-party fonts/assets exposing visitor IPs",
    "dark_pattern": "Consent-banner dark patterns",
    "security_headers": "Missing or weak security/privacy headers",
    "cookie_flags": "Cookie attribute hygiene (HttpOnly/Secure/SameSite, lifetime)",
    "service_worker": "Service-worker persistence",
    "other": "Uncategorised",
}

#: Common "won't pay / informative" classes on HackerOne / Bugcrowd style programs.
EXCLUDE_PRESETS: dict[str, frozenset[str]] = {
    "none": frozenset(),
    "standard": frozenset({
        "tracking_consent", "do_not_track", "fingerprinting", "session_replay", "fourth_party",
        "third_party_assets", "dark_pattern", "security_headers", "cookie_flags", "service_worker", "sdk_config",
    }),
    "strict": frozenset({
        "tracking_consent", "do_not_track", "fingerprinting", "session_replay", "fourth_party",
        "third_party_assets", "dark_pattern", "security_headers", "cookie_flags", "service_worker", "url_pii",
        "sdk_config",
    }),
}

_EXTERNAL = (Party.THIRD, Party.CLOAKED)


def categorize(f: Finding) -> str:
    """Map a finding to a payout category from its detector, tags and party."""
    tags = set(f.tags)
    d = f.detector
    if d == "pii_in_transit":
        if "static-jwt" in tags or "sdk-config" in tags:
            return "sdk_config"
        if tags & {"jwt", "api_key"}:
            return "credential_leak"
        return "data_leak" if f.party in (*_EXTERNAL, Party.AFFILIATE) else "url_pii"
    if d == "canary_leak":
        return "credential_leak" if "Password" in f.title else ("data_leak" if f.party in _EXTERNAL else "url_pii")
    if d == "referer_leak":
        return "credential_leak" if f.title.startswith("Credential/token") else "data_leak"
    if d == "response_overfetch":
        return "pii_exposure"
    if d == "service_worker_audit":
        return "pii_exposure" if "cache-storage" in tags else "service_worker"
    if d == "storage_hygiene":
        if "web-storage" in tags and "email" in tags:
            return "pii_exposure"
        return "cookie_flags"
    if d in ("pre_consent_exfil", "consent_bypass"):
        return "tracking_consent"
    if d == "privacy_signals":
        if "dnt" in tags:
            return "do_not_track"
        if "gpc" in tags:
            return "tracking_consent"
        return "fingerprinting"
    if d == "fingerprinting_intent":
        return "fingerprinting"
    if d == "session_replay":
        return "session_replay"
    if d == "third_party_chain":
        return "third_party_assets" if "fonts" in tags else "fourth_party"
    if d == "dark_pattern":
        return "dark_pattern"
    if d == "header_hardening":
        return "pii_exposure" if f.title.startswith("Page with personal data is cacheable") else "security_headers"
    return "other"


# ------------------------------------------------------------------------------ program spec


class ProgramScope(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @field_validator("in_", "out")
    @classmethod
    def _unambiguous(cls, v: list[str]) -> list[str]:
        # Patterns without "/" are host globs; a wildcard pattern with neither "." nor "/" (e.g.
        # "*appointment*") can never match a host and was almost certainly meant as a URL glob.
        for pat in v:
            p = pat.strip()
            if "*" in p and "/" not in p and "." not in p:
                raise ValueError(f"ambiguous scope pattern {pat!r}: host globs need a dot (e.g. '*.example.com'); "
                                 f"for a URL path use a slash, e.g. '*/{p.strip('*')}*'")
        return v

    in_: list[str] = Field(alias="in", min_length=1)  # required: an empty scope would refuse every target
    out: list[str] = Field(default_factory=list)


class ProgramSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    platform: str | None = None
    handle: str | None = None
    scope: ProgramScope
    headers: dict[str, str] = Field(default_factory=dict)
    user_agent_suffix: str | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    #: also throttle static assets (scripts, styles, images, fonts, media). Off by default: rate
    #: limits protect application servers, and throttling cached assets only makes pages time out.
    rate_limit_static: bool = False
    exclude_preset: Literal["none", "standard", "strict"] = "standard"
    exclude_categories: list[str] = Field(default_factory=list)
    include_categories: list[str] = Field(default_factory=list)
    min_confidence: Confidence = Confidence.HIGH
    #: programs triage by impact: INFO/LOW items are never "reportable" by default
    min_severity: Severity = Severity.MEDIUM
    allow_form_submit: bool = False
    max_pages: int | None = Field(default=None, ge=1, le=500)

    @field_validator("exclude_categories", "include_categories")
    @classmethod
    def _known(cls, v: list[str]) -> list[str]:
        unknown = sorted(set(v) - set(CATEGORIES))
        if unknown:
            raise ValueError(f"unknown categories {unknown}; valid: {sorted(CATEGORIES)}")
        return v

    @field_validator("headers")
    @classmethod
    def _header_names(cls, v: dict[str, str]) -> dict[str, str]:
        for k, val in v.items():
            if not k or any(c in k for c in " :\r\n") or any(c in str(val) for c in "\r\n"):
                raise ValueError(f"invalid header {k!r}")
            if k.lower() in ("cookie", "authorization", "host", "content-length"):
                raise ValueError(f"header {k!r} may not be set by a program file")
        return v

    # ---------------------------------------------------------------- scope
    @staticmethod
    def _match(url: str, pattern: str) -> bool:
        p = pattern.strip().lower()
        u = url.lower()
        host = host_of(url)
        if "/" in p:  # URL glob, e.g. "*/careers/*" or "https://example.com/admin*"
            return fnmatch.fnmatch(u, p) or fnmatch.fnmatch(u.split("://", 1)[-1], p)
        if p.startswith("*."):
            base = p[2:]
            return host == base or host.endswith("." + base)
        return host == p or fnmatch.fnmatch(host, p)

    def in_scope(self, url: str) -> bool:
        if not url.startswith(("http://", "https://")):
            return False
        if any(self._match(url, p) for p in self.scope.out):
            return False
        return any(self._match(url, p) for p in self.scope.in_)

    @property
    def excluded(self) -> frozenset[str]:
        return (EXCLUDE_PRESETS[self.exclude_preset] | set(self.exclude_categories)) - set(self.include_categories)


def load_program(path: str | Path) -> ProgramSpec:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:  # surface as a clean validation error (CLI exit 2 / API 422)
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        raise ValueError(f"{Path(path).name}: invalid YAML{where}: {getattr(exc, 'problem', None) or exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return ProgramSpec.model_validate(data)


def check_target(program: ProgramSpec, url: str) -> None:
    if not program.in_scope(url):
        raise ValueError(f"target {url} is out of scope for program '{program.name}' "
                         f"(in: {program.scope.in_}, out: {program.scope.out})")


# ------------------------------------------------------------------------------ filtering


def apply_program(program: ProgramSpec, findings: list[Finding], *, show_excluded: bool = False
                  ) -> tuple[list[Finding], BountySummary]:
    """Keep only findings the program pays for (category not excluded, confidence >= program
    minimum, page in scope). Excluded findings are summarised, or kept and tagged when
    *show_excluded* is set."""
    kept: list[Finding] = []
    excluded: list[ExcludedFinding] = []
    for f in findings:
        cat = f.category or categorize(f)
        reason = None
        if cat in program.excluded:
            reason = f"category '{cat}' excluded by program"
        elif f.confidence.rank < program.min_confidence.rank:
            reason = f"confidence {f.confidence.value} below program minimum {program.min_confidence.value}"
        elif f.severity.rank < program.min_severity.rank:
            reason = f"severity {f.severity.value} below program minimum {program.min_severity.value}"
        elif f.page_url.startswith("http") and not program.in_scope(f.page_url):
            reason = "page out of scope"
        if reason is None:
            kept.append(f)
            continue
        excluded.append(ExcludedFinding(id=f.id, title=f.title, detector=f.detector, category=cat,
                                        severity=f.severity, reason=reason))
        if show_excluded:
            kept.append(f.model_copy(update={"tags": sorted({*f.tags, "excluded-by-program"})}))
    counts: dict[str, int] = {}
    for e in excluded:
        counts[e.category] = counts.get(e.category, 0) + 1
    summary = BountySummary(
        program=program.name, platform=program.platform, handle=program.handle,
        in_scope=list(program.scope.in_), out_of_scope=list(program.scope.out),
        excluded_categories=sorted(program.excluded), min_confidence=program.min_confidence,
        rate_limit_rps=program.rate_limit_rps, header_names=sorted(program.headers),
        reportable=sum(1 for f in kept if "excluded-by-program" not in f.tags),
        excluded_counts=dict(sorted(counts.items())), excluded=excluded,
    )
    return kept, summary


# ------------------------------------------------------------------------------ rate limiting


class RateLimiter:
    """Async token bucket shared by every browser context (requests to in-scope hosts only)."""

    def __init__(self, rps: float, burst: int | None = None) -> None:
        self.interval = 1.0 / rps
        self.capacity = float(burst or 1)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) / self.interval)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) * self.interval)


PROGRAM_TEMPLATE = """\
# privscan bug-bounty program file. Copy the scope and rules from the program's policy page.
name: Example Corp
platform: hackerone            # hackerone | bugcrowd | intigriti | yeswehack | private
handle: yourhandle
scope:
  in:
    - example.com
    - "*.example.com"
  out:
    - status.example.com
    - "*/careers/*"
# Identification headers many programs require (sent ONLY to in-scope hosts).
headers:
  X-Bug-Bounty: yourhandle
user_agent_suffix: "privscan-research (HackerOne: yourhandle)"
rate_limit_rps: 2              # max requests/second to in-scope hosts (all contexts combined)
rate_limit_static: false       # true = also throttle static assets (scripts/styles/images/fonts)
exclude_preset: standard       # none | standard | strict  (standard = typical "informative" classes)
exclude_categories: []         # add categories the policy lists as out of scope
include_categories: []         # re-enable categories the policy explicitly pays for
min_confidence: HIGH
min_severity: MEDIUM           # INFO/LOW are never reportable by default
allow_form_submit: false
# max_pages: 20
"""

__all__ = [
    "CATEGORIES", "EXCLUDE_PRESETS", "PROGRAM_TEMPLATE", "ProgramScope", "ProgramSpec", "RateLimiter",
    "apply_program", "categorize", "check_target", "load_program",
]
