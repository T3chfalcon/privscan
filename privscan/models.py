"""Strict Pydantic v2 schemas shared by the engine, detectors and reporters."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


# --------------------------------------------------------------------------- enums


class Confidence(str, Enum):
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CONFIRMED = "CONFIRMED"

    @property
    def rank(self) -> int:
        return _CONF_RANK[self]

    @classmethod
    def parse(cls, value: str | "Confidence") -> "Confidence":
        if isinstance(value, Confidence):
            return value
        return cls(str(value).strip().upper())


_CONF_RANK = {Confidence.MEDIUM: 1, Confidence.HIGH: 2, Confidence.CONFIRMED: 3}


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEV_RANK[self]

    @classmethod
    def parse(cls, value: str | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        return cls(str(value).strip().upper())


_SEV_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Phase(str, Enum):
    BASELINE = "baseline"   # fresh context, no interaction
    ACTIVE = "active"       # scroll + hover + idle + canary input, no consent choice
    REJECT = "reject"       # "Reject All" clicked, page reloaded
    ACCEPT = "accept"       # "Accept All" clicked, page reloaded
    GPC = "gpc"             # Sec-GPC: 1 + navigator.globalPrivacyControl
    DNT = "dnt"             # DNT: 1 + navigator.doNotTrack
    CRAWL = "crawl"         # same-origin BFS in the post-reject state


class Party(str, Enum):
    FIRST = "first_party"
    AFFILIATE = "affiliate"
    THIRD = "third_party"
    CLOAKED = "cloaked_third_party"


HookApi = Literal[
    "canvas", "webgl", "audio", "ua_ch", "media_devices",
    "storage", "cookie", "beacon", "fetch", "xhr",
    "privacy_signal", "dom_observer", "listener", "resource",
]


# --------------------------------------------------------------------------- captures


class NetworkEvent(StrictModel):
    id: str
    phase: Phase
    page_url: str
    frame_url: str | None = None
    url: str
    method: str
    resource_type: str
    ts_ms: float
    request_headers: dict[str, str] = Field(default_factory=dict)
    post_data: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    mime_type: str | None = None
    response_body: str | None = None
    failure: str | None = None
    initiator_url: str | None = None
    redirected_from: str | None = None
    party: Party
    site: str
    host: str


class CookieRecord(StrictModel):
    name: str
    value: str
    domain: str
    path: str = "/"
    expires: float = -1
    http_only: bool = False
    secure: bool = False
    same_site: str | None = None
    party: Party


class StorageSnapshot(StrictModel):
    phase: Phase
    page_url: str
    ts_ms: float
    epoch_s: float
    cookies: list[CookieRecord] = Field(default_factory=list)
    local_storage: dict[str, dict[str, str]] = Field(default_factory=dict)
    session_storage: dict[str, dict[str, str]] = Field(default_factory=dict)


class HookInvocation(StrictModel):
    phase: Phase
    page_url: str
    frame_url: str
    ts_ms: float
    api: HookApi
    method: str
    detail: dict[str, Any] = Field(default_factory=dict)
    stack: list[str] = Field(default_factory=list)
    script_url: str | None = None


class DocumentSnapshot(StrictModel):
    phase: Phase
    requested_url: str
    url: str
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    html: str = ""
    referrer_policy: str | None = None
    meta_referrer: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    ts_ms: float = 0.0
    inputs: list[dict[str, Any]] = Field(default_factory=list)


ConsentOutcome = Literal["rejected", "accepted", "dismissed", "not_found", "click_failed", "not_attempted"]


class ConsentAction(StrictModel):
    outcome: ConsentOutcome
    choice: Literal["reject", "accept"] = "reject"
    depth: int | None = None  # clicks needed to perform the choice (1 = directly on the banner)
    click_path: list[str] = Field(default_factory=list)
    accept_depth: int | None = None  # 1 if "Accept" was offered on the first layer
    accept_style: dict[str, Any] | None = None
    reject_style: dict[str, Any] | None = None
    strategy: str | None = None
    cmp: str | None = None
    selector: str | None = None
    button_text: str | None = None
    frame_url: str | None = None
    page_url: str | None = None
    ts_ms: float | None = None
    banner_hidden_after: bool | None = None
    cookies_before: list[str] = Field(default_factory=list)
    cookies_after: list[str] = Field(default_factory=list)
    error: str | None = None


class InteractionStep(StrictModel):
    ts_ms: float
    kind: Literal["scroll", "hover", "type", "blur", "idle", "submit"]
    target: str
    detail: dict[str, Any] = Field(default_factory=dict)


class CanaryRecord(StrictModel):
    value: str
    field_selector: str
    field_name: str
    field_type: str
    form_kind: Literal["login", "search", "newsletter", "contact", "generic"]
    typed_at_ms: float
    blurred_at_ms: float | None = None
    submitted: bool = False


class InteractionLog(StrictModel):
    canary_token: str
    steps: list[InteractionStep] = Field(default_factory=list)
    canaries: list[CanaryRecord] = Field(default_factory=list)
    submitted_at_ms: float | None = None
    scroll_height: int | None = None


class ServiceWorkerRecord(StrictModel):
    scope: str
    script_url: str | None = None
    script_source: str | None = None


class CacheEntry(StrictModel):
    cache_name: str
    url: str
    content_type: str = ""
    body: str = ""


class PhaseCapture(StrictModel):
    phase: Phase
    started_epoch_ms: float
    network: list[NetworkEvent] = Field(default_factory=list)
    hooks: list[HookInvocation] = Field(default_factory=list)
    storage: list[StorageSnapshot] = Field(default_factory=list)
    documents: list[DocumentSnapshot] = Field(default_factory=list)
    pages: list[str] = Field(default_factory=list)
    consent: ConsentAction | None = None
    errors: list[str] = Field(default_factory=list)
    interactions: InteractionLog | None = None
    service_workers: list[ServiceWorkerRecord] = Field(default_factory=list)
    cache_entries: list[CacheEntry] = Field(default_factory=list)
    flags: dict[str, Any] = Field(default_factory=dict)


class ScanCapture(StrictModel):
    target_url: str
    first_party_sites: list[str]
    authenticated: bool = False
    #: cookie/storage values from the authenticated session (never serialized)
    session_values: list[str] = Field(default_factory=list, exclude=True)
    phases: dict[str, PhaseCapture] = Field(default_factory=dict)

    def phase(self, phase: Phase) -> PhaseCapture | None:
        return self.phases.get(phase.value)


# --------------------------------------------------------------------------- findings

EvidenceKind = Literal[
    "network_request", "storage", "cookie", "hook", "document", "consent", "dns", "correlation"
]


class EvidenceItem(StrictModel):
    kind: EvidenceKind
    summary: str
    url: str | None = None
    excerpt: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class EvidenceChain(StrictModel):
    items: list[EvidenceItem] = Field(default_factory=list)
    reproduction: str | None = None
    reproduction_kind: Literal["curl", "playwright"] | None = None


class SensitiveValue(StrictModel):
    kind: str
    value: str


class Finding(StrictModel):
    id: str = ""
    detector: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    phase: Phase
    page_url: str
    target: str
    party: Party | None = None
    cwe: str | None = None
    tags: list[str] = Field(default_factory=list)
    evidence: EvidenceChain = Field(default_factory=EvidenceChain)
    remediation: str = ""
    rationale: str = ""
    #: structured detector classification (e.g. JWT class: user_pii | auth_session | static_config | opaque);
    #: consumed by severity calibration instead of parsing free-text rationale.
    classification: str | None = None
    #: payout category (see privscan.bounty.CATEGORIES), assigned after verification
    category: str | None = None
    dedupe_key: str
    occurrences: int = 1
    # Raw values used for redaction; never serialized.
    sensitive_values: list[SensitiveValue] = Field(default_factory=list, exclude=True)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            digest = hashlib.sha1(f"{self.detector}|{self.dedupe_key}".encode()).hexdigest()[:16]
            object.__setattr__(self, "id", f"PS-{digest}")


Verdict = Literal["honored", "violated", "inconclusive", "no_banner"]


class ConsentDiff(StrictModel):
    banner_detected: bool
    action: ConsentAction | None = None
    verdict: Verdict
    baseline_tracker_hosts: list[str] = Field(default_factory=list)
    post_reject_tracker_hosts: list[str] = Field(default_factory=list)
    persisted_tracker_hosts: list[str] = Field(default_factory=list)
    new_tracker_hosts_after_reject: list[str] = Field(default_factory=list)
    stopped_tracker_hosts: list[str] = Field(default_factory=list)
    cookies_set_after_reject: list[str] = Field(default_factory=list)
    baseline_request_count: int = 0
    post_reject_request_count: int = 0


class MatrixRow(StrictModel):
    phase: Phase
    requests: int
    third_party_hosts: list[str] = Field(default_factory=list)
    tracking_hosts: list[str] = Field(default_factory=list)
    cookies: int = 0
    storage_keys: int = 0


class MatrixPair(StrictModel):
    a: Phase
    b: Phase
    only_in_a: list[str] = Field(default_factory=list)
    only_in_b: list[str] = Field(default_factory=list)
    shared: list[str] = Field(default_factory=list)


class StableIdentifier(StrictModel):
    host: str
    key: str
    value: str
    contexts: list[Phase]


class ConsentMatrix(StrictModel):
    rows: list[MatrixRow] = Field(default_factory=list)
    pairs: list[MatrixPair] = Field(default_factory=list)
    accept_only_trackers: list[str] = Field(default_factory=list)
    gpc_verdict: Literal["respected", "ignored", "no_tracking", "not_run"] = "not_run"
    dnt_verdict: Literal["changes_behavior", "ignored", "no_tracking", "not_run"] = "not_run"
    stable_identifiers: list[StableIdentifier] = Field(default_factory=list)


class ThirdPartyOrigin(StrictModel):
    """One third-party *entity* (eTLD+1, or CNAME target for cloaked subdomains)."""
    site: str
    hosts: list[str] = Field(default_factory=list)
    cloaked_via: list[str] = Field(default_factory=list)
    requests: int
    phases: list[Phase]
    tracking: bool
    resource_types: list[str] = Field(default_factory=list)


class PostureScorecard(StrictModel):
    grade: Literal["A", "B", "C", "D", "F"]
    score: int
    tier_counts: dict[str, int] = Field(default_factory=dict)
    third_party_origins: list[ThirdPartyOrigin] = Field(default_factory=list)
    storage: dict[str, int | float] = Field(default_factory=dict)
    cmp: dict[str, Any] = Field(default_factory=dict)
    hardening_wins: list[str] = Field(default_factory=list)
    summary: str = ""


class ScanSettings(StrictModel):
    url: str
    max_pages: int = Field(default=1, ge=1, le=500)
    timeout_ms: int = Field(default=30_000, ge=1_000)
    settle_ms: int = Field(default=2_500, ge=0)
    consent_wait_ms: int = Field(default=4_000, ge=0)
    headless: bool = True
    allow_scope: list[str] = Field(default_factory=list)
    deny_scope: list[str] = Field(default_factory=list)
    host_resolver_rules: str | None = None
    resolve_cname: bool = True
    min_confidence: Confidence = Confidence.MEDIUM
    redact_evidence: bool = False
    allowlist_path: str | None = None
    ignore_https_errors: bool = False
    body_limit_bytes: int = 2_000_000
    user_agent: str | None = None
    full_matrix: bool = True
    matrix_profile: Literal["full", "fast"] = "full"
    reduced_headers: bool = False
    idle_backoff: bool = True
    quiet_ms: int = Field(default=1_200, ge=100)
    active_browse: bool = True
    idle_wait_ms: int = Field(default=5_000, ge=0)
    scroll_pause_ms: int = Field(default=700, ge=0)
    max_hover: int = Field(default=12, ge=0)
    allow_form_submit: bool = False
    #: authenticated scanning: Playwright storage-state JSON (session of an account you own)
    storage_state_path: str | None = None
    #: type canaries into forms while authenticated (off: authenticated apps often autosave input)
    auth_canaries: bool = False
    #: bug-bounty program file (scope, headers, rate limit, payout filtering)
    program_path: str | None = None
    #: keep program-excluded findings in the report, tagged "excluded-by-program"
    show_excluded: bool = False


class ExcludedFinding(StrictModel):
    id: str
    title: str
    detector: str
    category: str
    severity: Severity
    reason: str


class BountySummary(StrictModel):
    program: str
    platform: str | None = None
    handle: str | None = None
    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    excluded_categories: list[str] = Field(default_factory=list)
    min_confidence: Confidence = Confidence.HIGH
    rate_limit_rps: float | None = None
    header_names: list[str] = Field(default_factory=list)
    reportable: int = 0
    excluded_counts: dict[str, int] = Field(default_factory=dict)
    excluded: list[ExcludedFinding] = Field(default_factory=list)


class ScanReport(StrictModel):
    schema_version: str = "1.0"
    tool: str = "privscan"
    tool_version: str
    mode: Literal["scan", "diff-consent"] = "scan"
    target_url: str
    first_party_sites: list[str] = Field(default_factory=list)
    started_at: datetime
    finished_at: datetime
    settings: dict[str, Any] = Field(default_factory=dict)
    phases_run: list[Phase] = Field(default_factory=list)
    pages_visited: list[str] = Field(default_factory=list)
    consent_diff: ConsentDiff | None = None
    matrix: ConsentMatrix | None = None
    scorecard: PostureScorecard | None = None
    findings: list[Finding] = Field(default_factory=list)
    stats: dict[str, int | float | str] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    redacted: bool = False
    authenticated: bool = False
    bounty: BountySummary | None = None
    #: Every secret any detector saw - including findings later dropped by --min-confidence or the
    #: allowlist - plus typed canaries. In-memory only (never serialized); feeds export redaction.
    sensitive_registry: list[SensitiveValue] = Field(default_factory=list, exclude=True)
