"""End-to-end orchestration: capture -> detectors -> verifier -> report."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Literal

from . import __version__
from .analysis import Knowledge
from .detectors import ALL_DETECTORS, CONSENT_DETECTORS, DetectorContext, compute_consent_diff
from .auth import AuthError, AuthState, load_storage_state
from .bounty import ProgramSpec, apply_program, categorize, check_target, load_program
from .engine import ProgressFn, ScanEngine, ScanError
from .identity import CnameResolver, IdentityResolver
from .matrix import compute_matrix, plan
from .scorecard import build_scorecard
from .models import Finding, Phase, ScanCapture, ScanReport, ScanSettings
from .redaction import mask_session_values, redact_report
from .verifier import Verifier

log = logging.getLogger("privscan.pipeline")


def build_identity(settings: ScanSettings, knowledge: Knowledge) -> IdentityResolver:
    resolver = CnameResolver() if settings.resolve_cname and not settings.host_resolver_rules else None
    return IdentityResolver(
        target_url=settings.url,
        allow_scope=list(settings.allow_scope),
        resolver=resolver,
        cname_tracker_suffixes=knowledge.cname_tracker_suffixes,
    )


def prepare(settings: ScanSettings) -> tuple[ScanSettings, ProgramSpec | None, AuthState | None]:
    """Load + validate the program file and storage state; apply their constraints to settings.
    Raises ScanError (before any request is made) on scope or safety violations."""
    program: ProgramSpec | None = None
    auth: AuthState | None = None
    try:
        if settings.program_path:
            program = load_program(settings.program_path)
            check_target(program, settings.url)
            if settings.allow_form_submit and not program.allow_form_submit:
                raise ValueError(f"program '{program.name}' does not allow form submission (allow_form_submit: false)")
            if program.max_pages and settings.max_pages > program.max_pages:
                settings = settings.model_copy(update={"max_pages": program.max_pages})
        if settings.storage_state_path:
            if settings.allow_form_submit:
                raise ValueError("--allow-form-submit cannot be combined with --storage-state: "
                                 "submitting forms while logged in can change account data")
            auth = load_storage_state(settings.storage_state_path, settings.url)
    except (ValueError, AuthError) as exc:
        raise ScanError(str(exc)) from exc
    return settings, program, auth


def analyze(capture: ScanCapture, settings: ScanSettings, knowledge: Knowledge, identity: IdentityResolver,
            mode: Literal["scan", "diff-consent"] = "scan",
            program: ProgramSpec | None = None) -> tuple[list[Finding], ScanReport]:
    if program is None and settings.program_path:
        program = load_program(settings.program_path)
    started = datetime.now(timezone.utc)
    ctx = DetectorContext.build(capture, identity, knowledge)
    errors: list[str] = [e for pc in capture.phases.values() for e in pc.errors]
    raw: list[Finding] = []
    for cls in (ALL_DETECTORS if mode == "scan" else CONSENT_DETECTORS):
        try:
            raw.extend(cls().run(ctx))
        except Exception as exc:  # a detector bug must never sink the whole scan
            log.exception("detector %s failed", cls.name)
            errors.append(f"detector {cls.name} failed: {exc!r}")
    verifier = Verifier(knowledge, settings, capture)
    findings = [f.model_copy(update={"category": categorize(f)}) for f in verifier.process(raw)]
    pages: list[str] = []
    for pc in capture.phases.values():
        for p in pc.pages:
            if p not in pages:
                pages.append(p)
    consent_diff = compute_consent_diff(ctx)
    matrix = compute_matrix(ctx)
    scorecard = build_scorecard(ctx, findings, consent_diff, matrix)  # posture uses every finding
    bounty = None
    if program is not None:
        findings, bounty = apply_program(program, findings, show_excluded=settings.show_excluded)
    stats: dict[str, int | float | str] = {"raw_findings": len(raw), "findings": len(findings)}
    for name, pc in capture.phases.items():
        stats[f"{name}_requests"] = len(pc.network)
        stats[f"{name}_third_party_requests"] = sum(1 for e in pc.network if e.party.value != "first_party")
        stats[f"{name}_hook_invocations"] = len(pc.hooks)
    report = ScanReport(
        tool_version=__version__,
        mode=mode,
        target_url=settings.url,
        first_party_sites=sorted(identity.first_party_sites),
        started_at=started,
        finished_at=datetime.now(timezone.utc),
        settings=settings.model_dump(mode="json"),
        phases_run=[Phase(p) for p in capture.phases],
        pages_visited=pages,
        consent_diff=consent_diff,
        matrix=matrix,
        scorecard=scorecard,
        findings=findings,
        stats=stats,
        errors=errors,
        redacted=False,
        authenticated=capture.authenticated,
        bounty=bounty,
        sensitive_registry=verifier.collect_sensitive(raw),  # pre-filter: includes dropped findings
    )
    if capture.session_values:
        report = mask_session_values(report, capture.session_values)  # live credentials: always masked
    if settings.redact_evidence:
        # Pure, non-destructive redaction copy only when explicitly requested.
        report = redact_report(report)
    return raw, report


async def run_capture(settings: ScanSettings, mode: Literal["scan", "diff-consent"] = "scan",
                      progress: ProgressFn | None = None) -> tuple[ScanCapture, Knowledge, IdentityResolver]:
    """Run the browser matrix and return the raw capture (raises ScanError)."""
    settings, program, auth = prepare(settings)
    knowledge = Knowledge.load(settings.allowlist_path)
    identity = build_identity(settings, knowledge)
    engine = ScanEngine(settings, identity, progress, program=program, auth=auth)
    capture = await engine.run(plan(settings, mode), run_crawl=(mode == "scan" and settings.max_pages > 1))
    return capture, knowledge, identity


async def run_scan(settings: ScanSettings, mode: Literal["scan", "diff-consent"] = "scan",
                   progress: ProgressFn | None = None) -> ScanReport:
    started = datetime.now(timezone.utc)
    try:
        capture, knowledge, identity = await run_capture(settings, mode, progress)
    except ScanError as exc:
        return ScanReport(
            tool_version=__version__, mode=mode, target_url=settings.url,
            first_party_sites=[], started_at=started,
            finished_at=datetime.now(timezone.utc), settings=settings.model_dump(mode="json"),
            errors=[f"scan aborted: {exc}"], redacted=settings.redact_evidence,
        )
    if progress:
        progress("analyze", {"detectors": len(ALL_DETECTORS if mode == "scan" else CONSENT_DETECTORS)})
    settings, program, _auth = prepare(settings)
    _, report = analyze(capture, settings, knowledge, identity, mode, program=program)
    return report.model_copy(update={"started_at": started})
