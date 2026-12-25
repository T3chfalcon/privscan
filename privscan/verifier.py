"""Post-processing: allowlist suppression, deduplication, confidence filtering, severity
calibration and deterministic reproduction snippets. (Redaction lives in ``privscan.redaction``.)"""

from __future__ import annotations

import json
import shlex
from typing import Any

from .analysis import Knowledge
from .detectors import ALLOWLISTABLE
from .identity import host_of
from .models import (
    Confidence,
    Finding,
    Party,
    Phase,
    ScanCapture,
    ScanSettings,
    SensitiveValue,
    Severity,
)

CURL_HEADERS = ("referer", "origin", "content-type")


def _format_curl_body(body: str, max_chars: int = 800, max_lines: int = 20) -> str:
    text = str(body)
    total_bytes = len(text.encode("utf-8", errors="replace"))
    stripped = text.strip()
    if len(stripped) > 400 and stripped[:1] in "{[":
        try:
            text = json.dumps(json.loads(stripped), indent=2, ensure_ascii=False)
        except ValueError:
            pass
    lines = text.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        text = "\n".join(lines)
        truncated = True
    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True
    if truncated:
        text += f"\n... [truncated: {total_bytes} total bytes]"
    return text


def curl_snippet(data: dict[str, Any]) -> str:
    method = str(data.get("method") or "GET").upper()
    first = "curl -sS -i" + (f" -X {method}" if method != "GET" else "") + f" {shlex.quote(str(data['url']))}"
    lines = [first]
    headers = data.get("headers") or {}
    for h in CURL_HEADERS:
        if headers.get(h):
            lines.append(f"-H {shlex.quote(f'{h.title()}: {headers[h]}')}")
    body = data.get("body")
    if body and method != "GET":
        lines.append(f"--data-raw {shlex.quote(_format_curl_body(str(body)))}")
    return " \\\n  ".join(lines)


def playwright_steps(f: Finding, capture: ScanCapture | None, settings: ScanSettings | None) -> str:
    target = capture.target_url if capture else f.page_url
    steps: list[str] = []

    def add(text: str) -> None:
        steps.append(f"{len(steps) + 1}. {text}")

    pc = capture.phase(f.phase) if capture else None
    action = pc.consent if pc else None
    if f.phase == Phase.CRAWL and capture and capture.phase(Phase.REJECT):
        action = capture.phase(Phase.REJECT).consent  # type: ignore[union-attr]
    launch = "Launch Chromium with a fresh, empty browser context (no cookies, no storage)"
    if f.phase == Phase.GPC:
        launch += ", sending 'Sec-GPC: 1' and exposing navigator.globalPrivacyControl = true"
    elif f.phase == Phase.DNT:
        launch += ", sending 'DNT: 1' and exposing navigator.doNotTrack = '1'"
    add(launch + ".")
    if f.phase in (Phase.BASELINE, Phase.GPC, Phase.DNT):
        add(f"Navigate to {f.page_url} and wait for network idle. Do NOT interact with the page.")
    elif f.phase == Phase.ACTIVE:
        add(f"Navigate to {target} and wait for network idle. Do NOT answer the consent banner.")
        log = pc.interactions if pc else None
        add("Scroll to 25%, 50%, 75% and 100% of the page height, pausing at each stop; hover the main navigation/CTA elements.")
        if log and log.canaries:
            fields = ", ".join(f"'{c.field_name or c.field_selector}' <- {c.value}" for c in log.canaries[:4])
            add(f"Type (keystroke by keystroke) into the form fields, pressing Tab after each, WITHOUT submitting: {fields}.")
        add("Wait for the page to go idle (requestIdleCallback + delayed flush timers).")
    else:
        add(f"Navigate to {target} and wait for the consent banner.")
        if action is not None and action.outcome in ("rejected", "accepted", "dismissed"):
            via = " -> ".join([*action.click_path, action.button_text or ""])
            add(f"Click through the consent UI: {via} (final selector: {action.selector}).")
        if f.phase == Phase.CRAWL:
            add(f"Navigate to {f.page_url} in the same context and wait for network idle.")
        else:
            add(f"Reload {target} and wait for network idle.")
    first = f.evidence.items[0].summary if f.evidence.items else f.title
    add(f"Observe (DevTools Network / instrumented APIs): {first}")
    cmd = f"privscan scan {shlex.quote(target)}"
    if settings and settings.max_pages > 1:
        cmd += f" --max-pages {settings.max_pages}"
    steps.append(f"Automated: {cmd} --no-redact-evidence --json report.json")
    return "\n".join(steps)


# --------------------------------------------------------------------------- verifier


def _target_host(target: str) -> str:
    return host_of(target) if "://" in target else target.split("/", 1)[0].lower()


def _append_rationale(existing: str, note: str) -> str:
    if not note:
        return existing
    if note in existing:
        return existing
    return f"{existing}; {note}" if existing else note


def calibrate_severity(f: Finding) -> Finding:
    """Enforce strict anti-overhype severity caps and record downgrade rationale."""
    sev = f.severity
    rationale = f.rationale
    tags = set(f.tags)

    # 1. Static / SDK config / cross-context identical JWTs never exceed INFO/LOW.
    if "static-jwt" in tags or "sdk-config" in tags:
        target = Severity.INFO if ("cross-context-identical" in tags or f.party in (Party.FIRST, Party.AFFILIATE)) else Severity.LOW
        if sev.rank > target.rank:
            sev = target
            rationale = _append_rationale(rationale, "Downgraded: static/SDK JWT lacks user-level claims")

    # 2. Affiliate (sister-company) non-credential telemetry is capped at MEDIUM.
    if f.party == Party.AFFILIATE and sev.rank > Severity.MEDIUM.rank:
        is_auth_jwt = f.classification == "auth_session"
        if not is_auth_jwt:
            sev = Severity.MEDIUM
            rationale = _append_rationale(rationale, "Capped: destination is corporate/affiliate telemetry")

    # 3. Shape-only (MEDIUM confidence) matches cannot be HIGH/CRITICAL.
    if f.confidence == Confidence.MEDIUM and sev.rank > Severity.MEDIUM.rank:
        sev = Severity.MEDIUM
        rationale = _append_rationale(rationale, "Capped: MEDIUM-confidence match lacks confirmed user-level proof")

    # 4. Guard CRITICAL strictly for confirmed sensitive PII, auth secrets, external canary leaks, or overfetch.
    if sev == Severity.CRITICAL:
        allowed_critical = (
            f.confidence == Confidence.CONFIRMED
            and (
                (f.detector == "pii_in_transit" and bool(tags & {"email", "phone", "jwt", "api_key"}) and "static-jwt" not in tags)
                or (f.detector == "canary_leak" and f.party in (Party.THIRD, Party.CLOAKED))
                or f.detector == "response_overfetch"
            )
        )
        if not allowed_critical:
            sev = Severity.HIGH
            rationale = _append_rationale(rationale, "Capped: CRITICAL requires confirmed raw PII, auth credentials, or external canary exposure")

    if sev != f.severity or rationale != f.rationale:
        return f.model_copy(update={"severity": sev, "rationale": rationale})
    return f


class Verifier:
    def __init__(self, knowledge: Knowledge, settings: ScanSettings, capture: ScanCapture | None = None) -> None:
        self.knowledge = knowledge
        self.settings = settings
        self.capture = capture

    def _allowlisted(self, f: Finding) -> bool:
        if f.detector not in ALLOWLISTABLE:
            return False
        if "://" in f.target and self.knowledge.is_allowlisted_url(f.target):
            return True
        return self.knowledge.is_allowlisted_host(_target_host(f.target))

    def dedupe(self, findings: list[Finding]) -> list[Finding]:
        merged: dict[tuple[str, str], Finding] = {}
        for f in findings:
            key = (f.detector, f.dedupe_key)
            cur = merged.get(key)
            if cur is None:
                merged[key] = f
                continue
            better, worse = (f, cur) if (f.confidence.rank, f.severity.rank) > (cur.confidence.rank, cur.severity.rank) else (cur, f)
            merged[key] = better.model_copy(update={
                "occurrences": better.occurrences + worse.occurrences,
                "tags": sorted(set(better.tags) | set(worse.tags)),
                "sensitive_values": better.sensitive_values + worse.sensitive_values,
            })
        return list(merged.values())

    def attach_repro(self, f: Finding) -> Finding:
        if f.severity.rank < Severity.HIGH.rank:
            return f
        for item in f.evidence.items:
            if item.kind in ("network_request", "document") and item.data.get("url") and item.data.get("method"):
                ev = f.evidence.model_copy(update={"reproduction": curl_snippet(item.data), "reproduction_kind": "curl"})
                return f.model_copy(update={"evidence": ev})
        ev = f.evidence.model_copy(update={
            "reproduction": playwright_steps(f, self.capture, self.settings), "reproduction_kind": "playwright",
        })
        return f.model_copy(update={"evidence": ev})

    def collect_sensitive(self, findings: list[Finding]) -> list[SensitiveValue]:
        """Every secret seen by any detector (call on *raw*, pre-filter findings) plus all typed
        canaries. Export redaction uses this so findings dropped by --min-confidence or the
        allowlist can never leave raw values elsewhere in the report (matrix, URLs, warnings)."""
        out: list[SensitiveValue] = [sv for f in findings for sv in f.sensitive_values]
        if self.capture is not None:
            for pc in self.capture.phases.values():
                if pc.interactions:
                    out += [SensitiveValue(kind="canary", value=c.value) for c in pc.interactions.canaries]
        seen: set[tuple[str, str]] = set()
        return [sv for sv in out if (sv.kind, sv.value) not in seen and not seen.add((sv.kind, sv.value))]

    def process(self, findings: list[Finding]) -> list[Finding]:
        # Findings keep raw evidence; redaction is applied on export / UI toggle (privscan.redaction).
        kept = [f for f in findings if not self._allowlisted(f)]
        kept = self.dedupe(kept)
        threshold = self.settings.min_confidence.rank
        kept = [f for f in kept if f.confidence.rank >= threshold]
        kept = [calibrate_severity(f) for f in kept]
        kept = [self.attach_repro(f) for f in kept]
        kept.sort(key=lambda f: (-f.severity.rank, -f.confidence.rank, f.detector, f.title, f.id))
        return kept


def filter_findings(findings: list[Finding], min_confidence: Confidence) -> list[Finding]:
    return [f for f in findings if f.confidence.rank >= min_confidence.rank]


__all__ = ["Verifier", "calibrate_severity", "curl_snippet", "filter_findings"]
