"""Canary form-input exfiltration: synthetic values typed into forms (never submitted
by default) that show up in network traffic prove keystroke / on-blur capture."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from urllib.parse import unquote

from ..analysis import request_evidence
from ..models import (
    CanaryRecord,
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    InteractionLog,
    NetworkEvent,
    Party,
    Phase,
    SensitiveValue,
    Severity,
)
from .base import Detector, DetectorContext

MIN_PARTIAL = 8  # "pvscn" + 3 token characters


@dataclass(frozen=True)
class CanaryHit:
    canary: CanaryRecord
    matched: str
    mode: str  # full | partial | hashed:<algo> | base64

    @property
    def partial(self) -> bool:
        return self.mode == "partial"


def _haystack(ev: NetworkEvent) -> str:
    parts = [ev.url, ev.post_data or ""]
    out = []
    for p in parts:
        once = unquote(p.replace("+", " "))
        out += [p, once, unquote(once)]
    return "\n".join(out).lower()


def _derived(value: str) -> list[tuple[str, str]]:
    v = value.strip().lower()
    out = [(hashlib.md5(v.encode()).hexdigest(), "hashed:md5"), (hashlib.sha1(v.encode()).hexdigest(), "hashed:sha1"),
           (hashlib.sha256(v.encode()).hexdigest(), "hashed:sha256")]
    b64 = base64.b64encode(value.encode()).decode().rstrip("=")
    if len(b64) >= 12:
        out.append((b64.lower(), "base64"))
    return out


def find_canary_hits(ev: NetworkEvent, log: InteractionLog) -> list[CanaryHit]:
    if not log.canaries:
        return []
    hay = _haystack(ev)
    if log.canary_token.lower()[:MIN_PARTIAL] not in hay and not any(
        d in hay for c in log.canaries for d, _ in _derived(c.value)
    ):
        return []
    hits: list[CanaryHit] = []
    best_partial: CanaryHit | None = None
    for c in log.canaries:
        val = c.value.lower()
        if val in hay:
            hits.append(CanaryHit(c, c.value, "full"))
            continue
        for digest, mode in _derived(c.value):
            if digest in hay:
                hits.append(CanaryHit(c, digest, mode))
                break
        else:
            n = len(val)
            while n >= MIN_PARTIAL and val[:n] not in hay:
                n -= 1
            if n >= MIN_PARTIAL and (best_partial is None or n > len(best_partial.matched)):
                # attribute partial keystrokes to the field being typed when the request fired
                if c.typed_at_ms <= ev.ts_ms <= (c.blurred_at_ms or ev.ts_ms) + 50 or best_partial is None:
                    best_partial = CanaryHit(c, c.value[:n], "partial")
    if not hits and best_partial is not None:
        hits.append(best_partial)
    return hits


def canary_hits_by_event(ctx: DetectorContext) -> list[tuple[NetworkEvent, CanaryHit]]:
    out: list[tuple[NetworkEvent, CanaryHit]] = []
    pc = ctx.phase(Phase.ACTIVE)
    if pc is None or pc.interactions is None or not pc.interactions.canaries:
        return out
    first_typed = min(c.typed_at_ms for c in pc.interactions.canaries)
    for ev in pc.network:
        if ev.ts_ms < first_typed - 5:
            continue
        for hit in find_canary_hits(ev, pc.interactions):
            out.append((ev, hit))
    return out


class CanaryLeakDetector(Detector):
    name = "canary_leak"
    description = "Form input captured and transmitted before (or without) submission."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        pc = ctx.phase(Phase.ACTIVE)
        if pc is None or pc.interactions is None:
            return []
        log = pc.interactions
        findings: list[Finding] = []
        for ev, hit in canary_hits_by_event(ctx):
            c = hit.canary
            before_submit = log.submitted_at_ms is None or ev.ts_ms < log.submitted_at_ms
            third = ev.party != Party.FIRST
            if not third and before_submit and c.form_kind == "search":
                continue  # search-as-you-type autocomplete to the first party is expected behaviour
            if not third and not before_submit:
                if "?" not in ev.url or c.value.lower() not in unquote(ev.url).lower():
                    continue  # first-party POST of the submitted form is normal
            is_secret = c.field_type == "password"
            when = "before the form was submitted" if before_submit else "after submission"
            if c.blurred_at_ms is not None and ev.ts_ms >= c.blurred_at_ms - 5:
                delta = ev.ts_ms - c.blurred_at_ms
                # the beacon is sent from inside the blur handler, so it can precede our own timestamp
                trigger = ("immediately when the field lost focus (blur handler)" if delta < 5
                           else f"{delta:.0f} ms after the field lost focus (blur)")
            else:
                trigger = f"{ev.ts_ms - c.typed_at_ms:.0f} ms after typing started (keystroke capture)"
            if third:
                severity = Severity.CRITICAL if is_secret else Severity.HIGH
            else:
                severity = Severity.HIGH if is_secret else (Severity.LOW if before_submit else Severity.MEDIUM)
            mode_text = {"full": "the complete value", "partial": f"a partial keystroke prefix ('{hit.matched}')",
                         "base64": "a base64-encoded copy"}.get(hit.mode, f"a {hit.mode.split(':')[-1].upper()} hash")
            items = [
                EvidenceItem(
                    kind="hook",
                    summary=f"Typed canary into {c.form_kind} field '{c.field_name or c.field_selector}' ({c.field_type}); never submitted"
                    if before_submit else f"Typed canary into {c.form_kind} field '{c.field_name}' and submitted the form (--allow-form-submit)",
                    excerpt=c.value,
                    data={"field": c.field_name, "type": c.field_type, "form_kind": c.form_kind,
                          "typed_at_ms": round(c.typed_at_ms, 1), "blurred_at_ms": c.blurred_at_ms},
                ),
                request_evidence(ev, f"Request carrying {mode_text} of the canary, {trigger}",
                                 excerpt=(ev.post_data or ev.url)[:600]),
            ]
            findings.append(Finding(
                detector=self.name,
                title=(f"{'Password' if is_secret else 'Form input'} '{c.field_name or c.field_type}' captured {when} "
                       f"and sent to {'third party ' if third else 'first party '}{ev.host}"),
                description=(
                    f"privscan typed a unique synthetic value into the {c.form_kind} form field '{c.field_name}' and "
                    f"{'did not submit the form' if before_submit else 'submitted it'}. {mode_text.capitalize()} was transmitted "
                    f"to {ev.host} {trigger}. Visitors who abandon a form still have their input harvested "
                    f"(session-replay / form-abandonment capture)."
                ),
                severity=severity,
                confidence=Confidence.CONFIRMED,
                phase=Phase.ACTIVE,
                page_url=ev.page_url,
                target=ev.host,
                party=ev.party,
                cwe="CWE-359",
                tags=["canary", "form-capture", c.form_kind, "third-party" if third else "first-party", hit.mode.split(":")[0]],
                evidence=EvidenceChain(items=items),
                remediation=(
                    "Do not capture form fields before submission; configure session-replay/analytics tools to mask all "
                    "inputs by default (and block password, email, payment fields entirely)."
                ),
                dedupe_key=f"{ev.host}:{c.field_name or c.field_selector}:{'pre' if before_submit else 'post'}",
                sensitive_values=[SensitiveValue(kind="canary", value=c.value)] if is_secret else [],
            ))
        return findings
