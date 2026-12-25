"""Session-replay / DOM-recording scripts and their input-masking gaps."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..identity import host_of
from ..models import Confidence, EvidenceChain, EvidenceItem, Finding, HookInvocation, NetworkEvent, Phase, Severity
from .base import Detector, DetectorContext
from .canary_leak import canary_hits_by_event

REPLAY_VENDOR_HOSTS = (
    "hotjar.com", "hotjar.io", "fullstory.com", "clarity.ms", "logrocket.io", "lr-ingest.io", "lr-in.com",
    "smartlook.com", "smartlook.cloud", "mouseflow.com", "contentsquare.net", "quantummetric.com", "glassboxdigital.io",
    "inspectlet.com", "luckyorange.com", "sessioncam.com", "decibelinsight.net", "posthog.com", "openreplay.com",
    "highlight.io", "datadoghq-browser-agent.com", "browser-intake-datadoghq.com",
)
DOM_PAYLOAD_RE = re.compile(r'("tagName"|<html|"type"\s*:\s*2\s*,\s*"data"\s*:\s*\{\s*"node"|"mutations"|"childNodes"|"dom"\s*:)', re.I)
KEY_EVENTS = {"input", "keydown", "keyup", "keypress", "change", "paste"}
FOCUS_EVENTS = {"blur", "focusout", "focus", "focusin"}
SENSITIVE_AUTOCOMPLETE = re.compile(r"email|tel|cc-|name|address|postal|bday|one-time-code|current-password|new-password")


@dataclass
class ReplayProfile:
    script: str
    observers: list[HookInvocation] = field(default_factory=list)
    key_listeners: set[str] = field(default_factory=set)
    focus_listeners: set[str] = field(default_factory=set)
    pointer_listeners: set[str] = field(default_factory=set)
    pages: set[str] = field(default_factory=set)
    phases: set[Phase] = field(default_factory=set)

    @property
    def behaviour_score(self) -> float:
        s = 3.0 if self.observers else 0.0
        s += 2.0 if self.key_listeners else 0.0
        s += 1.0 if self.focus_listeners else 0.0
        s += 0.5 if self.pointer_listeners else 0.0
        return s


def vendor_of(url: str) -> str | None:
    h = host_of(url)
    return next((v for v in REPLAY_VENDOR_HOSTS if h == v or h.endswith("." + v)), None)


def profiles(ctx: DetectorContext) -> dict[str, ReplayProfile]:
    out: dict[str, ReplayProfile] = {}
    for pc in ctx.capture.phases.values():
        for h in pc.hooks:
            if h.api not in ("dom_observer", "listener") or not h.script_url:
                continue
            p = out.setdefault(h.script_url, ReplayProfile(h.script_url))
            p.pages.add(h.page_url)
            p.phases.add(h.phase)
            if h.api == "dom_observer":
                p.observers.append(h)
            else:
                t = str(h.detail.get("type", ""))
                if t in KEY_EVENTS:
                    p.key_listeners.add(t)
                elif t in FOCUS_EVENTS and h.detail.get("capture"):
                    p.focus_listeners.add(t)
                elif t in ("mousemove", "pointermove", "scroll", "click"):
                    p.pointer_listeners.add(t)
    return out


def _script_events(ctx: DetectorContext, script: str) -> list[NetworkEvent]:
    host = host_of(script)
    return [e for e in ctx.events() if e.initiator_url == script or (e.host == host and e.url != script and e.method == "POST")]


class SessionReplayDetector(Detector):
    name = "session_replay"
    description = "DOM-recording / keystroke-capturing scripts and sensitive fields they do not mask."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        canary = canary_hits_by_event(ctx)
        for script, prof in sorted(profiles(ctx).items()):
            vendor = vendor_of(script)
            recorder = bool(prof.observers) and bool(prof.key_listeners or prof.focus_listeners)
            if not recorder and not vendor:
                continue
            evs = _script_events(ctx, script)
            dom_payloads = [e for e in evs if e.post_data and DOM_PAYLOAD_RE.search(e.post_data)]
            canary_evs = [(e, h) for e, h in canary if e.initiator_url == script or e.host == host_of(script)]
            if recorder and canary_evs:
                conf = Confidence.CONFIRMED
            elif recorder and (vendor or dom_payloads):
                conf = Confidence.HIGH
            elif vendor:
                conf = Confidence.MEDIUM
            else:
                continue  # global observers + listeners alone (frameworks, GTM triggers) are not proof
            items = [EvidenceItem(
                kind="hook",
                summary=(f"{script} installed a subtree MutationObserver on {prof.observers[0].detail.get('target')}"
                         if prof.observers else f"{script} is a known session-replay vendor ({vendor})"),
                excerpt="\n".join(prof.observers[0].stack[:3]) if prof.observers else None,
                data={"key_listeners": sorted(prof.key_listeners), "focus_listeners": sorted(prof.focus_listeners),
                      "pointer_listeners": sorted(prof.pointer_listeners), "vendor": vendor,
                      "score": prof.behaviour_score},
            )]
            if canary_evs:
                e, h = canary_evs[0]
                items.append(EvidenceItem(kind="correlation", summary=f"Recorder transmitted canary from field '{h.canary.field_name}' ({h.mode})",
                                          url=e.url, data={"request_id": e.id, "field": h.canary.field_name}))
            if dom_payloads:
                items.append(EvidenceItem(kind="network_request", summary="Outbound payload contains serialized DOM/recording data",
                                          url=dom_payloads[0].url, excerpt=(dom_payloads[0].post_data or "")[:300]))
            pre = prof.phases & {Phase.BASELINE, Phase.ACTIVE, Phase.GPC, Phase.DNT}
            findings.append(Finding(
                detector=self.name,
                title=f"Session-replay recorder active: {host_of(script) or script}",
                description=(
                    f"{script} records DOM mutations and {'keystrokes' if prof.key_listeners else 'focus changes'} on "
                    f"{len(prof.pages)} page(s){' before any consent choice' if pre else ''}. Session replay captures "
                    "everything a visitor sees and types unless every sensitive element is masked."
                ),
                severity=Severity.MEDIUM,
                confidence=conf,
                phase=sorted(prof.phases, key=lambda p: list(Phase).index(p))[0],
                page_url=sorted(prof.pages)[0],
                target=script,
                party=ctx.identity.classify(host_of(script)),
                cwe="CWE-359",
                tags=["session-replay", "keystrokes"] + (["pre-consent"] if pre else []),
                evidence=EvidenceChain(items=items),
                remediation="Load session replay only after consent and enable mask-all-inputs / mask-all-text defaults.",
                dedupe_key=f"replay:{script}",
            ))
            findings.extend(self._masking_gaps(ctx, script, prof, canary_evs, conf))
        return findings

    def _masking_gaps(self, ctx: DetectorContext, script: str, prof: ReplayProfile, canary_evs: list, conf: Confidence) -> list[Finding]:
        leaked_fields = {h.canary.field_name for _, h in canary_evs}
        gaps: dict[str, dict] = {}
        page_for: dict[str, str] = {}
        for doc in ctx.documents():
            if doc.url not in prof.pages:
                continue
            for inp in doc.inputs:
                if inp.get("masked") or not inp.get("visible", True):
                    continue
                t = str(inp.get("type", ""))
                ac = str(inp.get("autocomplete", ""))
                name = str(inp.get("name", ""))
                sensitive = t in ("password", "email", "tel") or bool(SENSITIVE_AUTOCOMPLETE.search(ac)) or \
                    bool(re.search(r"mail|phone|tel|name|address|card|ssn|dob|birth|pass", name, re.I))
                if sensitive:
                    gaps.setdefault(name or t, inp)
                    page_for.setdefault(name or t, doc.url)
        if not gaps:
            return []
        proven = sorted(n for n in gaps if n in leaked_fields)
        g_conf = Confidence.CONFIRMED if proven else (Confidence.HIGH if conf.rank >= Confidence.HIGH.rank else Confidence.MEDIUM)
        fields = sorted(gaps)
        return [Finding(
            detector=self.name,
            title=f"Session-replay masking gaps: {len(fields)} sensitive field(s) unmasked for {host_of(script)}",
            description=(
                f"While {script} records the page, these sensitive inputs carry no masking attribute "
                f"(data-mask, data-private, fs-exclude, rr-block, data-hj-suppress, ...): {', '.join(fields)}."
                + (f" Leak proven by canary for: {', '.join(proven)}." if proven else "")
            ),
            severity=Severity.MEDIUM,
            confidence=g_conf,
            phase=sorted(prof.phases, key=lambda p: list(Phase).index(p))[0],
            page_url=page_for[fields[0]],
            target=script,
            party=ctx.identity.classify(host_of(script)),
            cwe="CWE-359",
            tags=["session-replay", "masking"],
            evidence=EvidenceChain(items=[EvidenceItem(
                kind="document", summary="Unmasked sensitive inputs in the recorded DOM",
                url=page_for[fields[0]], data={"fields": [gaps[f] for f in fields], "proven_by_canary": proven},
            )]),
            remediation="Add masking attributes/classes to every sensitive field, or switch the recorder to mask-by-default.",
            dedupe_key=f"replay-mask:{script}",
        )]
