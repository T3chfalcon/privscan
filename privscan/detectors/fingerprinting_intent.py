"""Multi-signal browser fingerprinting detection.

A single API call (a chart reading back its own visible canvas, a WebRTC app enumerating
devices) is not fingerprinting. We score API *families* per script within a short time
window and only report when several high-entropy readbacks co-occur on surfaces the user
never sees.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from ..identity import host_of
from ..models import (
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    HookInvocation,
    Phase,
    Severity,
)
from .base import Detector, DetectorContext

WINDOW_MS = 3000.0
FAMILY_CAP = 3.0
READBACKS = {"toDataURL", "toBlob", "getImageData", "convertToBlob"}


def event_weight(h: HookInvocation) -> tuple[str | None, float, str]:
    """Return (family, weight, reason) for a single hook invocation."""
    d = h.detail or {}
    if h.api == "canvas" and h.method in READBACKS:
        c = d.get("canvas") or {}
        hidden = bool(c.get("offscreen")) or not c.get("attached") or not c.get("visible")
        if not hidden:
            return None, 0.0, "readback of a visible, user-facing canvas (charts, editors)"
        w = 3.0 + (1.0 if int(c.get("text_draws") or 0) > 0 else 0.0)
        return "canvas", w, f"{h.method} on hidden/detached {c.get('width')}x{c.get('height')} canvas" + (
            f" after drawing text '{str(c.get('text_sample', ''))[:40]}'" if c.get("text_draws") else "")
    if h.api == "webgl":
        if h.method == "getParameter":
            return "webgl", 3.0, f"WebGL {d.get('param')} read"
        return "webgl", 1.0, "WEBGL_debug_renderer_info extension requested"
    if h.api == "audio":
        weights = {"startRendering": 3.0, "getFloatFrequencyData": 2.0, "OfflineAudioContext": 1.0,
                   "createDynamicsCompressor": 0.5, "getChannelData": 0.5}
        w = weights.get(h.method, 0.0)
        return ("audio", w, f"Audio API {h.method}") if w else (None, 0.0, "")
    if h.api == "ua_ch":
        hints = d.get("hints") or []
        return "ua_ch", 1.0 + (1.0 if len(hints) >= 4 else 0.0), f"getHighEntropyValues({', '.join(map(str, hints[:6]))})"
    if h.api == "media_devices" and h.method == "enumerateDevices":
        return "media_devices", 1.0, "enumerateDevices without a media-capture flow"
    return None, 0.0, ""


@dataclass
class WindowScore:
    score: float
    families: dict[str, float]
    events: list[tuple[HookInvocation, str, float]] = field(default_factory=list)


def best_window(hooks: list[HookInvocation]) -> WindowScore:
    has_gum = any(h.api == "media_devices" and h.method == "getUserMedia" for h in hooks)
    weighted = []
    for h in hooks:
        fam, w, why = event_weight(h)
        if fam == "media_devices" and has_gum:
            continue
        if fam and w > 0:
            weighted.append((h, fam, w, why))
    weighted.sort(key=lambda x: x[0].ts_ms)
    best = WindowScore(0.0, {})
    for i, (start, *_rest) in enumerate(weighted):
        fams: dict[str, float] = defaultdict(float)
        evs = []
        for h, fam, w, why in weighted[i:]:
            if h.ts_ms - start.ts_ms > WINDOW_MS:
                break
            fams[fam] = min(FAMILY_CAP, fams[fam] + w)
            evs.append((h, why, w))
        score = sum(fams.values())
        if score > best.score:
            best = WindowScore(score, dict(fams), evs)
    return best


def classify(ws: WindowScore) -> Confidence | None:
    strong = {f for f, w in ws.families.items() if w >= 1.0}
    if len(strong) >= 3 and ws.score >= 7.0:
        return Confidence.CONFIRMED
    if len(strong) >= 2 and ws.score >= 5.0:
        return Confidence.HIGH
    if len(strong) == 1:
        fam = next(iter(strong))
        if fam in ("webgl", "audio") and ws.families[fam] >= 3.0:
            return Confidence.MEDIUM
        if fam == "canvas" and ws.families[fam] >= 4.0:  # hidden canvas + text rendering
            return Confidence.MEDIUM
    return None


SEVERITY = {Confidence.CONFIRMED: Severity.HIGH, Confidence.HIGH: Severity.MEDIUM, Confidence.MEDIUM: Severity.LOW}


class FingerprintingIntentDetector(Detector):
    name = "fingerprinting_intent"
    description = "Correlated high-entropy browser API readbacks indicative of device fingerprinting."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        groups: dict[tuple[str, str], list[HookInvocation]] = defaultdict(list)
        phase_of: dict[tuple[str, str], Phase] = {}
        for pc in ctx.capture.phases.values():
            for h in pc.hooks:
                if h.api not in ("canvas", "webgl", "audio", "ua_ch", "media_devices"):
                    continue
                key = (h.page_url, h.script_url or f"inline:{h.frame_url}")
                groups[key].append(h)
                phase_of.setdefault(key, h.phase)
        findings: list[Finding] = []
        for (page_url, script), hooks in sorted(groups.items()):
            script_host = host_of(script) if not script.startswith("inline:") else host_of(page_url)
            if ctx.knowledge.is_allowlisted_url(script) or ctx.knowledge.is_allowlisted_host(script_host):
                continue
            ws = best_window(hooks)
            conf = classify(ws)
            if conf is None:
                continue
            party = ctx.identity.classify(script_host)
            items = [
                EvidenceItem(
                    kind="hook",
                    summary=f"[{w:.1f}] {why}",
                    url=h.frame_url,
                    excerpt="\n".join(h.stack[:3]) or None,
                    data={"api": h.api, "method": h.method, "ts_ms": round(h.ts_ms, 1), "detail": h.detail},
                )
                for h, why, w in ws.events[:12]
            ]
            items.insert(0, EvidenceItem(
                kind="correlation",
                summary=(f"Fingerprinting score {ws.score:.1f} across {len(ws.families)} API families within "
                         f"{WINDOW_MS / 1000:.0f}s: " + ", ".join(f"{k}={v:.1f}" for k, v in sorted(ws.families.items()))),
                data={"score": round(ws.score, 2), "families": ws.families, "script": script},
            ))
            fams = ", ".join(sorted(ws.families))
            findings.append(Finding(
                detector=self.name,
                title=f"Browser fingerprinting by {script_host or 'inline script'} ({fams})",
                description=(
                    f"Script {script} combined {len(ws.families)} high-entropy device signals ({fams}) within "
                    f"{WINDOW_MS / 1000:.0f} seconds, reading back surfaces not shown to the user. This pattern "
                    "derives a stable device identifier that survives cookie clearing and opt-outs."
                ),
                severity=SEVERITY[conf],
                confidence=conf,
                phase=phase_of[(page_url, script)],
                page_url=page_url,
                target=script,
                party=party,
                cwe="CWE-359",
                tags=["fingerprinting", *sorted(ws.families)],
                evidence=EvidenceChain(items=items),
                remediation=(
                    "Remove the fingerprinting library or load it only after explicit consent. Under GDPR/ePrivacy, "
                    "reading device characteristics for identification requires consent like cookies do."
                ),
                dedupe_key=f"{script}",
            ))
        return findings
