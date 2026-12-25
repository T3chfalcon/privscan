"""Outbound tracker/analytics beacons fired before any consent interaction (Phase 0)."""

from __future__ import annotations

from collections import defaultdict
from urllib.parse import urlsplit

from ..analysis import TrackingAssessment, request_evidence
from ..models import (
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    NetworkEvent,
    Party,
    Phase,
    SensitiveValue,
    Severity,
)
from .base import Detector, DetectorContext


def identifier_evidence(assessment: TrackingAssessment) -> list[EvidenceItem]:
    items: list[EvidenceItem] = []
    for hit in assessment.correlated[:3]:
        items.append(EvidenceItem(
            kind="correlation",
            summary=f"Payload field '{hit.key}' ({hit.location}) carries the identifier stored in {hit.source}",
            excerpt=f"{hit.key}={hit.value}",
            data={"field": hit.key, "location": hit.location, "stored_in": hit.source},
        ))
    return items


def summarize_hooks(ctx: DetectorContext, ev: NetworkEvent) -> list[EvidenceItem]:
    """Attach the JS call site (sendBeacon/fetch/XHR) that produced the request, if observed."""
    pc = ctx.phase(ev.phase)
    if not pc:
        return []
    base = ev.url.split("?", 1)[0]
    for h in pc.hooks:
        if h.api in ("beacon", "fetch", "xhr") and str(h.detail.get("url", "")).split("?", 1)[0] == base:
            return [EvidenceItem(
                kind="hook",
                summary=f"{h.api}.{h.method} invoked by {h.script_url or 'inline script'}",
                url=h.frame_url,
                excerpt="\n".join(h.stack[:4]) or None,
                data={"api": h.api, "method": h.method, "script_url": h.script_url, "ts_ms": round(h.ts_ms, 1)},
            )]
    return []


#: contexts in which the visitor has not (yet) made any consent choice
PRE_CONSENT_PHASES = (Phase.BASELINE, Phase.ACTIVE)


class PreConsentExfilDetector(Detector):
    name = "pre_consent_exfil"
    description = "Tracking beacons sent to third parties before the user made any consent choice."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        groups: dict[tuple[str, str], list[tuple[NetworkEvent, TrackingAssessment]]] = defaultdict(list)
        for ev in ctx.events(*PRE_CONSENT_PHASES):
            a = ctx.assess(ev)
            if a.is_tracking:
                groups[(ev.host, urlsplit(ev.url).path or "/")].append((ev, a))
        findings: list[Finding] = []
        for (host, path), items in sorted(groups.items()):
            items.sort(key=lambda it: (-(it[1].confidence.rank if it[1].confidence else 0), it[0].ts_ms))
            ev, a = items[0]
            conf = a.confidence or Confidence.MEDIUM
            has_ids = bool(a.identifiers) or bool(a.pii_hits)
            severity = Severity.HIGH if has_ids else (Severity.MEDIUM if conf != Confidence.MEDIUM else Severity.LOW)
            banner = ctx.consent_action()
            banner_note = ""
            if banner is not None and banner.outcome in ("rejected", "dismissed"):
                banner_note = " A consent banner was present, so the user had not yet been asked."
            cloak = ""
            if ev.party == Party.CLOAKED:
                v = ctx.identity.cname(ev.host)
                cloak = f" The host is a first-party subdomain CNAME-cloaked to {v.target_site} ({' -> '.join(v.chain)})."
            trigger = " (only after scroll/hover/idle interaction)" if all(e.phase == Phase.ACTIVE for e, _ in items) else ""
            items_ev: list[EvidenceItem] = [request_evidence(ev, f"Pre-consent {ev.method} {ev.resource_type} request at t+{ev.ts_ms:.0f} ms in {ev.phase.value} context{trigger}")]
            items_ev += identifier_evidence(a)
            items_ev += summarize_hooks(ctx, ev)
            if ev.party == Party.CLOAKED:
                v = ctx.identity.cname(ev.host)
                items_ev.append(EvidenceItem(kind="dns", summary="CNAME chain resolves outside first-party ownership",
                                             data={"host": ev.host, "chain": list(v.chain), "tracker_match": v.tracker_match}))
            sensitive = [SensitiveValue(kind="identifier", value=i.value) for i in a.identifiers]
            sensitive += [SensitiveValue(kind=h.kind, value=h.value) for h in a.pii_hits]
            findings.append(Finding(
                detector=self.name,
                title=f"Tracking beacon to {host} fired before consent",
                description=(
                    f"Before any consent interaction, the page sent {len(items)} request(s) to {host}{path} "
                    f"with tracking signals: {', '.join(a.signals)}.{banner_note}{cloak}{trigger}"
                ),
                severity=severity,
                confidence=conf,
                phase=ev.phase,
                page_url=ev.page_url,
                target=f"{host}{path}",
                party=ev.party,
                cwe="CWE-359",
                tags=["consent", "tracking", "gdpr", "eprivacy"],
                evidence=EvidenceChain(items=items_ev),
                remediation=(
                    "Gate this tag behind the consent manager: do not load the script or send beacons "
                    "until the user has opted in, and do not create persistent identifiers pre-consent."
                ),
                dedupe_key=f"{host}{path}",
                occurrences=len(items),
                sensitive_values=sensitive,
            ))
        findings.extend(self._suspected_cloaking(ctx))
        return findings

    def _suspected_cloaking(self, ctx: DetectorContext) -> list[Finding]:
        """First-party tracker-like subdomains receiving correlated identifiers (no DNS proof)."""
        out: list[Finding] = []
        seen: set[str] = set()
        for ev in ctx.events(Phase.BASELINE):
            if ev.party != Party.FIRST or ev.host in seen or not ctx.identity.is_tracker_like_subdomain(ev.host):
                continue
            if ctx.identity.cname(ev.host).method == "dns":
                continue  # DNS answered and showed no foreign CNAME
            probe = ev.model_copy(update={"party": Party.THIRD})
            a = ctx.assess(probe)
            if not a.correlated or not any(s.startswith(("beacon_transport", "tracking_endpoint")) for s in a.signals):
                continue
            seen.add(ev.host)
            out.append(Finding(
                detector=self.name,
                title=f"Possible CNAME-cloaked tracker on first-party subdomain {ev.host}",
                description=(
                    f"{ev.host} is a tracker-like first-party subdomain receiving beacons with identifiers "
                    "correlated to first-party storage before consent. DNS verification was not available."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                phase=Phase.BASELINE,
                page_url=ev.page_url,
                target=ev.host,
                party=Party.FIRST,
                cwe="CWE-359",
                tags=["consent", "tracking", "cname-cloaking"],
                evidence=EvidenceChain(items=[request_evidence(ev, "Beacon to tracker-like first-party subdomain")] + identifier_evidence(a)),
                remediation="Verify the subdomain's CNAME target; treat server-side/cloaked trackers as third parties for consent.",
                dedupe_key=f"cname-suspect:{ev.host}",
                sensitive_values=[SensitiveValue(kind="identifier", value=i.value) for i in a.identifiers],
            ))
        return out
