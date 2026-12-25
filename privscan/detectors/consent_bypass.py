"""Differential proof that tracking continues after the user clicked "Reject All"."""

from __future__ import annotations

from collections import defaultdict
from urllib.parse import urlsplit

from ..analysis import TrackingAssessment, request_evidence
from ..models import (
    Confidence,
    ConsentAction,
    ConsentDiff,
    EvidenceChain,
    EvidenceItem,
    Finding,
    NetworkEvent,
    Phase,
    SensitiveValue,
    Severity,
)
from .base import Detector, DetectorContext
from .pre_consent_exfil import identifier_evidence


def post_reject_events(ctx: DetectorContext) -> list[NetworkEvent]:
    action = ctx.consent_action()
    if action is None or action.outcome not in ("rejected", "dismissed") or action.ts_ms is None:
        return []
    out: list[NetworkEvent] = []
    reject = ctx.phase(Phase.REJECT)
    if reject:
        out.extend(ev for ev in reject.network if ev.ts_ms >= action.ts_ms)
    crawl = ctx.phase(Phase.CRAWL)
    if crawl:  # the crawl runs with the post-reject storage state
        out.extend(crawl.network)
    return out


def _tracking_hosts(ctx: DetectorContext, events: list[NetworkEvent]) -> list[str]:
    hosts = {ev.host for ev in events if ctx.assess(ev).is_tracking and not ctx.knowledge.is_allowlisted_url(ev.url)}
    return sorted(hosts)


def compute_consent_diff(ctx: DetectorContext) -> ConsentDiff | None:
    reject = ctx.phase(Phase.REJECT)
    if reject is None:
        return None
    action: ConsentAction | None = reject.consent
    baseline_events = list(ctx.events(Phase.BASELINE))
    base_hosts = _tracking_hosts(ctx, baseline_events)
    if action is None or action.outcome in ("not_found", "not_attempted"):
        return ConsentDiff(banner_detected=False, action=action, verdict="no_banner",
                           baseline_tracker_hosts=base_hosts, baseline_request_count=len(baseline_events))
    post = post_reject_events(ctx)
    post_hosts = _tracking_hosts(ctx, post)
    cookies_after: list[str] = []
    if reject.storage:
        first = {c.name for c in reject.storage[0].cookies}
        last = {c.name for c in reject.storage[-1].cookies}
        cookies_after = sorted(last - first)
    if action.outcome == "click_failed":
        verdict = "inconclusive"
    elif post_hosts:
        verdict = "violated"
    else:
        verdict = "honored"
    return ConsentDiff(
        banner_detected=True,
        action=action,
        verdict=verdict,  # type: ignore[arg-type]
        baseline_tracker_hosts=base_hosts,
        post_reject_tracker_hosts=post_hosts,
        persisted_tracker_hosts=sorted(set(base_hosts) & set(post_hosts)),
        new_tracker_hosts_after_reject=sorted(set(post_hosts) - set(base_hosts)),
        stopped_tracker_hosts=sorted(set(base_hosts) - set(post_hosts)),
        cookies_set_after_reject=cookies_after,
        baseline_request_count=len(baseline_events),
        post_reject_request_count=len(post),
    )


class ConsentBypassDetector(Detector):
    name = "consent_bypass"
    description = "Tracking that continues after the user rejected consent."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        action = ctx.consent_action()
        post = post_reject_events(ctx)
        if not post or action is None:
            return []
        baseline_counts: dict[tuple[str, str], int] = defaultdict(int)
        for ev in ctx.events(Phase.BASELINE):
            if ctx.assess(ev).is_tracking:
                baseline_counts[(ev.host, urlsplit(ev.url).path or "/")] += 1
        groups: dict[tuple[str, str], list[tuple[NetworkEvent, TrackingAssessment]]] = defaultdict(list)
        for ev in post:
            a = ctx.assess(ev)
            if a.is_tracking:
                groups[(ev.host, urlsplit(ev.url).path or "/")].append((ev, a))
        findings: list[Finding] = []
        for (host, path), items in sorted(groups.items()):
            items.sort(key=lambda it: (-(it[1].confidence.rank if it[1].confidence else 0), it[0].ts_ms))
            ev, a = items[0]
            conf = a.confidence or Confidence.MEDIUM
            explicit = action.outcome == "rejected"
            if not explicit and conf == Confidence.CONFIRMED:
                conf = Confidence.HIGH  # dismissing is weaker than an explicit rejection
            if explicit and conf == Confidence.HIGH and action.banner_hidden_after:
                conf = Confidence.CONFIRMED if a.identifiers else Confidence.HIGH
            severity = Severity.CRITICAL if a.pii_hits else (Severity.HIGH if conf != Confidence.MEDIUM else Severity.MEDIUM)
            delta = ev.ts_ms - (action.ts_ms or 0.0) if ev.phase == Phase.REJECT else None
            when = f"{delta:.0f} ms after the click" if delta is not None else "on a later page view (crawl)"
            consent_item = EvidenceItem(
                kind="consent",
                summary=(f"Clicked '{action.button_text or action.selector}' "
                         f"({action.cmp or action.strategy}); banner hidden afterwards: {action.banner_hidden_after}"),
                url=action.page_url,
                data={"outcome": action.outcome, "selector": action.selector, "cmp": action.cmp,
                      "strategy": action.strategy, "ts_ms": action.ts_ms,
                      "cookies_added": sorted(set(action.cookies_after) - set(action.cookies_before))},
            )
            base_n = baseline_counts.get((host, path), 0)
            items_ev = [
                consent_item,
                request_evidence(ev, f"Tracking request {when}"),
                EvidenceItem(
                    kind="correlation",
                    summary=(f"Differential: endpoint fired {base_n}x pre-consent (baseline) and {len(items)}x after "
                             f"{'rejection' if explicit else 'dismissal'}"),
                    data={"baseline_count": base_n, "post_reject_count": len(items)},
                ),
            ] + identifier_evidence(a)
            sensitive = [SensitiveValue(kind="identifier", value=i.value) for i in a.identifiers]
            sensitive += [SensitiveValue(kind=h.kind, value=h.value) for h in a.pii_hits]
            findings.append(Finding(
                detector=self.name,
                title=f"Tracking to {host} continues after '{'Reject All' if explicit else 'dismiss'}'",
                description=(
                    f"After the user {'rejected' if explicit else 'dismissed'} the consent banner, the site kept sending "
                    f"{len(items)} tracking request(s) to {host}{path} ({', '.join(a.signals)}). The opt-out is not enforced."
                ),
                severity=severity,
                confidence=conf,
                phase=ev.phase,
                page_url=ev.page_url,
                target=f"{host}{path}",
                party=ev.party,
                cwe="CWE-359",
                tags=["consent", "opt-out", "tracking", "gdpr"],
                evidence=EvidenceChain(items=items_ev),
                remediation=(
                    "Make every tag read the CMP decision before firing and on every page load; on rejection, "
                    "do not load tracking scripts and delete identifiers already written."
                ),
                dedupe_key=f"{host}{path}",
                occurrences=len(items),
                sensitive_values=sensitive,
            ))
        return findings
