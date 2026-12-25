"""Privacy Posture Scorecard (Tier 3): always produced, so a scan never ends with a bare
"0 issues found". It documents the exact third parties contacted, storage footprint,
CMP behaviour, and concrete hardening wins."""

from __future__ import annotations

from collections import defaultdict

from .analysis import cookie_lifetime_days
from .detectors.base import DetectorContext
from .identity import host_of, site_of
from .models import (
    ConsentDiff,
    ConsentMatrix,
    Finding,
    Party,
    Phase,
    PostureScorecard,
    Severity,
    ThirdPartyOrigin,
)

PENALTY = {Severity.CRITICAL: 35, Severity.HIGH: 15, Severity.MEDIUM: 6, Severity.LOW: 2, Severity.INFO: 0}
PRE_CONSENT_PHASES = (Phase.BASELINE, Phase.ACTIVE)
PROVEN_TRACKING_DETECTORS = frozenset({"canary_leak", "session_replay", "third_party_chain"})


def tier(sev: Severity) -> str:
    if sev in (Severity.CRITICAL, Severity.HIGH):
        return "tier1"
    if sev in (Severity.MEDIUM, Severity.LOW):
        return "tier2"
    return "tier3"


def grade_for(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def build_scorecard(ctx: DetectorContext, findings: list[Finding], diff: ConsentDiff | None,
                    matrix: ConsentMatrix | None) -> PostureScorecard:
    counts = {"tier1": 0, "tier2": 0, "tier3": 0}
    score = 100
    per_detector: dict[str, int] = defaultdict(int)
    for f in findings:
        counts[tier(f.severity)] += 1
        # cap repeated findings of one detector so a single systemic issue cannot dominate
        pen = PENALTY[f.severity]
        if per_detector[f.detector] + pen > 45:
            pen = max(0, 45 - per_detector[f.detector])
        per_detector[f.detector] += pen
        score -= pen

    # Every host is resolved to its owning entity (eTLD+1, or the CNAME target for a cloaked
    # first-party subdomain) so one vendor never splits into several rows.
    def entity(host: str) -> tuple[str, str | None]:
        if ctx.identity.classify(host) == Party.CLOAKED:
            v = ctx.identity.cname(host)
            return (v.target_site or site_of(host)), host
        return site_of(host), None

    # hosts proven (by other detectors) to receive captured input / recordings count as tracking too
    proven: set[str] = set()
    for f in findings:
        if f.detector in PROVEN_TRACKING_DETECTORS and f.severity.rank >= Severity.MEDIUM.rank:
            h = host_of(f.target) if "://" in f.target else f.target.split("/", 1)[0].split(":", 1)[0]
            if h:
                proven.add(entity(h)[0])
    origins: dict[str, dict] = {}
    for pc in ctx.capture.phases.values():
        for e in pc.network:
            if e.party in (Party.FIRST, Party.AFFILIATE):
                continue
            key, via = entity(e.host)
            o = origins.setdefault(key, {"hosts": set(), "via": set(), "requests": 0, "phases": set(),
                                         "tracking": False, "types": set()})
            o["hosts"].add(e.host)
            if via:
                o["via"].add(via)
            o["requests"] += 1
            o["phases"].add(e.phase)
            o["types"].add(e.resource_type)
            if key in proven or ctx.assess(e).is_tracking:
                o["tracking"] = True
    pre_trackers = {k for k, o in origins.items() if o["tracking"] and o["phases"] & set(PRE_CONSENT_PHASES)}
    score -= min(15, 3 * len(pre_trackers))
    score = max(0, min(100, score))

    third_party = [
        ThirdPartyOrigin(site=k, hosts=sorted(o["hosts"]), cloaked_via=sorted(o["via"]), requests=o["requests"],
                         tracking=o["tracking"], phases=sorted(o["phases"], key=lambda p: list(Phase).index(p)),
                         resource_types=sorted(o["types"]))
        for k, o in sorted(origins.items())
    ]

    storage: dict[str, int | float] = {"first_party_cookies": 0, "third_party_cookies": 0, "local_storage_keys": 0,
                                       "session_storage_keys": 0, "max_cookie_days": 0.0}
    base = ctx.phase(Phase.BASELINE)
    if base and base.storage:
        snap = base.storage[-1]
        storage["first_party_cookies"] = sum(1 for c in snap.cookies if c.party == Party.FIRST)
        storage["third_party_cookies"] = sum(1 for c in snap.cookies if c.party != Party.FIRST)
        storage["local_storage_keys"] = sum(len(v) for v in snap.local_storage.values())
        storage["session_storage_keys"] = sum(len(v) for v in snap.session_storage.values())
        days = [d for c in snap.cookies if (d := cookie_lifetime_days(c, snap.epoch_s)) is not None]
        storage["max_cookie_days"] = round(max(days), 1) if days else 0.0

    reject = ctx.phase(Phase.REJECT)
    action = reject.consent if reject else None
    cmp = {
        "banner_detected": bool(diff and diff.banner_detected),
        "verdict": diff.verdict if diff else "not_run",
        "reject_depth": action.depth if action else None,
        "accept_on_first_layer": bool(action and action.accept_depth == 1),
        "gpc": matrix.gpc_verdict if matrix else "not_run",
        "dnt": matrix.dnt_verdict if matrix else "not_run",
        "trackers_before_consent": sorted(pre_trackers),
    }

    wins: list[str] = []
    for f in findings:
        if f.severity in (Severity.INFO, Severity.LOW) and f.remediation and f.remediation not in wins:
            wins.append(f.remediation)
    for o in third_party:
        if not o.tracking and o.resource_types and set(o.resource_types) <= {"script", "stylesheet", "font", "image"}:
            wins.append(f"Self-host assets from {', '.join(o.hosts)} ({', '.join(o.resource_types)}) to stop disclosing visitor IPs to {o.site}.")
    if storage["max_cookie_days"] and float(storage["max_cookie_days"]) > 395:
        wins.append("Cap cookie lifetimes at 13 months.")
    if not cmp["banner_detected"] and not pre_trackers:
        wins.append("No consent banner was needed: no non-essential tracking was observed. Keep it that way with a CSP allow-list.")

    t1, t2 = counts["tier1"], counts["tier2"]
    if t1:
        summary = f"{t1} proven privacy vulnerabilit{'y' if t1 == 1 else 'ies'} (Tier 1) and {t2} hygiene risk(s) (Tier 2)."
    elif t2:
        summary = f"No proven vulnerabilities; {t2} hygiene / architectural risk(s) (Tier 2) to address."
    else:
        summary = (f"No Tier 1-2 issues. {len(third_party)} third-party origin(s) contacted "
                   f"({sum(1 for o in third_party if o.tracking)} tracking); CMP verdict: {cmp['verdict']}.")
    return PostureScorecard(grade=grade_for(score), score=score, tier_counts=counts,  # type: ignore[arg-type]
                            third_party_origins=third_party, storage=storage, cmp=cmp, hardening_wins=wins[:20], summary=summary)
