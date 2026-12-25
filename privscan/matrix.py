"""Consent & privacy-signal matrix: context specifications and pairwise diffs.

Each row of the matrix is an isolated browser context (fresh storage) that differs in
exactly one dimension - interaction, consent choice or privacy signal - so that any
difference in tracking behaviour can be attributed to that dimension.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from itertools import combinations
from typing import Literal

from .analysis import ISOLATION_GROUPS
from .models import ConsentMatrix, MatrixPair, MatrixRow, Phase, ScanSettings

ConsentChoice = Literal["none", "reject", "accept"]


@dataclass(frozen=True)
class ContextSpec:
    phase: Phase
    consent: ConsentChoice = "none"
    browse: bool = False
    gpc: bool = False
    dnt: bool = False
    service_workers: bool = False
    extra_headers: dict[str, str] = field(default_factory=dict)
    reduced_headers: bool = False
    description: str = ""

    @property
    def init_config(self) -> dict[str, bool]:
        return {"gpc": self.gpc, "dnt": self.dnt}


BASELINE = ContextSpec(Phase.BASELINE, description="Fresh context, no interaction")
ACTIVE = ContextSpec(Phase.ACTIVE, browse=True, service_workers=True,
                     description="Scroll + hover + idle + canary input; no consent choice")
REJECT = ContextSpec(Phase.REJECT, consent="reject", description="'Reject All' (incl. nested layers), then reload")
ACCEPT = ContextSpec(Phase.ACCEPT, consent="accept", description="'Accept All', then reload")
GPC = ContextSpec(Phase.GPC, gpc=True, extra_headers={"Sec-GPC": "1"},
                  description="Global Privacy Control: Sec-GPC: 1 + navigator.globalPrivacyControl = true")
DNT = ContextSpec(Phase.DNT, dnt=True, extra_headers={"DNT": "1"},
                  description=("Do Not Track: DNT: 1 + navigator.doNotTrack = '1'; all other request headers identical "
                               "to baseline (enable --reduced-headers for the reduced-headers variant)"))
DNT_REDUCED = replace(DNT, reduced_headers=True,
                      description=("Do Not Track + reduced headers: DNT: 1, navigator.doNotTrack = '1', UA client hints "
                                   "(Sec-CH-UA*) stripped and Accept-Language narrowed to 'en'"))
REDUCED_HEADER_PREFIXES = ("sec-ch-ua",)


def reduce_headers(headers: dict[str, str]) -> dict[str, str]:
    """Expected header set for the reduced-headers DNT variant (the engine realises it with a
    CDP user-agent override; this function documents and tests the contract)."""
    out = {k: v for k, v in headers.items() if not k.lower().startswith(REDUCED_HEADER_PREFIXES)}
    for k in [k for k in out if k.lower() == "accept-language"]:
        out[k] = "en"
    out["DNT"] = "1"
    return out
CRAWL_SPEC = ContextSpec(Phase.CRAWL, description="Same-origin BFS in the post-'Reject All' storage state")


def plan(settings: ScanSettings, mode: Literal["scan", "diff-consent"]) -> list[ContextSpec]:
    """Context matrix to run, in order."""
    dnt = DNT_REDUCED if settings.reduced_headers else DNT
    fast = settings.matrix_profile == "fast"
    if mode == "diff-consent":
        if not settings.full_matrix:
            return [BASELINE, REJECT]
        return [BASELINE, REJECT, GPC] if fast else [BASELINE, REJECT, ACCEPT, GPC]
    specs = [BASELINE]
    if settings.active_browse:
        specs.append(ACTIVE)
    specs.append(REJECT)
    if settings.full_matrix:
        # fast: the contexts that most often prove violations; full: all six (default)
        specs += [GPC] if fast else [ACCEPT, GPC, dnt]
    return specs


def compute_matrix(ctx: "DetectorContext") -> ConsentMatrix:  # noqa: F821 - imported lazily to avoid cycles
    from .detectors.privacy_signals import stable_identifiers

    rows: list[MatrixRow] = []
    tracking: dict[Phase, set[str]] = {}
    for phase in Phase:
        pc = ctx.phase(phase)
        if pc is None:
            continue
        events = list(pc.network)
        if phase == Phase.REJECT and pc.consent and pc.consent.ts_ms is not None:
            events = [e for e in events if e.ts_ms >= pc.consent.ts_ms]  # post-choice only
        elif phase == Phase.ACCEPT and pc.consent and pc.consent.ts_ms is not None:
            events = [e for e in events if e.ts_ms >= pc.consent.ts_ms]
        third = sorted({e.host for e in events if e.party.value != "first_party"})
        track = {e.host for e in events if ctx.assess(e).is_tracking and not ctx.knowledge.is_allowlisted_url(e.url)}
        tracking[phase] = track
        last = pc.storage[-1] if pc.storage else None
        rows.append(MatrixRow(
            phase=phase, requests=len(events), third_party_hosts=third, tracking_hosts=sorted(track),
            cookies=len(last.cookies) if last else 0,
            storage_keys=sum(len(v) for v in (last.local_storage.values() if last else [])),
        ))
    pairs = [
        MatrixPair(a=a, b=b, only_in_a=sorted(tracking[a] - tracking[b]), only_in_b=sorted(tracking[b] - tracking[a]),
                   shared=sorted(tracking[a] & tracking[b]))
        for a, b in combinations([r.phase for r in rows], 2)
    ]
    accept_only: list[str] = []
    if Phase.ACCEPT in tracking:
        others = set().union(*(v for k, v in tracking.items() if k != Phase.ACCEPT))
        accept_only = sorted(tracking[Phase.ACCEPT] - others)
    gpc_verdict: Literal["respected", "ignored", "no_tracking", "not_run"] = "not_run"
    if Phase.GPC in tracking:
        base = tracking.get(Phase.BASELINE, set())
        if tracking[Phase.GPC]:
            gpc_verdict = "ignored"
        elif base:
            gpc_verdict = "respected"
        else:
            gpc_verdict = "no_tracking"
    dnt_verdict: Literal["changes_behavior", "ignored", "no_tracking", "not_run"] = "not_run"
    if Phase.DNT in tracking:
        base = tracking.get(Phase.BASELINE, set())
        if not base and not tracking[Phase.DNT]:
            dnt_verdict = "no_tracking"
        elif tracking[Phase.DNT] and tracking[Phase.DNT] >= base:
            dnt_verdict = "ignored"
        else:
            dnt_verdict = "changes_behavior"
    return ConsentMatrix(
        rows=rows, pairs=pairs, accept_only_trackers=accept_only, gpc_verdict=gpc_verdict,
        dnt_verdict=dnt_verdict, stable_identifiers=stable_identifiers(ctx),
    )


__all__ = ["ACCEPT", "ACTIVE", "BASELINE", "CRAWL_SPEC", "ContextSpec", "DNT", "DNT_REDUCED", "GPC", "reduce_headers", "ISOLATION_GROUPS", "REJECT", "compute_matrix", "plan"]
