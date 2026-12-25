"""Initiator/redirect dependency graph: detects fourth-party data sharing (third parties
loaded by other third parties, e.g. Site -> Tag manager -> Sub-tracker -> Ad pixel) and
third-party web fonts that expose visitor IPs."""

from __future__ import annotations

from collections import defaultdict

from ..analysis import request_evidence
from ..identity import host_of, site_of
from ..models import Confidence, EvidenceChain, EvidenceItem, Finding, NetworkEvent, Party, Phase, SensitiveValue, Severity
from .base import Detector, DetectorContext

MAX_CHAIN = 12


def chain_for(ev: NetworkEvent, by_url: dict[str, NetworkEvent]) -> list[str]:
    """Return the list of URLs that led to *ev*, root (document) first."""
    chain: list[str] = [ev.url]
    cur = ev
    seen = {ev.url}
    for _ in range(MAX_CHAIN):
        parent_url = cur.redirected_from or cur.initiator_url or cur.frame_url or cur.page_url
        if not parent_url or parent_url in seen:
            break
        chain.insert(0, parent_url)
        seen.add(parent_url)
        parent = by_url.get(parent_url)
        if parent is None or parent.resource_type == "document" and parent.party == Party.FIRST:
            break
        cur = parent
    return chain


def build_graph(ctx: DetectorContext) -> dict[Phase, list[tuple[NetworkEvent, list[str]]]]:
    out: dict[Phase, list[tuple[NetworkEvent, list[str]]]] = {}
    for phase in Phase:
        pc = ctx.phase(phase)
        if pc is None:
            continue
        by_url: dict[str, NetworkEvent] = {}
        for e in pc.network:
            by_url.setdefault(e.url, e)
        out[phase] = [(e, chain_for(e, by_url)) for e in pc.network]
    return out


class ThirdPartyChainDetector(Detector):
    name = "third_party_chain"
    description = "Fourth-party loading chains and third-party font IP exposure."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        grouped: dict[tuple[str, tuple[str, ...]], list[tuple[NetworkEvent, list[str]]]] = defaultdict(list)
        for items in build_graph(ctx).values():
            for ev, chain in items:
                if ev.party == Party.FIRST:
                    continue
                sites = []
                for u in chain:
                    h = host_of(u)
                    if h and ctx.identity.classify(h) != Party.FIRST:
                        s = site_of(h)
                        if not sites or sites[-1] != s:
                            sites.append(s)
                if len(sites) < 2 or sites[-1] == sites[0] and len(set(sites)) == 1:
                    continue
                intermediaries = tuple(s for s in sites[:-1] if s != ev.site)
                if not intermediaries:
                    continue
                grouped[(ev.site, intermediaries)].append((ev, chain))
        for (site, via), items in sorted(grouped.items()):
            tracked = [(e, c) for e, c in items if ctx.assess(e).is_tracking]
            if not tracked:
                continue  # a widget pulling its own static assets is not data sharing
            tracked.sort(key=lambda it: -(ctx.assess(it[0]).confidence.rank if ctx.assess(it[0]).confidence else 0))
            ev, chain = tracked[0]
            a = ctx.assess(ev)
            carries = bool(a.identifiers or a.pii_hits)
            path = " -> ".join([site_of(host_of(chain[0])) or chain[0], *via, site])
            findings.append(Finding(
                detector=self.name,
                title=f"Fourth-party tracker {site} loaded indirectly via {' -> '.join(via)}",
                description=(
                    f"{site} was never embedded by the site itself: it was injected by {' -> '.join(via)} "
                    f"(loading chain: {path}). It received {len(tracked)} tracking request(s)"
                    + (" carrying visitor identifiers" if carries else "")
                    + ". Indirect loading hides data recipients from the site's own vendor/consent inventory."
                ),
                severity=Severity.HIGH if carries else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                phase=ev.phase,
                page_url=ev.page_url,
                target=site,
                party=ev.party,
                cwe="CWE-359",
                tags=["fourth-party", "supply-chain", "tracking"],
                evidence=EvidenceChain(items=[
                    EvidenceItem(kind="correlation", summary=f"Initiator chain (CDP stack traces): {path}",
                                 excerpt="\n".join(chain), data={"chain": chain, "sites": [*via, site]}),
                    request_evidence(ev, f"Fourth-party request ({', '.join(a.signals)})"),
                ]),
                remediation=("List every downstream vendor in the CMP, restrict the tag manager with a CSP allow-list, "
                             "and contractually forbid sub-loading of unapproved vendors."),
                dedupe_key=f"chain:{site}:{'/'.join(via)}",
                occurrences=len(tracked),
                sensitive_values=[SensitiveValue(kind="identifier", value=i.value) for i in a.identifiers],
            ))
        findings.extend(self._fonts(ctx))
        return findings

    def _fonts(self, ctx: DetectorContext) -> list[Finding]:
        hosts: dict[str, list[NetworkEvent]] = defaultdict(list)
        for ev in ctx.events(Phase.BASELINE, Phase.ACTIVE):
            if ev.resource_type == "font" and ev.party != Party.FIRST:
                hosts[ev.host].append(ev)
        return [Finding(
            detector=self.name,
            title=f"Third-party web font from {host} exposes visitor IP addresses",
            description=(f"{len(evs)} font file(s) were fetched from {host} on page load, disclosing every visitor's IP "
                         "address and User-Agent to that provider without consent (cf. LG München, 3 O 17493/20)."),
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            phase=evs[0].phase,
            page_url=evs[0].page_url,
            target=host,
            party=evs[0].party,
            tags=["fonts", "ip-exposure", "hygiene"],
            evidence=EvidenceChain(items=[request_evidence(evs[0], "Font request to third party")]),
            remediation="Self-host web fonts.",
            dedupe_key=f"font:{host}",
            occurrences=len(evs),
        ) for host, evs in sorted(hosts.items())]
