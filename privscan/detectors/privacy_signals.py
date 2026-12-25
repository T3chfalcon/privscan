"""Privacy-signal compliance: Global Privacy Control, Do Not Track, and identifiers
that survive storage isolation (cross-context re-identification)."""

from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import urlsplit

from ..analysis import ISOLATION_GROUPS, extract_fields, looks_like_identifier, request_evidence
from ..models import (
    Confidence,
    EvidenceChain,
    EvidenceItem,
    Finding,
    NetworkEvent,
    Phase,
    SensitiveValue,
    Severity,
    StableIdentifier,
)
from ..pii import normalize_key
from .base import Detector, DetectorContext
from .pre_consent_exfil import identifier_evidence

#: keys that carry static account/config ids (identical for every visitor, not device-derived)
CONFIG_KEYS = frozenset({
    "id", "tid", "pid", "pixel_id", "pixelid", "account", "account_id", "aid", "app_id", "appid", "key", "api_key",
    "v", "sv", "ver", "version", "tag", "tag_id", "measurement_id", "site_id", "siteid", "property", "partner",
    "partner_id", "client", "publisher", "pub", "slot", "container", "gtm", "ref", "dl", "dt", "url", "page", "title",
})


def _source_corpus(ctx: DetectorContext) -> str:
    parts: list[str] = []
    for pc in ctx.capture.phases.values():
        parts.extend(d.html for d in pc.documents)
        parts.extend(e.response_body for e in pc.network if e.response_body)
    return "\n".join(parts)


def stable_identifiers(ctx: DetectorContext) -> list[StableIdentifier]:
    """Tracking values that recur across isolated contexts (different, empty storage)."""
    seen: dict[tuple[str, str, str], set[Phase]] = defaultdict(set)
    groups: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for phase, group in ISOLATION_GROUPS.items():
        for ev in ctx.events(phase):
            if not ctx.assess(ev).is_tracking:
                continue
            for f in extract_fields(ev):
                if f.location not in ("query", "body") or normalize_key(f.key) in CONFIG_KEYS:
                    continue
                if looks_like_identifier(f.value):
                    k = (ev.host, f.key, f.value)
                    seen[k].add(phase)
                    groups[k].add(group)
    corpus = None
    out: list[StableIdentifier] = []
    for (host, key, value), grp in sorted(groups.items()):
        if len(grp) < 2:
            continue
        if any(sv and (sv == value or (len(sv) >= 8 and sv in value)) for sv in ctx.capture.session_values):
            continue  # authenticated: every context shares the session by design, not a fingerprint
        if corpus is None:
            corpus = _source_corpus(ctx)
        if value in corpus:
            continue  # embedded in page/script source => static configuration, not device-derived
        out.append(StableIdentifier(host=host, key=key, value=value,
                                    contexts=sorted(seen[(host, key, value)], key=lambda p: list(Phase).index(p))))
    return out


def _group(ctx: DetectorContext, phase: Phase) -> dict[tuple[str, str], list[NetworkEvent]]:
    g: dict[tuple[str, str], list[NetworkEvent]] = defaultdict(list)
    for ev in ctx.events(phase):
        a = ctx.assess(ev)
        if a.is_tracking and a.confidence is not None and a.confidence.rank >= Confidence.HIGH.rank \
                and not ctx.knowledge.is_allowlisted_url(ev.url):
            g[(ev.host, urlsplit(ev.url).path or "/")].append(ev)
    return g


class PrivacySignalsDetector(Detector):
    name = "privacy_signals"
    description = "Trackers ignoring GPC/DNT, and identifiers surviving storage isolation."
    allowlistable = True

    def run(self, ctx: DetectorContext) -> list[Finding]:
        return self._gpc(ctx) + self._dnt(ctx) + self._stable(ctx)

    def _signal_reads(self, ctx: DetectorContext, phase: Phase, name: str) -> dict[str, int]:
        pc = ctx.phase(phase)
        reads: dict[str, int] = defaultdict(int)
        for h in pc.hooks if pc else []:
            if h.api == "privacy_signal" and h.method == name:
                reads[h.script_url or "inline"] += 1
        return reads

    def _gpc(self, ctx: DetectorContext) -> list[Finding]:
        if ctx.phase(Phase.GPC) is None:
            return []
        reads = self._signal_reads(ctx, Phase.GPC, "globalPrivacyControl")
        out: list[Finding] = []
        for (host, path), events in sorted(_group(ctx, Phase.GPC).items()):
            ev = events[0]
            a = ctx.assess(ev)
            header_sent = ev.request_headers.get("sec-gpc") == "1"
            initiator = ev.initiator_url or ""
            read_by_tracker = any(host in s or (initiator and s == initiator) for s in reads)
            conf = Confidence.CONFIRMED if header_sent and (a.identifiers or read_by_tracker) else Confidence.HIGH
            items = [
                EvidenceItem(kind="consent", summary="Context launched with Global Privacy Control enabled",
                             data={"Sec-GPC": "1", "navigator.globalPrivacyControl": True}),
                request_evidence(ev, f"Tracking request sent while GPC was asserted (Sec-GPC header on request: {header_sent})"),
            ] + identifier_evidence(a)
            if reads:
                items.append(EvidenceItem(
                    kind="hook", summary="Scripts read navigator.globalPrivacyControl (signal seen, then ignored)",
                    data={"readers": dict(reads)}))
            out.append(Finding(
                detector=self.name,
                title=f"Tracker {host} ignores Global Privacy Control",
                description=(
                    f"With Sec-GPC: 1 and navigator.globalPrivacyControl = true, the page still sent {len(events)} "
                    f"tracking request(s) to {host}{path} ({', '.join(a.signals)}). GPC is a legally recognised "
                    "opt-out of sale/sharing (CCPA/CPRA, Colorado, Connecticut)."
                    + (" The tracking script read the GPC signal before firing." if read_by_tracker else "")
                ),
                severity=Severity.HIGH,
                confidence=conf,
                phase=Phase.GPC,
                page_url=ev.page_url,
                target=f"{host}{path}",
                party=ev.party,
                cwe="CWE-359",
                tags=["gpc", "opt-out", "ccpa", "tracking"],
                evidence=EvidenceChain(items=items),
                remediation="Treat Sec-GPC: 1 / navigator.globalPrivacyControl as an opt-out: suppress sale/share tags and ad pixels.",
                dedupe_key=f"gpc:{host}{path}",
                occurrences=len(events),
                sensitive_values=[SensitiveValue(kind="identifier", value=i.value) for i in a.identifiers],
            ))
        return out

    def _dnt(self, ctx: DetectorContext) -> list[Finding]:
        if ctx.phase(Phase.DNT) is None:
            return []
        groups = _group(ctx, Phase.DNT)
        if not groups:
            return []
        hosts = sorted({h for h, _ in groups})
        first = next(iter(groups.values()))[0]
        return [Finding(
            detector=self.name,
            title="Do Not Track signal does not change tracking behaviour",
            description=(f"With DNT: 1 and navigator.doNotTrack = '1', tracking continued to: {', '.join(hosts)}. "
                         "DNT is not legally binding in most jurisdictions but signals user intent."),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            phase=Phase.DNT,
            page_url=first.page_url,
            target=", ".join(hosts),
            party=first.party,
            tags=["dnt", "tracking"],
            evidence=EvidenceChain(items=[request_evidence(evs[0], f"Tracking request under DNT: 1 to {h}") for (h, _), evs in sorted(groups.items())][:5]),
            remediation="Honour DNT (or, better, GPC) by suppressing non-essential tracking when the signal is present.",
            dedupe_key="dnt",
        )]

    def _stable(self, ctx: DetectorContext) -> list[Finding]:
        out: list[Finding] = []
        fp_scripts = {h.script_url for pc in ctx.capture.phases.values() for h in pc.hooks
                      if h.api in ("canvas", "webgl", "audio") and h.script_url}
        for sid in stable_identifiers(ctx):
            evs = [e for p in sid.contexts for e in ctx.events(p) if e.host == sid.host and sid.value in e.url + (e.post_data or "")]
            if not evs:
                continue
            ev = evs[0]
            n_groups = len({ISOLATION_GROUPS[p] for p in sid.contexts})
            fp_linked = any(s and urlsplit(s).hostname == sid.host for s in fp_scripts) or bool(
                ev.initiator_url and ev.initiator_url in fp_scripts)
            conf = Confidence.CONFIRMED if n_groups >= 3 or fp_linked else Confidence.HIGH
            device_like = bool(re.fullmatch(r"[0-9a-f]{16,}", sid.value.lower()))
            out.append(Finding(
                detector=self.name,
                title=f"Stateless device identifier '{sid.key}' sent to {sid.host} survives storage isolation",
                description=(
                    f"The same {sid.key}={sid.value[:6]}... value was sent to {sid.host} from {n_groups} isolated browser "
                    f"contexts ({', '.join(p.value for p in sid.contexts)}) that shared no cookies or storage. The identifier "
                    "is therefore derived from device/browser attributes (fingerprint) or the network, and survives "
                    "cookie clearing, opt-outs, GPC and DNT."
                    + (" Its format is consistent with a hash of device attributes." if device_like else "")
                ),
                severity=Severity.HIGH,
                confidence=conf,
                phase=sid.contexts[0],
                page_url=ev.page_url,
                target=sid.host,
                party=ev.party,
                cwe="CWE-359",
                tags=["fingerprinting", "cross-context", "re-identification"],
                evidence=EvidenceChain(items=[
                    EvidenceItem(kind="correlation", summary=f"Identical value observed in {n_groups} isolated contexts",
                                 excerpt=f"{sid.key}={sid.value}",
                                 data={"contexts": [p.value for p in sid.contexts], "host": sid.host}),
                    *[request_evidence(e, f"[{e.phase.value}] request carrying the same identifier") for e in evs[:3]],
                ]),
                remediation="Stop deriving identifiers from device characteristics; use consented, resettable first-party IDs.",
                dedupe_key=f"stable:{sid.host}:{sid.key}",
                sensitive_values=[SensitiveValue(kind="identifier", value=sid.value)],
            ))
        return out
