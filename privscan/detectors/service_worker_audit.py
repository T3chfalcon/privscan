"""Service Worker and Cache Storage audit: persistent background tracking code and
sensitive responses cached on the device."""

from __future__ import annotations

import re

from ..identity import host_of
from ..models import Confidence, EvidenceChain, EvidenceItem, Finding, Party, SensitiveValue, Severity
from ..pii import JWT_RE, decode_jwt, find_emails
from .base import Detector, DetectorContext

# Host must look like a domain (labels + alphabetic TLD) or "localhost"; bare hex after "//" in
# minified code (comments, hashes) is not a URL.
URL_RE = re.compile(r"""(?:https?:)?//(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|localhost)(?::\d+)?(?:/[^\s'"`)]*)?""")
IMPORT_RE = re.compile(r"""importScripts\s*\(([^)]*)\)""")


class ServiceWorkerAuditDetector(Detector):
    name = "service_worker_audit"
    description = "Service workers phoning home to third parties; PII in Cache Storage."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for pc in ctx.capture.phases.values():
            for sw in pc.service_workers:
                src = sw.script_source or ""
                third: dict[str, str] = {}
                for m in URL_RE.finditer(src):
                    url = m.group(0)
                    url = "http:" + url if url.startswith("//") else url
                    h = host_of(url)
                    if h and ctx.identity.classify(h) != Party.FIRST:
                        third.setdefault(h, url)
                imports = [u for args in IMPORT_RE.findall(src) for u in re.findall(r"""['"]([^'"]+)['"]""", args)]
                third_imports = [u for u in imports if host_of(u) and ctx.identity.classify(host_of(u)) != Party.FIRST]
                if third:
                    known = [h for h in third if ctx.knowledge.known_tracker("http://" + h + "/")]
                    observed = {e.host for e in ctx.events() if ctx.assess(e).is_tracking}
                    conf = Confidence.CONFIRMED if third_imports or known or (set(third) & observed) else Confidence.HIGH
                    findings.append(Finding(
                        detector=self.name,
                        title=f"Service worker contacts third parties: {', '.join(sorted(third))}",
                        description=(
                            f"The service worker {sw.script_url} (scope {sw.scope}) references third-party endpoints"
                            + (f" and imports third-party code ({', '.join(third_imports)})" if third_imports else "")
                            + ". Service workers keep running across navigations and can intercept every request, "
                            "outside the reach of page-level consent tooling."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=conf,
                        phase=pc.phase,
                        page_url=sw.scope,
                        target=sw.script_url or sw.scope,
                        party=Party.FIRST,
                        cwe="CWE-359",
                        tags=["service-worker", "persistence"],
                        evidence=EvidenceChain(items=[EvidenceItem(
                            kind="document", summary="Third-party URLs in service worker source", url=sw.script_url,
                            excerpt="\n".join(sorted(third.values()))[:800],
                            data={"third_party_hosts": sorted(third), "imports": third_imports})]),
                        remediation="Keep service workers first-party only; route analytics through consent-gated page code.",
                        dedupe_key=f"sw:{sw.script_url}",
                    ))
            for entry in pc.cache_entries:
                emails = find_emails(entry.body)
                jwts = [m.group(0) for m in JWT_RE.finditer(entry.body) if decode_jwt(m.group(0))]
                if emails or jwts:
                    kinds = (["email"] if emails else []) + (["jwt"] if jwts else [])
                    findings.append(Finding(
                        detector=self.name,
                        title=f"Personal data persisted in Cache Storage ('{entry.cache_name}')",
                        description=(f"Cache Storage entry {entry.url} contains {', '.join(kinds)}. Cached responses persist "
                                     "on the device after logout and are readable by any script on the origin."),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        phase=pc.phase,
                        page_url=ctx.capture.target_url,
                        target=entry.url,
                        party=Party.FIRST,
                        cwe="CWE-524",
                        tags=["cache-storage", "pii", *kinds],
                        evidence=EvidenceChain(items=[EvidenceItem(kind="storage", summary=f"caches['{entry.cache_name}'] -> {entry.url}",
                                                                   url=entry.url, excerpt=entry.body[:300],
                                                                   data={"content_type": entry.content_type})]),
                        remediation="Never cache personalised API responses in Cache Storage; use Cache-Control: no-store.",
                        dedupe_key=f"cache:{entry.cache_name}:{entry.url}",
                        sensitive_values=[SensitiveValue(kind="email", value=e) for e in emails] + [SensitiveValue(kind="jwt", value=j) for j in jwts],
                    ))
        return findings


__all__ = ["ServiceWorkerAuditDetector"]
