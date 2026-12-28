"""Privacy-relevant response-header hardening on first-party documents."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import Confidence, DocumentSnapshot, EvidenceChain, EvidenceItem, Finding, Party, Severity
from ..pii import find_emails
from .base import Detector, DetectorContext

WEAK_REFERRER = {"unsafe-url": Severity.MEDIUM, "no-referrer-when-downgrade": Severity.LOW}
SENSITIVE_FEATURES = {"camera": Severity.MEDIUM, "microphone": Severity.MEDIUM, "geolocation": Severity.MEDIUM,
                      "display-capture": Severity.MEDIUM, "browsing-topics": Severity.LOW, "interest-cohort": Severity.LOW,
                      "payment": Severity.LOW, "usb": Severity.LOW, "serial": Severity.LOW, "hid": Severity.LOW,
                      "bluetooth": Severity.LOW, "attribution-reporting": Severity.LOW}


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks:
            out.setdefault(toks[0].lower(), [t.lower() for t in toks[1:]])
    return out


def _item(doc: DocumentSnapshot, header: str, value: str | None) -> EvidenceItem:
    return EvidenceItem(kind="document", summary=f"{header}: {value if value is not None else '(absent)'}", url=doc.url,
                        data={"header": header, "value": value, "status": doc.status, "phase": doc.phase.value})


def _must_revalidate(cc: str) -> bool:
    """'no-cache' or 'max-age=0' (without a positive s-maxage): a shared cache must go back to the
    origin before every reuse, so it never re-serves the page on its own."""
    if "s-maxage" in cc and not re.search(r"s-maxage\s*=\s*0\b", cc):
        return False
    return "no-cache" in cc or bool(re.search(r"(?<!s-)max-age\s*=\s*0\b", cc))


class HeaderHardeningDetector(Detector):
    name = "header_hardening"
    description = "Referrer-Policy, Permissions-Policy, CSP and Cache-Control posture."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        docs: dict[str, DocumentSnapshot] = {}
        for d in ctx.documents():
            if d.status and d.status < 400 and ctx.identity.classify_url(d.url) == Party.FIRST:
                docs.setdefault(d.url.split("#", 1)[0], d)
        findings: list[Finding] = []
        site_level: dict[str, Finding] = {}

        def add_site(key: str, f: Finding) -> None:
            if key in site_level:
                site_level[key] = site_level[key].model_copy(update={"occurrences": site_level[key].occurrences + 1})
            else:
                site_level[key] = f

        for url, d in sorted(docs.items()):
            h = d.headers
            path = urlsplit(url).path or "/"
            # ---- Referrer-Policy
            rp = (d.meta_referrer or h.get("referrer-policy") or "").strip().lower()
            last = rp.split(",")[-1].strip() if rp else ""
            if last in WEAK_REFERRER:
                add_site(f"rp:{last}", self._f(d, f"Weak Referrer-Policy '{last}' leaks full URLs cross-origin", WEAK_REFERRER[last],
                         f"Pages send their full URL (path and query) to every third-party subresource. First seen on {path}.",
                         "Use 'strict-origin-when-cross-origin' or 'no-referrer'.", f"rp:{last}", [_item(d, "Referrer-Policy", rp)]))
            elif not rp:
                add_site("rp:missing", self._f(d, "No explicit Referrer-Policy", Severity.INFO,
                         "The site relies on the browser default (strict-origin-when-cross-origin); older browsers leak full URLs.",
                         "Set 'Referrer-Policy: strict-origin-when-cross-origin' (or no-referrer).", "rp:missing", [_item(d, "Referrer-Policy", None)]))
            # ---- Permissions-Policy
            pp = h.get("permissions-policy")
            if pp is None:
                add_site("pp:missing", self._f(d, "No Permissions-Policy header", Severity.INFO,
                         "Embedded third-party frames may request powerful features (camera, geolocation, browsing-topics).",
                         "Set e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=(), browsing-topics=()'.",
                         "pp:missing", [_item(d, "Permissions-Policy", None)]))
            else:
                for feat, allow in re.findall(r"([a-z\-]+)\s*=\s*(\*|\([^)]*\))", pp.lower()):
                    if feat in SENSITIVE_FEATURES and (allow == "*" or "*" in allow):
                        add_site(f"pp:{feat}", self._f(d, f"Permissions-Policy grants '{feat}' to every origin", SENSITIVE_FEATURES[feat],
                                 f"'{feat}={allow}' delegates the feature to any embedded third-party frame.",
                                 f"Restrict '{feat}' to () or self.", f"pp:{feat}", [_item(d, "Permissions-Policy", pp)]))
            # ---- CSP
            csp = h.get("content-security-policy")
            if csp is None:
                add_site("csp:missing", self._f(d, "No Content-Security-Policy", Severity.LOW,
                         "Without CSP, any injected or compromised script can load further trackers and exfiltrate data to any host.",
                         "Deploy a CSP with explicit script-src and connect-src allow-lists.", "csp:missing",
                         [_item(d, "Content-Security-Policy", None)]))
            else:
                dirs = parse_csp(csp)
                for directive in ("script-src", "connect-src"):
                    vals = dirs.get(directive, dirs.get("default-src"))
                    if vals is None:
                        continue
                    broad = [v for v in vals if v in ("*", "http:", "https:", "data:")]
                    unsafe = directive == "script-src" and "'unsafe-inline'" in vals and not any(
                        v.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or v == "'strict-dynamic'" for v in vals)
                    if broad or unsafe:
                        why = f"{directive} allows {', '.join(broad + (['unsafe-inline'] if unsafe else []))}"
                        add_site(f"csp:{directive}", self._f(d, f"Overly broad CSP {directive}", Severity.LOW,
                                 f"{why}, so the policy does not limit where data can be sent or which scripts can run.",
                                 f"Replace wildcards in {directive} with explicit origins.", f"csp:{directive}",
                                 [_item(d, "Content-Security-Policy", csp)]))
            # ---- Cache-Control on pages carrying personal data
            # Only a logged-in (personalized) page can leak one user's data to another through a
            # shared cache: a logged-out page is the same for every visitor, so emails on it (public
            # posts, published contacts) are already public. Own/sister-domain contacts never count.
            personal = [] if not ctx.capture.authenticated else [e for e in find_emails(d.html[:2_000_000])
                        if not ctx.identity.is_first_party_host(e.rsplit("@", 1)[-1])
                        and not ctx.identity.is_affiliate_host(e.rsplit("@", 1)[-1])]
            if personal:
                cc = (h.get("cache-control") or "").lower()
                if "no-store" not in cc and "private" not in cc and not _must_revalidate(cc):
                    sev = Severity.MEDIUM if ("public" in cc or "max-age" in cc or "s-maxage" in cc) else Severity.LOW
                    findings.append(self._f(d, f"Page with personal data is cacheable by shared caches ({path})", sev,
                                    f"{path} embeds personal data but is served with Cache-Control '{cc or '(absent)'}', so "
                                    "CDNs/proxies may store and re-serve it to other users.",
                                    "Serve pages containing personal data with 'Cache-Control: private, no-store'.",
                                    f"cache:{path}", [_item(d, "Cache-Control", cc or None)],
                                    confidence=Confidence.CONFIRMED))
        return findings + list(site_level.values())

    def _f(self, d: DocumentSnapshot, title: str, sev: Severity, desc: str, fix: str, key: str,
           items: list[EvidenceItem], confidence: Confidence = Confidence.CONFIRMED) -> Finding:
        return Finding(detector=self.name, title=title, description=desc, severity=sev, confidence=confidence,
                       phase=d.phase, page_url=d.url, target=urlsplit(d.url).hostname or d.url, party=Party.FIRST,
                       tags=["headers", "hardening"], evidence=EvidenceChain(items=items), remediation=fix, dedupe_key=key)
