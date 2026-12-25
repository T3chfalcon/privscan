"""Shared analysis primitives: payload extraction, identifier heuristics, tracker
knowledge, cross-source evidence index and tracking assessment."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qsl, unquote, urlsplit

import yaml

from . import pii
from .identity import IdentityResolver, host_of, site_of
from .models import (
    Confidence,
    CookieRecord,
    EvidenceItem,
    NetworkEvent,
    Party,
    Phase,
    ScanCapture,
)

UUID_RE = pii.UUID_RE
GA_CID_RE = re.compile(r"^(?:GA\d\.\d\.)?\d{6,12}\.\d{9,10}$")
ID_CHARSET_RE = re.compile(r"^[A-Za-z0-9_.:\-+/=|~]+$")
STATIC_TYPES = frozenset({"script", "stylesheet", "font", "media", "texttrack", "manifest"})
CACHE_BUSTER_KEYS = frozenset({"v", "ver", "version", "cb", "_", "rnd", "rand", "random", "cachebuster",
                               "t", "ts", "timestamp", "nonce", "hash", "build", "rev", "z"})
MAX_FIELDS = 2000
#: SDK/client version strings ("sentry.javascript.browser/7.120.4"): same for every visitor
VERSION_STRING_RE = re.compile(r"[A-Za-z][\w.-]*/v?\d+(?:\.\d+)+(?:[-+][\w.]+)?")
#: an image response larger than this is content (thumbnail, photo), not a tracking pixel
CONTENT_IMAGE_MIN_BYTES = 2048

#: Contexts that share browser storage belong to the same isolation group. A tracking value
#: that recurs across *different* groups cannot come from cookies/storage.
ISOLATION_GROUPS: dict[Phase, str] = {
    Phase.BASELINE: "baseline", Phase.ACTIVE: "active", Phase.REJECT: "reject", Phase.CRAWL: "reject",
    Phase.ACCEPT: "accept", Phase.GPC: "gpc", Phase.DNT: "dnt",
}


# --------------------------------------------------------------------------- fields


@dataclass(frozen=True)
class PayloadField:
    location: str  # query | body | path | cookie
    key: str
    value: str


def flatten_json(obj: Any, prefix: str = "", out: list[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    if out is None:
        out = []
    if len(out) >= MAX_FIELDS:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten_json(v, f"{prefix}.{k}" if prefix else str(k), out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            flatten_json(v, f"{prefix}[{i}]", out)
    elif obj is None:
        return out
    else:
        out.append((prefix, obj if isinstance(obj, str) else json.dumps(obj)))
    return out


def iter_json_leaves(obj: Any, path: str = "") -> Iterator[tuple[str, str, Any]]:
    """Yield (path, key, value) for every scalar leaf."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else str(k)
            if isinstance(v, (dict, list)):
                yield from iter_json_leaves(v, p)
            else:
                yield p, str(k), v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_json_leaves(v, f"{path}[{i}]")


def _expand_value(location: str, key: str, value: str, depth: int = 0) -> list[PayloadField]:
    out = [PayloadField(location, key, value)]
    if depth > 2 or len(value) < 4:
        return out
    v = value.strip()
    if v[:1] in "{[":
        try:
            obj = json.loads(v)
        except ValueError:
            obj = None
        if obj is not None:
            for k, sub in flatten_json(obj, key):
                out.extend(_expand_value(location, k, sub, depth + 1))
            return out
    if len(v) >= 16 and re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", v) and len(v) % 4 in (0, 2, 3):
        try:
            raw = base64.b64decode(v + "=" * (-len(v) % 4), altchars=b"-_", validate=False)
            text = raw.decode("utf-8")
            if text[:1] in "{[":
                obj = json.loads(text)
                for k, sub in flatten_json(obj, f"{key}(b64)"):
                    out.append(PayloadField(location, k, sub))
        except (ValueError, binascii.Error, UnicodeDecodeError):
            pass
    return out


def body_fields(body: str, content_type: str) -> list[PayloadField]:
    b = (body or "").strip()
    if not b:
        return []
    ct = (content_type or "").lower()
    if "json" in ct or b[:1] in "{[":
        try:
            obj = json.loads(b)
            out: list[PayloadField] = []
            for k, v in flatten_json(obj):
                out.extend(_expand_value("body", k, v))
            return out
        except ValueError:
            pass
    if "multipart/form-data" in ct:
        out = []
        for m in re.finditer(r'name="([^"]+)"\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)\r?\n--', b, re.S):
            out.extend(_expand_value("body", m.group(1), m.group(2)[:4096]))
        return out
    if "x-www-form-urlencoded" in ct or re.match(r"^[\w.\[\]\-%]+=[^\s]*(&[\w.\[\]\-%]+=[^\s]*)*$", b):
        out = []
        for k, v in parse_qsl(b, keep_blank_values=True):
            out.extend(_expand_value("body", k, v))
        return out
    return [PayloadField("body", "", b[:8192])]


def extract_fields(ev: NetworkEvent) -> list[PayloadField]:
    out: list[PayloadField] = []
    try:
        parts = urlsplit(ev.url)
    except ValueError:
        return out
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        out.extend(_expand_value("query", k, v))
    for seg in parts.path.split("/"):
        if len(seg) >= 16:
            out.append(PayloadField("path", "", unquote(seg)))
    if ev.post_data:
        out.extend(body_fields(ev.post_data, ev.request_headers.get("content-type", "")))
    return out[:MAX_FIELDS]


def parse_cookie_header(header: str) -> list[tuple[str, str]]:
    pairs = []
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append((k.strip(), v.strip()))
    return pairs


def looks_like_identifier(value: str) -> bool:
    v = (value or "").strip()
    if not 8 <= len(v) <= 256 or "://" in v or " " in v:
        return False
    if VERSION_STRING_RE.fullmatch(v):
        return False
    if UUID_RE.fullmatch(v) or GA_CID_RE.fullmatch(v):
        return True
    if v.isdigit():
        return len(v) >= 15
    if not ID_CHARSET_RE.fullmatch(v) or len(v) < 12:
        return False
    has_digit = any(c.isdigit() for c in v)
    has_alpha = any(c.isalpha() for c in v)
    return has_digit and has_alpha and pii.shannon_entropy(v) >= 3.0


# --------------------------------------------------------------------------- knowledge


def _load_yaml(path: str | Path | None, default_name: str) -> dict[str, Any]:
    if path:
        text = Path(path).read_text(encoding="utf-8")
    else:
        text = resources.files("privscan.data").joinpath(default_name).read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path or default_name}: expected a mapping at top level")
    return data


@dataclass
class Knowledge:
    tracker_domains: tuple[str, ...]
    cname_tracker_suffixes: tuple[str, ...]
    tracking_path_re: re.Pattern[str]
    identifier_keys: frozenset[str]
    hashed_email_keys: frozenset[str]
    tracking_cookie_patterns: tuple[str, ...]
    allow_hosts: tuple[str, ...]
    allow_url_patterns: tuple[str, ...]
    allow_cookies: tuple[str, ...]

    @classmethod
    def load(cls, allowlist_path: str | None = None, trackers_path: str | None = None) -> "Knowledge":
        t = _load_yaml(trackers_path, "trackers.yaml")
        a = _load_yaml(allowlist_path, "allowlist.yaml")
        if allowlist_path:  # user allowlists extend the bundled one
            base = _load_yaml(None, "allowlist.yaml")
            for key in ("hosts", "url_patterns", "cookies"):
                a[key] = list(base.get(key) or []) + list(a.get(key) or [])
        return cls(
            tracker_domains=tuple(str(d).lower() for d in t.get("tracker_domains") or []),
            cname_tracker_suffixes=tuple(str(d).lower() for d in t.get("cname_tracker_suffixes") or []),
            tracking_path_re=re.compile(str(t.get("tracking_path_regex") or r"$^"), re.I),
            identifier_keys=frozenset(str(k).lower() for k in t.get("identifier_keys") or []),
            hashed_email_keys=frozenset(str(k).lower() for k in t.get("hashed_email_keys") or []),
            tracking_cookie_patterns=tuple(str(k) for k in t.get("tracking_cookie_names") or []),
            allow_hosts=tuple(str(h).lower() for h in a.get("hosts") or []),
            allow_url_patterns=tuple(str(u) for u in a.get("url_patterns") or []),
            allow_cookies=tuple(str(c) for c in a.get("cookies") or []),
        )

    def known_tracker(self, url: str) -> str | None:
        host = host_of(url)
        try:
            path = urlsplit(url).path or "/"
        except ValueError:
            path = "/"
        for entry in self.tracker_domains:
            dom, _, epath = entry.partition("/")
            if host == dom or host.endswith("." + dom):
                if not epath or path.lstrip("/").startswith(epath):
                    return entry
        return None

    def is_tracking_cookie_name(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.tracking_cookie_patterns)

    def is_allowlisted_host(self, host: str) -> bool:
        host = host.lower()
        return any(host == h or fnmatch.fnmatch(host, h) for h in self.allow_hosts)

    def is_allowlisted_url(self, url: str) -> bool:
        if self.is_allowlisted_host(host_of(url)):
            return True
        return any(fnmatch.fnmatch(url, p) for p in self.allow_url_patterns)

    def is_allowlisted_cookie(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.allow_cookies)


# --------------------------------------------------------------------------- evidence index


@dataclass
class StoredIdentifier:
    value: str
    source: str  # human readable: "cookie _mc_uid (buggy-shop.com)"
    kind: str  # cookie | localStorage | sessionStorage
    name: str
    origin: str
    phase: Phase


class EvidenceIndex:
    """Cross-source facts used to correlate (prove) behaviour."""

    def __init__(self) -> None:
        self.emails: dict[str, str] = {}
        self.email_hashes: dict[str, tuple[str, str]] = {}
        self.stored_ids: dict[str, StoredIdentifier] = {}
        self._value_requests: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._value_groups: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._served: list[str] = []  # first-party HTML + response bodies (site code/config)
        self._static_cache: dict[str, bool] = {}
        self.third_party_values: dict[str, set[str]] = defaultdict(set)

    # ---------------------------------------------------------------- build
    def add_email(self, email: str, source: str) -> None:
        norm = pii.normalize_email(email)
        if norm not in self.emails:
            self.emails[norm] = source
            for h, algo in pii.email_hashes(norm).items():
                self.email_hashes[h] = (norm, algo)

    def add_stored(self, sid: StoredIdentifier) -> None:
        if looks_like_identifier(sid.value) and sid.value not in self.stored_ids:
            self.stored_ids[sid.value] = sid

    def _scan_text_for_emails(self, text: str | None, source: str) -> None:
        if text:
            for e in pii.find_emails(text[:3_000_000]):
                self.add_email(e, source)

    @classmethod
    def build(cls, capture: ScanCapture, identity: IdentityResolver) -> "EvidenceIndex":
        idx = cls()
        for phase_name, pc in capture.phases.items():
            phase = Phase(phase_name)
            for doc in pc.documents:
                idx._scan_text_for_emails(doc.html, f"document {doc.url}")
                if doc.html:
                    idx._served.append(doc.html)
            for snap in pc.storage:
                for c in snap.cookies:
                    idx._scan_text_for_emails(unquote(c.value), f"cookie {c.name}")
                    if c.party == Party.FIRST:
                        idx._add_stored_value(c.value, "cookie", c.name, c.domain.lstrip("."), phase)
                for area, store in (("localStorage", snap.local_storage), ("sessionStorage", snap.session_storage)):
                    for origin, items in store.items():
                        if identity.classify_url(origin) != Party.FIRST:
                            continue
                        for k, v in items.items():
                            idx._scan_text_for_emails(v, f"{area} {k}")
                            idx._add_stored_value(v, area, k, origin, phase)
            for hook in pc.hooks:
                if hook.api == "storage" and identity.classify_url(hook.frame_url) == Party.FIRST:
                    idx._add_stored_value(str(hook.detail.get("value", "")), str(hook.detail.get("area", "storage")),
                                          str(hook.detail.get("key", "")), hook.frame_url, phase)
                elif hook.api == "cookie" and identity.classify_url(hook.frame_url) == Party.FIRST:
                    raw = str(hook.detail.get("value", ""))
                    first = raw.split(";", 1)[0]
                    if "=" in first:
                        name, val = first.split("=", 1)
                        idx._add_stored_value(unquote(val.strip()), "cookie", name.strip(), host_of(hook.frame_url), phase)
            for ev in pc.network:
                idx._scan_text_for_emails(ev.response_body, f"response {ev.url}")
                if ev.response_body and ev.resource_type in ("script", "document"):
                    idx._served.append(ev.response_body)
                fields = extract_fields(ev)
                for f in fields:
                    idx._scan_text_for_emails(f.value, f"request {ev.url}")
                if ev.party != Party.FIRST:
                    for f in fields:
                        if looks_like_identifier(f.value):
                            idx._value_requests[(ev.site, f.value)].add(ev.id)
                            idx._value_groups[(ev.site, f.value)].add(ISOLATION_GROUPS.get(phase, phase.value))
                        idx.third_party_values[f.value].add(ev.host)
                    for _, v in parse_cookie_header(ev.request_headers.get("cookie", "")):
                        idx.third_party_values[v].add(ev.host)
        return idx

    def _add_stored_value(self, value: str, kind: str, name: str, origin: str, phase: Phase) -> None:
        value = (value or "").strip()
        if not value:
            return
        candidates = [value]
        if value[:1] in "{[":
            try:
                candidates.extend(v for _, v in flatten_json(json.loads(value)))
            except ValueError:
                pass
        for v in candidates:
            self.add_stored(StoredIdentifier(v, f"{kind} '{name}' ({origin})", kind, name, origin, phase))

    # ---------------------------------------------------------------- queries
    def stored_match(self, value: str) -> StoredIdentifier | None:
        v = (value or "").strip()
        if not v:
            return None
        hit = self.stored_ids.get(v)
        if hit:
            return hit
        if len(v) > 16:
            for sid_value, sid in self.stored_ids.items():
                if len(sid_value) >= 16 and sid_value in v:
                    return sid
        return None

    def is_repeated(self, site: str, value: str) -> bool:
        return len(self._value_requests.get((site, value), ())) >= 2

    def is_static_config(self, site: str, value: str) -> bool:
        """A value sent identically from separate isolated profiles *and* embedded verbatim in the
        site's served code (an SDK public key/DSN, a property id) is configuration, not a visitor
        identifier. Runtime fingerprint hashes are also cross-context-identical but never appear
        in served code, so they still count."""
        if len(self._value_groups.get((site, value), ())) < 2:
            return False
        hit = self._static_cache.get(value)
        if hit is None:
            hit = any(value in text for text in self._served)
            self._static_cache[value] = hit
        return hit

    def transmitted_to_third_party(self, value: str) -> set[str]:
        hosts = set(self.third_party_values.get(value, set()))
        if len(value) >= 16:
            for v, hs in self.third_party_values.items():
                if value in v and v != value:
                    hosts |= hs
        return hosts


# --------------------------------------------------------------------------- tracking assessment


@dataclass
class IdentifierHit:
    location: str
    key: str
    value: str
    reason: str  # correlated | id_key | repeated | third_party_cookie
    source: str | None = None


@dataclass
class TrackingAssessment:
    is_tracking: bool
    confidence: Confidence | None
    signals: list[str] = field(default_factory=list)
    identifiers: list[IdentifierHit] = field(default_factory=list)
    pii_hits: list[pii.PiiHit] = field(default_factory=list)
    known_tracker: str | None = None

    @property
    def correlated(self) -> list[IdentifierHit]:
        return [i for i in self.identifiers if i.reason == "correlated"]


def assess_tracking(ev: NetworkEvent, knowledge: Knowledge, index: EvidenceIndex) -> TrackingAssessment:
    """Decide whether a request is tracking, using behavioural evidence first."""
    if ev.party == Party.FIRST or ev.url.startswith(("data:", "blob:")):
        return TrackingAssessment(False, None)
    signals: list[str] = []
    try:
        path = urlsplit(ev.url).path or "/"
    except ValueError:
        path = "/"
    known = knowledge.known_tracker(ev.url)
    if known:
        signals.append(f"known_tracker_domain:{known}")
    clen = ev.response_headers.get("content-length")
    tiny = clen is not None and clen.isdigit() and int(clen) <= 200
    beacon = (
        ev.resource_type in ("ping", "beacon")
        or (ev.method == "POST" and ev.resource_type in ("fetch", "xhr", "other"))
        or (ev.resource_type == "image" and ("?" in ev.url) and (ev.status == 204 or tiny))
    )
    if beacon:
        signals.append(f"beacon_transport:{ev.resource_type}/{ev.method}")
    # A sizeable GET image is content (a thumbnail named /uploads/event/<uuid>.png), not a pixel:
    # its path and path segments say nothing about tracking. Query parameters still count.
    content_image = (ev.resource_type == "image" and ev.method == "GET" and not beacon
                     and clen is not None and clen.isdigit() and int(clen) > CONTENT_IMAGE_MIN_BYTES)
    path_hit = not content_image and bool(knowledge.tracking_path_re.search(path))
    if path_hit:
        signals.append("tracking_endpoint_path")
    if ev.party == Party.CLOAKED:
        signals.append("cname_cloaked_first_party")

    static = ev.resource_type in STATIC_TYPES
    ids: list[IdentifierHit] = []
    pii_hits: list[pii.PiiHit] = []
    seen_values: set[str] = set()
    for f in extract_fields(ev):
        v = f.value.strip()
        if not v or v in seen_values:
            continue
        seen_values.add(v)
        pii_hits.extend(pii.scan_field(f.key, v, index.email_hashes, knowledge.hashed_email_keys))
        corr = index.stored_match(v)
        if corr:
            ids.append(IdentifierHit(f.location, f.key, v, "correlated", corr.source))
            continue
        if static or not looks_like_identifier(v) or (content_image and f.location == "path"):
            continue
        nkey = pii.normalize_key(f.key)
        if nkey in CACHE_BUSTER_KEYS:
            continue
        if nkey in knowledge.identifier_keys:
            ids.append(IdentifierHit(f.location, f.key, v, "id_key"))
        elif index.is_repeated(ev.site, v) and not index.is_static_config(ev.site, v):
            ids.append(IdentifierHit(f.location, f.key, v, "repeated"))
    cookie_header = ev.request_headers.get("cookie", "")
    for name, value in parse_cookie_header(cookie_header):
        if looks_like_identifier(value):
            ids.append(IdentifierHit("cookie", name, value, "third_party_cookie"))
    if any(i.reason == "correlated" for i in ids):
        signals.append("identifier_correlated_with_first_party_storage")
    if any(i.reason in ("id_key", "repeated") for i in ids):
        signals.append("persistent_identifier_parameter")
    if any(i.reason == "third_party_cookie" for i in ids):
        signals.append("third_party_identifier_cookie")
    if pii_hits:
        signals.append("pii_in_payload")

    has_corr = any(i.reason == "correlated" for i in ids)
    has_id = bool(ids)
    transport = beacon or path_hit or ev.party == Party.CLOAKED
    conf: Confidence | None = None
    if has_corr or (pii_hits and (transport or known)):
        conf = Confidence.CONFIRMED
    elif known and has_id:
        conf = Confidence.CONFIRMED
    elif transport and has_id:
        conf = Confidence.HIGH
    elif known and transport:
        conf = Confidence.HIGH
    elif known:
        conf = Confidence.MEDIUM
    elif pii_hits:
        conf = Confidence.HIGH
    return TrackingAssessment(conf is not None, conf, signals, ids, pii_hits, known)


# --------------------------------------------------------------------------- evidence helpers

REQUEST_HEADER_KEEP = ("referer", "origin", "content-type", "cookie")


def request_evidence(ev: NetworkEvent, summary: str, excerpt: str | None = None) -> EvidenceItem:
    headers = {k: v for k, v in ev.request_headers.items() if k in REQUEST_HEADER_KEEP}
    return EvidenceItem(
        kind="network_request",
        summary=summary,
        url=ev.url,
        excerpt=excerpt if excerpt is not None else (ev.post_data[:600] if ev.post_data else None),
        data={
            "request_id": ev.id,
            "phase": ev.phase.value,
            "method": ev.method,
            "url": ev.url,
            "resource_type": ev.resource_type,
            "status": ev.status,
            "ts_ms": round(ev.ts_ms, 1),
            "page_url": ev.page_url,
            "initiator": ev.initiator_url,
            "headers": headers,
            "body": ev.post_data[:4000] if ev.post_data else None,
        },
    )


def cookie_lifetime_days(c: CookieRecord, at_epoch_s: float) -> float | None:
    if c.expires is None or c.expires <= 0:
        return None
    return max(0.0, (c.expires - at_epoch_s) / 86400.0)


def unique(seq: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for s in seq:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def site_for(url: str) -> str:
    return site_of(host_of(url))
