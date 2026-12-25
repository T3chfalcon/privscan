"""Domain ownership: eTLD+1 (PSL-aware) site resolution, party classification and
CNAME-cloaking detection."""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import os
import random
import socket
import struct
import threading
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Iterable, Literal
from urllib.parse import urlsplit

import tldextract
import yaml

from .models import Party

log = logging.getLogger("privscan.identity")

PSL_URLS = ("https://publicsuffix.org/list/public_suffix_list.dat",)


def cache_dir() -> Path:
    return Path(os.environ.get("PRIVSCAN_CACHE_DIR") or Path.home() / ".cache" / "privscan")


def make_extractor(refresh: bool | None = None) -> tldextract.TLDExtract:
    """PSL extractor that never stalls on the network.

    By default the Public Suffix List snapshot bundled with tldextract is used and the parsed
    result is cached under ``$PRIVSCAN_CACHE_DIR/tldextract`` (default ``~/.cache/privscan``).
    Set ``PRIVSCAN_PSL_REFRESH=1`` to fetch a fresh list once (3 s timeout, falls back to the
    snapshot); later runs reuse the cached copy offline.
    """
    if refresh is None:
        refresh = os.environ.get("PRIVSCAN_PSL_REFRESH", "") in ("1", "true", "yes")
    directory: str | None = str(cache_dir() / "tldextract")
    try:
        Path(directory).mkdir(parents=True, exist_ok=True)
    except OSError:
        directory = None  # read-only home: parse the snapshot in memory
    return tldextract.TLDExtract(
        cache_dir=directory,
        suffix_list_urls=PSL_URLS if refresh else (),
        fallback_to_snapshot=True,
        include_psl_private_domains=True,
        cache_fetch_timeout=3.0,
    )


_EXTRACTOR = make_extractor()

TRACKER_SUBDOMAIN_LABELS = frozenset({
    "metrics", "smetrics", "analytics", "stats", "sstats", "track", "tracking", "tracker",
    "collect", "collector", "telemetry", "pixel", "tms", "sgtm", "sst", "tagging",
})


def host_of(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


@lru_cache(maxsize=8192)
def site_of(host: str) -> str:
    """Return the registrable domain (eTLD+1) for *host*, honoring PSL private suffixes."""
    host = (host or "").lower().strip().rstrip(".")
    if not host:
        return ""
    if is_ip(host) or host == "localhost" or host.endswith(".localhost"):
        return host
    ext = _EXTRACTOR(host)
    reg = getattr(ext, "top_domain_under_public_suffix", None)
    if reg is None:  # tldextract < 5.3
        reg = ext.registered_domain
    return reg or host


def site_of_url(url: str) -> str:
    return site_of(host_of(url))


@lru_cache(maxsize=1)
def _entity_map() -> dict[str, str]:
    """Load corporate parent-entity ownership mapping (site -> entity_name)."""
    mapping: dict[str, str] = {}
    try:
        raw = resources.files("privscan.data").joinpath("entities.yaml").read_text(encoding="utf-8")
        data = yaml.safe_load(raw) or {}
    except (OSError, FileNotFoundError, yaml.YAMLError) as exc:
        log.debug("failed to load entities.yaml: %s", exc)
        return mapping
    for entity, domains in (data.get("entities") or {}).items():
        if not isinstance(domains, list):
            continue
        ent = str(entity).strip().lower()
        for domain in domains:
            d = str(domain).strip().lower().lstrip(".")
            if d:
                mapping[site_of(d)] = ent
    return mapping


def entity_of_site(site: str) -> str | None:
    """Return the corporate parent entity name for a registrable domain, if known."""
    if not site:
        return None
    return _entity_map().get(site_of(site))


def is_external_third_party(party: Party | None) -> bool:
    """True only for unrelated external third parties (or CNAME-cloaked first-party hosts)."""
    return party in (Party.THIRD, Party.CLOAKED)


# --------------------------------------------------------------------------- DNS


class CnameResolver:
    """Minimal stdlib DNS client that returns the CNAME chain for a hostname."""

    def __init__(self, nameserver: str | None = None, timeout: float = 1.5) -> None:
        self.nameserver = nameserver or self._system_nameserver()
        self.timeout = timeout
        self._cache: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _system_nameserver() -> str | None:
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        return parts[1]
        except OSError:
            return None
        return None

    @property
    def available(self) -> bool:
        return self.nameserver is not None

    @staticmethod
    def build_query(host: str, qid: int) -> bytes:
        header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        qname = b"".join(
            bytes([len(label)]) + label.encode("idna") for label in host.split(".") if label
        ) + b"\x00"
        return header + qname + struct.pack(">HH", 1, 1)

    @staticmethod
    def _read_name(msg: bytes, offset: int) -> tuple[str, int]:
        labels: list[str] = []
        jumped = False
        end = offset
        hops = 0
        while True:
            if offset >= len(msg):
                raise ValueError("truncated DNS name")
            length = msg[offset]
            if length & 0xC0 == 0xC0:
                if offset + 1 >= len(msg):
                    raise ValueError("truncated pointer")
                pointer = ((length & 0x3F) << 8) | msg[offset + 1]
                if not jumped:
                    end = offset + 2
                jumped = True
                offset = pointer
                hops += 1
                if hops > 32:
                    raise ValueError("DNS pointer loop")
                continue
            if length == 0:
                if not jumped:
                    end = offset + 1
                break
            offset += 1
            labels.append(msg[offset: offset + length].decode("ascii", "replace"))
            offset += length
        return ".".join(labels).lower(), end

    @classmethod
    def parse_cnames(cls, msg: bytes, qid: int | None = None) -> list[str]:
        if len(msg) < 12:
            raise ValueError("short DNS response")
        rid, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
        if qid is not None and rid != qid:
            raise ValueError("DNS id mismatch")
        off = 12
        for _ in range(qd):
            _, off = cls._read_name(msg, off)
            off += 4
        chain: list[str] = []
        for _ in range(an):
            _, off = cls._read_name(msg, off)
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[off: off + 10])
            off += 10
            if rtype == 5:
                target, _ = cls._read_name(msg, off)
                chain.append(target)
            off += rdlen
        return chain

    def chain(self, host: str) -> list[str]:
        host = host.lower().rstrip(".")
        with self._lock:
            if host in self._cache:
                return self._cache[host]
        result: list[str] = []
        if self.nameserver and host and not is_ip(host):
            qid = random.randint(0, 0xFFFF)
            family = socket.AF_INET6 if ":" in self.nameserver else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(self.build_query(host, qid), (self.nameserver, 53))
                    data, _ = sock.recvfrom(4096)
                result = self.parse_cnames(data, qid)
            except (OSError, ValueError, struct.error) as exc:
                log.debug("CNAME lookup failed for %s: %s", host, exc)
                result = []
        with self._lock:
            self._cache[host] = result
        return result


# --------------------------------------------------------------------------- identity


@dataclass(frozen=True)
class CnameVerdict:
    host: str
    chain: tuple[str, ...] = ()
    cloaked: bool = False
    target_site: str | None = None
    tracker_match: str | None = None
    method: Literal["dns", "none"] = "none"


@dataclass
class IdentityResolver:
    target_url: str
    allow_scope: list[str] = field(default_factory=list)
    resolver: CnameResolver | None = None
    cname_tracker_suffixes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.target_host = host_of(self.target_url)
        self.target_site = site_of(self.target_host)
        self.target_entity: str | None = entity_of_site(self.target_site)
        self.first_party_sites: set[str] = {self.target_site}
        for pat in self.allow_scope:
            pat = pat.strip().lower()
            if pat and not any(ch in pat for ch in "*?[") and "/" not in pat:
                self.first_party_sites.add(site_of(pat))
        self._cname: dict[str, CnameVerdict] = {}

    # ------------------------------------------------------------------ scope
    def entity_of(self, host: str) -> str | None:
        return entity_of_site(site_of(host))

    def is_affiliate_host(self, host: str) -> bool:
        """Sister-company host: both registrable domains appear under the *same* parent entity in
        ``data/entities.yaml``. No payload/brand-name inference - SaaS vendors routinely embed their
        customer's name in tokens, which proves nothing about ownership. Pure (no resolver state)."""
        s = site_of(host)
        if not s or not self.target_entity or self.is_first_party_host(host):
            return False
        return entity_of_site(s) == self.target_entity

    def in_allow_scope(self, host: str) -> bool:
        host = host.lower()
        for pat in self.allow_scope:
            pat = pat.strip().lower()
            if not pat:
                continue
            if host == pat or host.endswith("." + pat) or fnmatch.fnmatch(host, pat):
                return True
        return False

    def is_first_party_host(self, host: str) -> bool:
        return site_of(host) in self.first_party_sites or self.in_allow_scope(host)

    # ------------------------------------------------------------------ cname
    def cname(self, host: str) -> CnameVerdict:
        host = host.lower()
        if host in self._cname:
            return self._cname[host]
        verdict = CnameVerdict(host=host)
        if (
            self.resolver is not None
            and self.resolver.available
            and host != self.target_host
            and not is_ip(host)
            and self.is_first_party_host(host)
        ):
            chain = tuple(self.resolver.chain(host))
            foreign = [c for c in chain if site_of(c) not in self.first_party_sites]
            tracker = None
            for c in chain:
                for suffix in self.cname_tracker_suffixes:
                    if c == suffix or c.endswith("." + suffix):
                        tracker = suffix
                        break
                if tracker:
                    break
            verdict = CnameVerdict(
                host=host,
                chain=chain,
                # A CNAME to another domain is normal hosting (the company's own other domain,
                # a CDN). It is *cloaking* only when the chain ends at a known tracking provider.
                cloaked=bool(foreign) and tracker is not None,
                target_site=site_of(foreign[-1]) if foreign else None,
                tracker_match=tracker,
                method="dns",
            )
        self._cname[host] = verdict
        return verdict

    def prefetch(self, hosts: Iterable[str]) -> None:
        for h in set(hosts):
            self.cname(h)

    # ------------------------------------------------------------------ classify
    def classify(self, host: str) -> Party:
        if not host:
            return Party.FIRST
        if self.is_first_party_host(host):
            if self.cname(host).cloaked:
                return Party.CLOAKED
            return Party.FIRST
        if self.is_affiliate_host(host):
            return Party.AFFILIATE
        return Party.THIRD

    def classify_url(self, url: str) -> Party:
        if url.startswith(("data:", "blob:", "about:", "chrome-extension:")):
            return Party.FIRST
        return self.classify(host_of(url))

    def is_tracker_like_subdomain(self, host: str) -> bool:
        if not self.is_first_party_host(host) or host == self.target_host:
            return False
        first_label = host.split(".", 1)[0]
        return first_label in TRACKER_SUBDOMAIN_LABELS
