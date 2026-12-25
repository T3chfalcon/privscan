"""Part-1 hardening: form-submit safety, matrix profiles + idle back-off, offline PSL,
reduced-headers DNT variant, scorecard entity resolution and redaction of every artifact."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import pytest

from privscan.analysis import Knowledge
from privscan.detectors.base import DetectorContext
from privscan.engine import ScanEngine
from privscan.identity import IdentityResolver, make_extractor
from privscan.matrix import ACTIVE, BASELINE, DNT_REDUCED, plan, reduce_headers
from privscan.models import (
    Confidence, EvidenceChain, Finding, NetworkEvent, Party, Phase, PhaseCapture, ScanCapture, ScanReport, ScanSettings, Severity,
)
from privscan.reporter import to_json, to_markdown, to_sarif, write_outputs
from privscan.scorecard import build_scorecard
from tests.conftest import Scan, settings_for
from tests.fixtures.server import CLEAN, FORMLAB, READER_EMAIL, FixtureServer


def run_contexts(settings: ScanSettings, specs: list) -> ScanCapture:
    identity = IdentityResolver(settings.url)
    return asyncio.run(ScanEngine(settings, identity).run(specs))


def formlab_posts(server: FixtureServer) -> list[str]:
    return [path for host, method, path in server.hits if host == FORMLAB and method == "POST"]


# ------------------------------------------------------------------ --allow-form-submit safety


def test_forms_are_never_submitted_by_default(server: FixtureServer) -> None:
    before = len(formlab_posts(server))
    cap = run_contexts(settings_for(server.url(FORMLAB), idle_wait_ms=600), [ACTIVE])
    log = cap.phases["active"].interactions
    assert log is not None and log.submitted_at_ms is None
    assert len(log.canaries) >= 6, "canaries are still typed into every form (no submit)"
    assert len(formlab_posts(server)) == before


def test_allow_form_submit_submits_exactly_one_safe_form(server: FixtureServer) -> None:
    before = len(formlab_posts(server))
    cap = run_contexts(settings_for(server.url(FORMLAB), idle_wait_ms=600, allow_form_submit=True), [ACTIVE])
    posts = formlab_posts(server)[before:]
    assert posts == ["/subscribe"], f"expected exactly one newsletter POST, got {posts}"
    log = cap.phases["active"].interactions
    assert log is not None and log.submitted_at_ms is not None
    submitted = {c.field_name for c in log.canaries if c.submitted}
    assert submitted == {"email"}
    kinds = {c.field_name: c.form_kind for c in log.canaries}
    # password, passwordless magic-link and OTP forms are all classified as login and blocked
    assert kinds["password"] == "login" and kinds["code"] == "login"
    assert not any(c.submitted for c in log.canaries if c.form_kind == "login")
    assert not any(h for h, m, p in server.hits if m == "POST" and p.startswith(("/session", "/auth", "/confirm", "/account")))


# ------------------------------------------------------------------ profiles / back-off / headers


def test_matrix_profiles() -> None:
    url = "https://x.example/"
    full = [s.phase.value for s in plan(ScanSettings(url=url), "scan")]
    fast = [s.phase.value for s in plan(ScanSettings(url=url, matrix_profile="fast"), "scan")]
    assert full == ["baseline", "active", "reject", "accept", "gpc", "dnt"]  # default stays the full matrix
    assert fast == ["baseline", "active", "reject", "gpc"]
    assert [s.phase.value for s in plan(ScanSettings(url=url, matrix_profile="fast"), "diff-consent")] == ["baseline", "reject", "gpc"]
    reduced = plan(ScanSettings(url=url, reduced_headers=True), "scan")[-1]
    assert reduced is DNT_REDUCED and reduced.reduced_headers and "reduced headers" in reduced.description
    dnt = plan(ScanSettings(url=url), "scan")[-1]
    assert not dnt.reduced_headers and "--reduced-headers" in dnt.description  # explicit note


def test_reduce_headers() -> None:
    out = reduce_headers({"sec-ch-ua": "x", "Sec-CH-UA-Platform": "Linux", "accept-language": "en-US,en;q=0.9", "user-agent": "UA"})
    assert out == {"accept-language": "en", "user-agent": "UA", "DNT": "1"}


def test_reduced_headers_variant_on_the_wire(server: FixtureServer) -> None:
    mark = len(server.headers_log)
    run_contexts(settings_for(server.url(FORMLAB), idle_wait_ms=300), [BASELINE, DNT_REDUCED])
    docs = [(h, hd) for h, p, hd in server.headers_log[mark:] if h == FORMLAB and p == "/"]
    assert len(docs) == 2
    (_, base), (_, reduced) = docs
    assert "sec-ch-ua" in base, "secure (.localhost) context sends UA client hints by default"
    assert not any(k.startswith("sec-ch-ua") for k in reduced)
    assert reduced.get("dnt") == "1" and reduced.get("accept-language") == "en"


def test_fast_profile_with_idle_backoff(server: FixtureServer) -> None:
    scan = Scan(settings_for(server.url(CLEAN), matrix_profile="fast", idle_wait_ms=6000, settle_ms=3000))
    report = scan.report()
    assert [p.value for p in report.phases_run] == ["baseline", "active", "reject", "gpc"]
    assert report.findings == [] and report.scorecard is not None and report.scorecard.grade == "A"
    idle = next(s for s in scan.phases["active"].interactions.steps if s.kind == "idle")
    assert idle.detail["backoff"] is True and idle.detail["waited_ms"] < idle.detail["budget_ms"], idle.detail


def test_psl_offline_never_touches_network(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def no_network(*a: object, **k: object) -> socket.socket:
        raise OSError("network disabled in test")

    monkeypatch.setenv("PRIVSCAN_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    ext = make_extractor()
    r = ext("cdn.shop.example.co.uk")
    assert (getattr(r, "top_domain_under_public_suffix", None) or r.registered_domain) == "example.co.uk"
    assert (tmp_path / "tldextract").is_dir()


# ------------------------------------------------------------------ scorecard entities


def _ev(i: int, host: str, party: Party = Party.THIRD) -> NetworkEvent:
    from privscan.identity import site_of
    return NetworkEvent(id=f"baseline-{i:05d}", phase=Phase.BASELINE, page_url="https://shop.com/", url=f"https://{host}/x.js",
                        method="GET", resource_type="script", ts_ms=float(i), party=party, site=site_of(host), host=host, status=200)


def test_scorecard_merges_vendor_hosts_and_cloaked_subdomains() -> None:
    from tests.test_units import FakeResolver
    identity = IdentityResolver("https://shop.com/", resolver=FakeResolver({"metrics.shop.com": ["shop.com.eulerian.net"]}),
                                cname_tracker_suffixes=("eulerian.net",))
    events = [_ev(1, "cdn.replay-cloud.io"), _ev(2, "rec.replay-cloud.io"), _ev(3, "replay-cloud.io"),
              _ev(4, "metrics.shop.com", Party.CLOAKED), _ev(5, "tag.eulerian.net")]
    cap = ScanCapture(target_url="https://shop.com/", first_party_sites=["shop.com"],
                      phases={"baseline": PhaseCapture(phase=Phase.BASELINE, started_epoch_ms=0, network=events)})
    ctx = DetectorContext.build(cap, identity, Knowledge.load())
    canary = Finding(detector="canary_leak", title="t", description="d", severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
                     phase=Phase.ACTIVE, page_url="https://shop.com/", target="rec.replay-cloud.io", dedupe_key="k",
                     evidence=EvidenceChain())
    sc = build_scorecard(ctx, [canary], None, None)
    sites = {o.site: o for o in sc.third_party_origins}
    assert set(sites) == {"replay-cloud.io", "eulerian.net"}, sites.keys()
    assert sites["replay-cloud.io"].hosts == ["cdn.replay-cloud.io", "rec.replay-cloud.io", "replay-cloud.io"]
    assert sites["replay-cloud.io"].tracking is True  # proven by canary_leak, resolved via eTLD+1
    assert sites["eulerian.net"].cloaked_via == ["metrics.shop.com"]
    assert "metrics.shop.com" in sites["eulerian.net"].hosts


# ------------------------------------------------------------------ redaction across artifacts


def _secrets(capture: ScanCapture) -> list[str]:
    log = capture.phases["active"].interactions
    assert log and log.canaries
    return [c.value for c in log.canaries] + [log.canary_token, READER_EMAIL]


def test_redaction_covers_json_markdown_sarif(deep_scan, tmp_path: Path) -> None:
    report = deep_scan.report(redact_evidence=True)
    paths = write_outputs(report, str(tmp_path / "r.json"), str(tmp_path / "r.md"), str(tmp_path / "r.sarif"))
    assert len(paths) == 3
    blobs = {p: Path(p).read_text() for p in paths}
    blobs["in-memory"] = to_json(report).decode() + to_markdown(report) + json.dumps(to_sarif(report), ensure_ascii=False)
    for name, text in blobs.items():
        for secret in _secrets(deep_scan.capture):
            assert secret not in text, f"{secret!r} leaked into {name}"
        assert "pvscn" not in text.replace("pvscn…<canary>", ""), f"canary fragment leaked into {name}"
    # findings survive redaction (masked, not dropped)
    assert any(f.detector == "canary_leak" for f in report.findings)
    assert "[REDACTED_CANARY]" in blobs[str(tmp_path / "r.json")] or "…<canary>" in blobs[str(tmp_path / "r.json")]


def test_unredacted_report_keeps_raw_values(deep_report: ScanReport, deep_scan) -> None:
    assert not deep_report.redacted
    assert any(c in to_json(deep_report).decode() for c in _secrets(deep_scan.capture))
