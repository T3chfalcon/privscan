"""Regression tests for review findings:

1. Redaction leak: secrets from findings dropped by --min-confidence / allowlist (and
   UUID-style IDs) must not survive anywhere in a report marked ``redacted: true``.
2. Affiliate inference: a vendor JWT naming the customer must not turn the vendor into a
   corporate affiliate; affiliate status comes only from explicit entity lists; no resolver mutation.
3. Severity calibration: affiliate auth-session JWTs keep HIGH via a structured classification.
4. CSV formula-injection guard handles a leading CR / whitespace.
5. --allow-raw gates raw exports (local viewing stays raw).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from privscan.analysis import Knowledge
from privscan.detectors.base import DetectorContext
from privscan.detectors.pii_in_transit import PiiInTransitDetector
from privscan.identity import IdentityResolver
from privscan.models import (
    Confidence, ConsentMatrix, Finding, Party, Phase, ScanReport, ScanSettings, SensitiveValue, Severity, StableIdentifier,
)
from privscan.pipeline import analyze
from privscan.redaction import REDACTED_TOKEN, redact_report
from privscan.reporter import to_json, to_markdown, to_sarif, write_outputs
from privscan.reports.csv_export import _cell, findings_to_csv
from privscan.reports.html import to_html
from privscan.server import create_app
from privscan.verifier import Verifier, calibrate_severity
from tests.test_calibration import _build_capture, _make_jwt

NOW = datetime.now(timezone.utc)


# ------------------------------------------------------------------ 1. redaction leak


def test_stable_identifiers_masked_without_any_surviving_finding() -> None:
    opaque = "tp.k3j9x0qz2m.1766620800000"
    uuid = "3f2b8c1e-9a4d-4e7f-8b1a-2c3d4e5f6a7b"
    report = ScanReport(
        tool_version="t", target_url="https://news.example.org/", started_at=NOW, finished_at=NOW,
        pages_visited=[f"https://news.example.org/?ref=x&visitor={uuid}"],
        matrix=ConsentMatrix(stable_identifiers=[
            StableIdentifier(host="ads.example.net", key="uid", value=opaque, contexts=[Phase.BASELINE, Phase.GPC]),
            StableIdentifier(host="ads.example.net", key="did", value=uuid, contexts=[Phase.BASELINE, Phase.DNT]),
        ]),
        findings=[],  # the privacy_signals findings were dropped by --min-confidence
    )
    out = redact_report(report)
    blob = out.model_dump_json()
    assert out.redacted and opaque not in blob and uuid not in blob
    assert all(s.value == REDACTED_TOKEN for s in out.matrix.stable_identifiers)
    # also when the report comes back from disk (no in-memory registry at all)
    reloaded = ScanReport.model_validate_json(report.model_dump_json())
    assert opaque not in redact_report(reloaded).model_dump_json()


def test_registry_carries_values_of_dropped_findings() -> None:
    secret = "custom-visitor-77abc"
    report = ScanReport(
        tool_version="t", target_url="https://news.example.org/", started_at=NOW, finished_at=NOW,
        errors=[f"[crawl] timeout loading https://news.example.org/?v={secret}"],
        sensitive_registry=[SensitiveValue(kind="identifier", value=secret)],
    )
    assert secret not in redact_report(report).model_dump_json()
    assert "sensitive_registry" not in report.model_dump_json()  # never serialized


def test_filtered_findings_never_leak_into_redacted_exports(deep_scan, tmp_path: Path) -> None:
    settings = deep_scan.settings.model_copy(update={"min_confidence": Confidence.CONFIRMED, "redact_evidence": False})
    raw, report = analyze(deep_scan.capture, settings, deep_scan.knowledge, deep_scan.identity)
    kept_ids = {f.id for f in report.findings}
    dropped = [f for f in raw if f.id not in kept_ids and f.sensitive_values]
    assert dropped, "fixture must exercise findings dropped by --min-confidence"
    secrets = {sv.value for f in raw for sv in f.sensitive_values if len(sv.value) >= 8}
    secrets |= {c.value for c in deep_scan.capture.phases["active"].interactions.canaries}

    assert not report.redacted  # raw-on-capture default preserved
    paths = write_outputs(report, json_path=str(tmp_path / "r.json"), md_path=str(tmp_path / "r.md"),
                          sarif_path=str(tmp_path / "r.sarif"), redact=True)
    texts = {p: Path(p).read_text() for p in paths}
    redacted = redact_report(report)
    texts["html"] = to_html(report, redact=True)
    texts["csv"] = findings_to_csv(report, redact=True)
    texts["memory"] = to_json(redacted).decode() + to_markdown(redacted) + json.dumps(to_sarif(redacted), ensure_ascii=False)
    for name, text in texts.items():
        for secret in secrets:
            assert secret not in text, f"{secret!r} from a raw/dropped finding leaked into {name}"


def test_verifier_collects_pre_filter_values(deep_scan) -> None:
    v = Verifier(deep_scan.knowledge, deep_scan.settings, deep_scan.capture)
    collected = {sv.value for sv in v.collect_sensitive([
        Finding(detector="x", title="t", description="d", severity=Severity.LOW, confidence=Confidence.MEDIUM,
                phase=Phase.BASELINE, page_url="https://a.example/", target="a", dedupe_key="k",
                sensitive_values=[SensitiveValue(kind="identifier", value="dropped-id-123456")]),
    ])}
    assert "dropped-id-123456" in collected
    assert all(c.value in collected for c in deep_scan.capture.phases["active"].interactions.canaries)


# ------------------------------------------------------------------ 2. affiliate inference


def test_vendor_jwt_naming_customer_stays_third_party() -> None:
    target = "https://www.cnn.com/"
    identity = IdentityResolver(target)
    for host in ("api.piano.io", "sdk.braze.com"):
        assert identity.is_affiliate_host(host) is False
    assert IdentityResolver("https://www.abc.com/").is_affiliate_host("t.abcam.com") is False
    assert identity.classify("cdn.wmcdp.io") == Party.AFFILIATE  # explicit entities.yaml mapping still works

    def body(phase: Phase) -> dict:
        tok = _make_jwt({"alg": "HS256"}, {"site": "cnn", "app": "cnn-web", "email": "viewer.real@inboxmail.net",
                                           "sub": f"u-{phase.value}"})
        return {"auth": {"jwt": tok}}

    capture = _build_capture(target, "https://api.piano.io/v3/track", body, identity)
    _, report = analyze(capture, ScanSettings(url=target, redact_evidence=False), Knowledge.load(), identity)
    jwt = [f for f in report.findings if f.detector == "pii_in_transit" and "jwt" in f.tags]
    assert jwt and all(f.party == Party.THIRD for f in jwt)
    assert jwt[0].severity == Severity.CRITICAL and jwt[0].classification == "user_pii"
    assert identity.classify("api.piano.io") == Party.THIRD  # resolver state untouched by the run


# ------------------------------------------------------------------ 3. affiliate auth-session JWT


def test_affiliate_auth_session_jwt_keeps_high() -> None:
    target = "https://www.cnn.com/"
    identity = IdentityResolver(target)

    def body(phase: Phase) -> dict:
        tok = _make_jwt({"alg": "HS256"}, {"sid": f"s-{phase.value}-8812", "role": "subscriber", "jti": f"j-{phase.value}"})
        return {"session": {"jwt": tok}}

    capture = _build_capture(target, "https://events.wmcdp.io/v1/t", body, identity)
    ctx = DetectorContext.build(capture, identity, Knowledge.load())
    raw = [f for f in PiiInTransitDetector().run(ctx) if "jwt" in f.tags]
    assert raw and raw[0].party == Party.AFFILIATE and raw[0].classification == "auth_session"
    assert raw[0].severity == Severity.HIGH
    _, report = analyze(capture, ScanSettings(url=target, redact_evidence=False), Knowledge.load(), identity)
    kept = [f for f in report.findings if f.detector == "pii_in_transit" and "jwt" in f.tags]
    assert kept and kept[0].severity == Severity.HIGH, kept[0].rationale


def test_calibration_uses_structured_classification_not_rationale() -> None:
    base = dict(detector="pii_in_transit", title="t", description="d", severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED, phase=Phase.BASELINE, page_url="https://www.cnn.com/",
                target="t.wmcdp.io", party=Party.AFFILIATE, tags=["affiliate", "jwt", "pii"], dedupe_key="k")
    assert calibrate_severity(Finding(**base, classification="auth_session")).severity == Severity.HIGH
    # rationale text mentioning auth_session no longer influences scoring
    assert calibrate_severity(Finding(**base, classification="user_pii", rationale="auth_session")).severity == Severity.MEDIUM


# ------------------------------------------------------------------ 4. CSV guard


@pytest.mark.parametrize("value", ["\r=1+1", "=HYPERLINK(\"http://x\")", " =cmd|' /C calc'!A0", "\t@SUM(A1)", "+1+1", "-1+cmd", "\r\n-2+3"])
def test_csv_formula_injection_guard(value: str) -> None:
    assert _cell(value).startswith("'"), repr(value)


@pytest.mark.parametrize("value", ["-3.5", "42", "example.org", "Tracking beacon"])
def test_csv_guard_leaves_plain_values(value: str) -> None:
    assert _cell(value) == value


# ------------------------------------------------------------------ 5. --allow-raw export gate


@pytest.fixture(scope="module")
def raw_reports(tmp_path_factory: pytest.TempPathFactory, deep_scan) -> Path:
    d = tmp_path_factory.mktemp("raw-reports")
    write_outputs(deep_scan.report(redact_evidence=False), json_path=str(d / "deep-raw.json"), redact=False)
    return d


@pytest.mark.parametrize("fmt", ["html", "bundle", "disclosure", "csv", "sarif", "json"])
def test_raw_exports_require_allow_raw(raw_reports: Path, deep_scan, fmt: str) -> None:
    canary = deep_scan.capture.phases["active"].interactions.canaries[0].value
    with TestClient(create_app(raw_reports, ui_dir=None, trusted_hosts={"testserver"})) as c:
        assert c.get(f"/api/reports/deep-raw/export/{fmt}?redact=false").status_code == 403
        ok = c.get(f"/api/reports/deep-raw/export/{fmt}")  # default: redacted export
        assert ok.status_code == 200 and canary.encode() not in ok.content
        view = c.get("/api/reports/deep-raw").json()  # local viewing stays raw by design
        assert view["served_redacted"] is False and canary in json.dumps(view)
    with TestClient(create_app(raw_reports, ui_dir=None, allow_raw=True, trusted_hosts={"testserver"})) as c:
        assert c.get(f"/api/reports/deep-raw/export/{fmt}?redact=false").status_code == 200


# ------------------------------------------------------------------ 6. own-session tokens are not over-fetch


def _json_event(i: int, url: str, method: str, body: dict | None = None, headers: dict | None = None, post: str | None = None):
    from privscan.identity import host_of, site_of
    from privscan.models import NetworkEvent
    return NetworkEvent(id=f"baseline-{i:05d}", phase=Phase.BASELINE, page_url="https://app.example-svc.com/login", url=url,
                        method=method, resource_type="fetch", ts_ms=float(i * 10), party=Party.FIRST,
                        site=site_of(host_of(url)), host=host_of(url), status=200, mime_type="application/json",
                        response_body=json.dumps(body) if body is not None else None,
                        request_headers=headers or {}, post_data=post)


def _overfetch(events: list) -> list[Finding]:
    from privscan.detectors.response_overfetch import ResponseOverfetchDetector
    from privscan.models import PhaseCapture, ScanCapture
    cap = ScanCapture(target_url="https://app.example-svc.com/", first_party_sites=["example-svc.com"],
                      phases={"baseline": PhaseCapture(phase=Phase.BASELINE, started_epoch_ms=0, network=events)})
    return ResponseOverfetchDetector().run(DetectorContext.build(cap, IdentityResolver(cap.target_url), Knowledge.load()))


TOKEN = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4"


def test_session_issuance_response_is_not_overfetch() -> None:
    # Proton-style anonymous session creation: POST /api/auth/v4/sessions returns the caller's own tokens
    issued = _json_event(1, "https://app.example-svc.com/api/auth/v4/sessions", "POST",
                         {"AccessToken": TOKEN, "RefreshToken": "r" + TOKEN[:31], "UID": "u1"})
    assert _overfetch([issued]) == []


def test_token_reused_by_client_is_not_overfetch() -> None:
    resp = _json_event(1, "https://app.example-svc.com/api/bootstrap", "GET", {"accessToken": TOKEN})
    use = _json_event(2, "https://app.example-svc.com/api/me", "GET", headers={"authorization": f"Bearer {TOKEN}"})
    assert _overfetch([resp, use]) == []


def test_foreign_secret_and_pii_still_reported() -> None:
    # a GET that hands out a secret the client never uses, plus other users' emails: real over-fetch
    leak = _json_event(1, "https://app.example-svc.com/api/team", "GET",
                       {"apiKey": TOKEN, "members": [{"email": "ana.lima84@inboxmail.net"}, {"email": "rk.dev@postbox-mail.com"}]})
    found = _overfetch([leak])
    assert found and {"secret", "email"} <= set(found[0].tags)
    # even on an issuing endpoint, personal data of others is still reported
    issued_with_pii = _json_event(2, "https://app.example-svc.com/api/auth/sessions", "POST",
                                  {"AccessToken": TOKEN, "admins": [{"email": "ana.lima84@inboxmail.net"}]})
    found = _overfetch([issued_with_pii])
    assert found and "email" in found[0].tags and "secret" not in found[0].tags


# ------------------------------------------------------------------ 7. authenticated scans: Proton-style regressions


def test_identity_provider_bounce_is_detected_as_expired_session() -> None:
    from privscan.auth import looks_like_login
    bounce = "https://account.example-svc.com/authorize?app=mail&state=abc&reason=session-expired"
    assert looks_like_login(bounce, "https://mail.example-svc.com/u/0/inbox", [])
    assert looks_like_login("https://app.example-svc.com/inbox?reason=login_required", "https://app.example-svc.com/inbox", [])
    assert not looks_like_login("https://mail.example-svc.com/u/0/inbox", "https://mail.example-svc.com/u/0/inbox", [])


def test_session_masking_skips_generic_values() -> None:
    from privscan.auth import _collect_secrets
    state = {"cookies": [{"name": "Domain", "value": "proton.me"}, {"name": "Theme", "value": "dark-mode-1"},
                         {"name": "AUTH-x", "value": "kq83nfB2xP0aZ7vLmT4cR9wQ"}, {"name": "flag", "value": "true"}],
             "origins": [{"origin": "https://a.example-svc.com",
                          "localStorage": [{"name": "u", "value": "https://a.example-svc.com/u/0"}]}]}
    assert _collect_secrets(state) == ["kq83nfB2xP0aZ7vLmT4cR9wQ"]


def test_authenticated_owner_data_is_not_overfetch() -> None:
    from privscan.detectors.response_overfetch import ResponseOverfetchDetector
    from privscan.models import PhaseCapture, ScanCapture
    own = _json_event(1, "https://app.example-svc.com/api/core/v4/users", "GET",
                      {"User": {"Email": "owner.tester@acmeteam-mail.net",
                                "Keys": [{"PrivateKey": "-----BEGIN PGP PRIVATE KEY BLOCK-----" + TOKEN * 3}]}})
    contacts = _json_event(2, "https://app.example-svc.com/api/contacts", "GET",
                           {"Contacts": [{"Email": "ana.lima84@inboxmail.net"}, {"Email": "rk.dev@postbox-mail.com"}]})

    def run(authenticated: bool) -> list[Finding]:
        cap = ScanCapture(target_url="https://app.example-svc.com/", first_party_sites=["example-svc.com"], authenticated=authenticated,
                          phases={"baseline": PhaseCapture(phase=Phase.BASELINE, started_epoch_ms=0, network=[own, contacts])})
        return ResponseOverfetchDetector().run(DetectorContext.build(cap, IdentityResolver(cap.target_url), Knowledge.load()))

    unauth = run(False)
    assert len(unauth) == 2  # unauthenticated visitor receiving these would be real over-fetch
    authed = run(True)
    assert [f.target.rsplit("/", 1)[-1] for f in authed] == ["contacts"]  # owner's own profile/keys dropped
    assert authed[0].confidence == Confidence.MEDIUM  # several emails while logged in: needs a 2nd account to prove
    assert "secret" not in authed[0].tags


# ------------------------------------------------------------------ 8. real-target false positives (SimpleLogin docs, Proton Pass SW)


def test_docs_search_index_emails_are_content_not_overfetch() -> None:
    index = _json_event(1, "https://app.example-svc.com/docs/search/search_index.json", "GET", {"docs": [
        {"location": "faq/", "text": "To create an alias, send an email to ana.lima84@inboxmail.net and we will reply within two days."},
        {"location": "custom/", "text": "Point your MX records so that mail for rk.dev@postbox-mail.com is delivered through our servers."},
    ]})
    found = _overfetch([index])
    assert found and found[0].confidence == Confidence.MEDIUM  # visible in posture reports, never "reportable"
    record = _json_event(2, "https://app.example-svc.com/api/team", "GET",
                         {"members": [{"email": "ana.lima84@inboxmail.net"}, {"email": "rk.dev@postbox-mail.com"}]})
    assert _overfetch([record])[0].confidence == Confidence.CONFIRMED  # structured records unchanged


def test_service_worker_audit_ignores_hex_after_double_slash() -> None:
    from privscan.detectors.service_worker_audit import URL_RE
    src = 'var a=1;//1445a8d07df740d0be6652c4dc7cafc4\nfetch("https://tracker.example-net.com/p");importScripts("//cdn.example-cdn.io/x.js")'
    assert [m.group(0) for m in URL_RE.finditer(src)] == ["https://tracker.example-net.com/p", "//cdn.example-cdn.io/x.js"]


# ------------------------------------------------------------------ 9. first-party subresource URLs (Proton Mail logo proxy)


def _pii_findings(events: list) -> list[Finding]:
    from privscan.models import PhaseCapture, ScanCapture
    cap = ScanCapture(target_url="https://app.example-svc.com/", first_party_sites=["example-svc.com"],
                      phases={"baseline": PhaseCapture(phase=Phase.BASELINE, started_epoch_ms=0, network=events)})
    return PiiInTransitDetector().run(DetectorContext.build(cap, IdentityResolver(cap.target_url), Knowledge.load()))


def test_email_in_first_party_api_url_is_low_but_page_url_is_medium() -> None:
    from privscan.identity import host_of, site_of
    from privscan.models import NetworkEvent

    def ev(i: int, url: str, rtype: str) -> NetworkEvent:
        return NetworkEvent(id=f"baseline-{i:05d}", phase=Phase.BASELINE, page_url="https://app.example-svc.com/inbox", url=url,
                            method="GET", resource_type=rtype, ts_ms=float(i), party=Party.FIRST, site=site_of(host_of(url)),
                            host=host_of(url), status=200)

    logo = ev(1, "https://app.example-svc.com/api/core/v4/images/logo?Address=news.desk84%40inboxmail.net&Size=32", "image")
    page = ev(2, "https://app.example-svc.com/welcome?email=ana.lima84%40inboxmail.net", "document")
    by_rtype = {f.evidence.items[0].data["resource_type"]: f for f in _pii_findings([logo, page])}
    assert by_rtype["image"].severity == Severity.LOW and "subresource" in by_rtype["image"].rationale
    assert by_rtype["document"].severity == Severity.MEDIUM


# ------------------------------------------------------------------ 10. Doctolib: CDN CNAMEs, CMP endpoints, bot challenges


def test_cname_to_own_or_cdn_domain_is_not_cloaking() -> None:
    from tests.test_units import FakeResolver
    ident = IdentityResolver("https://www.shop.com/", resolver=FakeResolver({
        "assets.shop.com": ["rs-static.shop-cdn-group.com"],      # company's other domain / CDN
        "metrics.shop.com": ["shop.com.eulerian.net"],              # known CNAME tracker
    }), cname_tracker_suffixes=("eulerian.net",))
    assert ident.classify("assets.shop.com") == Party.FIRST
    assert ident.classify("metrics.shop.com") == Party.CLOAKED


def test_consent_platform_endpoints_are_allowlisted() -> None:
    k = Knowledge.load()
    for url in ("https://api.privacy-center.org/v1/events", "https://cdn.cookielaw.org/consent/x.json",
                "https://consentcdn.cookiebot.com/x"):
        assert k.is_allowlisted_url(url), url
    assert not k.is_allowlisted_url("https://metrics-collector.net/collect")


@pytest.mark.parametrize("status,html,expected", [
    (403, "<html><head><title>Just a moment...</title>", True),
    (200, "<html><head><title>Attention Required! | Cloudflare</title>", True),
    (403, "<html><head><title>x</title><script src='/cdn-cgi/challenge-platform/h/b/x'></script>", True),
    (403, "<html><script src='https://geo.captcha-delivery.com/captcha/'></script>", True),
    (200, "<html><head><title>Doctolib : Prenez rendez-vous</title><script>window.captchaKey='x'</script>", False),
    (200, "<html><head><title>Login</title><div class='cf-turnstile'></div>", False),  # widget on a normal page
])
def test_bot_challenge_detection(status: int, html: str, expected: bool) -> None:
    from privscan.engine import looks_like_bot_challenge
    assert looks_like_bot_challenge(status, html) is expected


def test_scan_stops_cleanly_on_bot_challenge(server) -> None:
    import asyncio as _asyncio
    from privscan.engine import ScanEngine
    from privscan.matrix import ACTIVE, BASELINE
    from tests.conftest import settings_for
    from tests.fixtures.server import CHALLENGED
    mark = len(server.hits)
    s = settings_for(server.url(CHALLENGED), idle_wait_ms=300, max_pages=3)
    cap = _asyncio.run(ScanEngine(s, IdentityResolver(s.url)).run([BASELINE, ACTIVE], run_crawl=True))
    assert list(cap.phases) == ["baseline"], "nothing may run after a challenge"
    assert any("bot challenge" in e and "does not bypass" in e for e in cap.phases["baseline"].errors)
    hits = [p for h, _, p in server.hits[mark:] if h == CHALLENGED]
    assert hits.count("/") == 1, hits  # one navigation, no retries, no further contexts or crawl
    assert all(p == "/" or p.startswith("/cdn-cgi/") for p in hits), hits  # only the interstitial's own assets


def test_challenge_detected_when_interstitial_never_settles(server) -> None:
    """chess.com regression: a managed challenge that keeps re-navigating left the snapshot with
    no readable HTML, so the scan ran every context against the wall and reported a clean grade."""
    import asyncio as _asyncio

    from privscan.engine import ScanEngine
    from privscan.matrix import ACTIVE, BASELINE
    from tests.conftest import settings_for
    from tests.fixtures.server import LOOPWALL
    s = settings_for(server.url(LOOPWALL), idle_wait_ms=300, max_pages=3, timeout_ms=4000)
    cap = _asyncio.run(ScanEngine(s, IdentityResolver(s.url)).run([BASELINE, ACTIVE], run_crawl=True))
    assert list(cap.phases) == ["baseline"], "nothing may run after a challenge"
    assert any("bot challenge" in e and "HTTP 403" in e for e in cap.phases["baseline"].errors)


def test_navigation_challenge_rule() -> None:
    from privscan.engine import navigation_was_challenged
    assert navigation_was_challenged([(403, {"cf-mitigated": "challenge"})], 0)
    assert navigation_was_challenged([(307, {}), (403, {})], 1)
    assert not navigation_was_challenged([(403, {})], 0)        # plain 403, no challenge platform
    assert not navigation_was_challenged([(200, {})], 3)        # Turnstile widget on a real page


# --------------------------------------------------------------------------- chess.com false positives

def _chess_capture(events_for, html: str = "", script_body: str | None = None):
    from privscan.identity import host_of, site_of
    from privscan.models import (
        DocumentSnapshot,
        NetworkEvent,
        PhaseCapture,
        ScanCapture,
    )
    target = "https://www.chess-arena.com/"
    identity = IdentityResolver(target)
    phases = {}
    for gi, phase in enumerate((Phase.BASELINE, Phase.ACTIVE, Phase.REJECT, Phase.GPC)):
        evs = []
        for j, (url, rtype, method, clen) in enumerate(events_for(phase)):
            host = host_of(url)
            evs.append(NetworkEvent(
                id=f"{phase.value}-{j:05d}", phase=phase, page_url=target, url=url, method=method,
                resource_type=rtype, ts_ms=float(j), status=200,
                response_headers={"content-length": str(clen)}, party=identity.classify(host),
                site=site_of(host), host=host))
        if script_body is not None:
            evs.append(NetworkEvent(
                id=f"{phase.value}-js", phase=phase, page_url=target, url=target + "bundle.js", method="GET",
                resource_type="script", ts_ms=0.0, status=200, response_body=script_body,
                party=identity.classify("www.chess-arena.com"), site="chess-arena.com", host="www.chess-arena.com"))
        phases[phase.value] = PhaseCapture(
            phase=phase, started_epoch_ms=float(gi * 1000), network=evs, pages=[target],
            documents=[DocumentSnapshot(phase=phase, requested_url=target, url=target, status=200, html=html)])
    return ScanCapture(target_url=target, first_party_sites=sorted(identity.first_party_sites), phases=phases), identity


def _tracking(capture, identity):
    from privscan.detectors.base import DetectorContext
    ctx = DetectorContext.build(capture, identity, Knowledge.load())
    return {ev.url: ctx.assess(ev) for pc in capture.phases.values() for ev in pc.network}


def test_content_thumbnail_on_asset_cdn_is_not_a_beacon() -> None:
    """chess.com: /uploads/v1/event_index/<uuid>.png thumbnails (8-54 KB) on the site's image CDN
    matched the tracking-path regex ('event') and the UUID filename counted as an identifier."""
    thumb = ("https://images.arenafiles-cdn.com/uploads/v1/event_index/"
             "76b2af46-e4eb-11f0-b982-37ce407d3a67-1.9c3b236b.320x180o.84a7523a38a6.png")
    pixel = "https://px.arenafiles-cdn.com/events/76b2af46-e4eb-11f0-b982-37ce407d3a67"
    cap, identity = _chess_capture(lambda ph: [(thumb, "image", "GET", 8784), (pixel, "image", "GET", 43)])
    res = _tracking(cap, identity)
    assert not res[thumb].is_tracking, res[thumb].signals
    assert res[pixel].is_tracking, "a tiny image on a tracking path with an id is still a pixel"


def test_public_sdk_key_and_version_are_not_visitor_identifiers() -> None:
    """chess.com: Sentry's public DSN key and SDK version string were 'repeated identifiers'
    (they are the same for every visitor), producing HIGH pre-consent and GPC findings."""
    key = "20162e70eae1422ea8a429a79c3af592"
    sentry = (f"https://o90235.ingest.errwatch.io/api/198358/envelope/?sentry_key={key}"
              "&sentry_version=7&sentry_client=sentry.javascript.browser%2F7.120.4")
    bundle = f'init({{dsn:"https://{key}@o90235.ingest.errwatch.io/198358"}})'
    cap, identity = _chess_capture(lambda ph: [(sentry, "fetch", "POST", 2), (sentry, "fetch", "POST", 2)],
                                   script_body=bundle)
    assert not _tracking(cap, identity)[sentry].is_tracking


def test_runtime_fingerprint_id_still_counts_without_served_code() -> None:
    """Counter-test: a cross-context-identical value that is *not* in served code (a runtime
    fingerprint hash) keeps counting as an identifier."""
    fp = "https://collect.fp-vendor.io/c?vid=9f8e7d6c5b4a39281706f5e4d3c2b1a0"
    cap, identity = _chess_capture(lambda ph: [(fp, "fetch", "POST", 2), (fp, "fetch", "POST", 2)],
                                   script_body="init({site:'arena'})")
    assert _tracking(cap, identity)[fp].is_tracking


def test_version_strings_are_not_identifiers() -> None:
    from privscan.analysis import looks_like_identifier
    assert not looks_like_identifier("sentry.javascript.browser/7.120.4")
    assert not looks_like_identifier("analytics-js/2.11.3-beta.1")
    assert looks_like_identifier("9f8e7d6c5b4a39281706f5e4d3c2b1a0")


def test_bytedance_telemetry_domains_are_affiliates_of_tiktok() -> None:
    """developers.tiktok.com: beacons to mcs-sg.tiktokv.com / mon.tiktokv.com (TikTok's own
    telemetry domain) were labelled third-party pre-consent tracking."""
    from privscan.models import Party
    ident = IdentityResolver("https://developers.tiktok.com/")
    assert ident.classify("mcs-sg.tiktokv.com") == Party.AFFILIATE
    assert ident.classify("sf16-website.neutral.ttwstatic.com") == Party.AFFILIATE
    assert ident.classify("firebaseinstallations.googleapis.com") == Party.THIRD
    assert IdentityResolver("https://www.chess.com/").classify("images.chesscomfiles.com") == Party.AFFILIATE


# --------------------------------------------------------------------------- TikTok surfaces

def test_js_escaped_email_is_decoded_not_mangled() -> None:
    from privscan.pii import find_emails
    assert find_emails('{"html":"\\u003Cjane.reader84@inboxmail.net\\u003E"}') == ["jane.reader84@inboxmail.net"]


def test_requester_ip_echo_is_not_overfetch() -> None:
    """trae.ai: GetLoginGuidance returned Result.ClientIP = the visitor's own address."""
    from privscan.detectors.response_overfetch import classify_leaf
    assert classify_leaf("ClientIP", "197.211.59.80") is None
    assert classify_leaf("lastLoginIp", "197.211.59.80") == "ip_address"


def test_cache_check_ignores_revalidated_pages_and_own_contacts() -> None:
    """pangleglobal.com: 'personal data' was the company's own pangle_global@bytedance.com and the
    page was served with max-age=0, which a shared cache must revalidate before reuse."""
    from privscan.detectors.base import DetectorContext
    from privscan.detectors.header_hardening import (
        HeaderHardeningDetector,
        _must_revalidate,
    )
    from privscan.models import DocumentSnapshot, PhaseCapture, ScanCapture
    assert _must_revalidate("max-age=0") and _must_revalidate("no-cache")
    assert not _must_revalidate("public, max-age=600") and not _must_revalidate("max-age=0, s-maxage=300")

    def run(html: str, cc: str, authenticated: bool = True) -> list[str]:
        target = "https://www.pangle-ads.com/knowledge"
        identity = IdentityResolver(target)
        doc = DocumentSnapshot(phase=Phase.BASELINE, requested_url=target, url=target, status=200,
                               headers={"cache-control": cc}, html=html)
        cap = ScanCapture(target_url=target, first_party_sites=sorted(identity.first_party_sites),
                          authenticated=authenticated, phases={
            "baseline": PhaseCapture(phase=Phase.BASELINE, started_epoch_ms=0.0, documents=[doc], pages=[target])})
        fs = HeaderHardeningDetector().run(DetectorContext.build(cap, identity, Knowledge.load()))
        return [f.title for f in fs if "cacheable" in f.title]

    assert not run("contact pangle_global@pangle-ads.com", "public, max-age=600")
    assert not run("hi jane.reader84@inboxmail.net", "max-age=0")
    assert run("hi jane.reader84@inboxmail.net", "public, max-age=600")
    # tumblr.com: a gmail address inside a public post on a logged-out explore page (s-maxage=60)
    assert not run("hi jane.reader84@inboxmail.net", "public, max-age=0, s-maxage=60", authenticated=False)


def test_tokens_minted_per_visitor_are_own_session_but_shared_secrets_are_not() -> None:
    """khealth.com (Wix): GET /_api/v1/access-tokens hands every visitor its own signed app
    tokens. They differ between fresh isolated profiles, so they are the visitor's own session.
    A secret that is identical for every visitor is still a leak."""
    from privscan.detectors.response_overfetch import ResponseOverfetchDetector
    from privscan.models import PhaseCapture, ScanCapture
    url = "https://app.example-svc.com/_api/v1/access-tokens"
    static = "sk9Q2mZx7Lp4Wv8Rt1Yb6Nc3Hd5Jf0Gk"

    def run(per_visitor: bool) -> list[Finding]:
        phases = {}
        for i, phase in enumerate((Phase.BASELINE, Phase.GPC)):
            minted = f"Tq{i}Xw8Ze4Rb7Nm2Lk5Hj9Pc3Vd6Fg1Sa" if per_visitor else static
            ev = _json_event(i, url, "GET", {"apps": {"a1": {"accessToken": minted}}}).model_copy(
                update={"id": f"{phase.value}-{i:05d}", "phase": phase})
            phases[phase.value] = PhaseCapture(phase=phase, started_epoch_ms=float(i), network=[ev])
        cap = ScanCapture(target_url="https://app.example-svc.com/", first_party_sites=["example-svc.com"], phases=phases)
        return ResponseOverfetchDetector().run(DetectorContext.build(cap, IdentityResolver(cap.target_url), Knowledge.load()))

    assert not run(per_visitor=True)
    assert run(per_visitor=False), "a secret every visitor receives identically is still reported"


def test_email_in_public_bio_is_content_not_overfetch() -> None:
    """tiktok.com/live: webcast feed's owner.bio_description was just a creator's own address -
    short, so the prose rule missed it, but a bio is published, user-written content."""
    from privscan.detectors.response_overfetch import scan_json
    from privscan.models import Confidence
    exp = scan_json({"data": [{"owner": {"bio_description": "jane.reader84@inboxmail.net"}}]})
    assert exp.prose
    f = _overfetch([_json_event(1, "https://app.example-svc.com/webcast/feed/", "GET",
                                {"data": [{"owner": {"bio_description": "jane.reader84@inboxmail.net"}}]})])
    assert all(x.confidence.rank < Confidence.HIGH.rank for x in f), [x.confidence for x in f]
    # a record field still counts
    assert not scan_json({"user": {"email": "jane.reader84@inboxmail.net"}}).prose
