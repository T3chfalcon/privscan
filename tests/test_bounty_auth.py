"""Bug-bounty mode (--program) and authenticated scanning (--storage-state)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from privscan.auth import AuthError, denied_while_authenticated, load_storage_state, looks_like_login
from privscan.bounty import PROGRAM_TEMPLATE, ProgramSpec, RateLimiter, apply_program, categorize, check_target
from privscan.cli import app
from privscan.engine import ScanEngine, ScanError
from privscan.identity import IdentityResolver
from privscan.matrix import ACTIVE, BASELINE
from privscan.models import Confidence, Finding, Party, Phase, ScanSettings, Severity
from privscan.pii import scan_field
from privscan.pipeline import analyze, prepare, run_capture
from privscan.reporter import to_json, to_markdown, to_sarif
from privscan.reports.csv_export import findings_to_csv
from privscan.reports.html import to_html
from tests.conftest import RESOLVER_RULES, settings_for
from tests.fixtures.server import (
    APP, APP_SESSION, APP_TRACKER, APP_USER_EMAIL, APP_USER_ID, CDN, CLEAN, DEEP, FixtureServer,
)

runner = CliRunner()
DANGEROUS = ("/logout", "/workspace/delete", "/settings/billing", "/tokens/revoke")


def write_program(tmp_path: Path, **overrides: object) -> Path:
    data = yaml.safe_load(PROGRAM_TEMPLATE)
    data.update(overrides)
    p = tmp_path / "program.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


def run_engine(settings: ScanSettings, specs: list, crawl: bool = False):
    settings, program, auth = prepare(settings)
    engine = ScanEngine(settings, IdentityResolver(settings.url), program=program, auth=auth)
    return asyncio.run(engine.run(specs, run_crawl=crawl))


def storage_state(tmp_path: Path, session: str = APP_SESSION, name: str = "auth.json") -> Path:
    state = {"cookies": [{"name": "sid", "value": session, "domain": APP, "path": "/", "expires": -1,
                          "httpOnly": True, "secure": False, "sameSite": "Lax"}],
             "origins": []}
    p = tmp_path / name
    p.write_text(json.dumps(state), encoding="utf-8")
    return p


# ============================================================== bounty mode: units


def test_program_template_is_valid() -> None:
    spec = ProgramSpec.model_validate(yaml.safe_load(PROGRAM_TEMPLATE))
    assert spec.min_confidence == Confidence.HIGH and spec.min_severity == Severity.MEDIUM
    assert "tracking_consent" in spec.excluded and "data_leak" not in spec.excluded


def test_scope_matching() -> None:
    spec = ProgramSpec(name="x", scope={"in": ["example.com", "*.example.com"], "out": ["status.example.com", "*/careers/*"]})
    assert spec.in_scope("https://example.com/")
    assert spec.in_scope("https://app.example.com/settings")
    assert not spec.in_scope("https://status.example.com/")
    assert not spec.in_scope("https://www.example.com/careers/eng")
    assert not spec.in_scope("https://example.com.evil.net/")
    assert not spec.in_scope("https://notexample.com/")
    with pytest.raises(ValueError, match="out of scope"):
        check_target(spec, "https://status.example.com/")


@pytest.mark.parametrize("bad", [{"Cookie": "x"}, {"Authorization": "x"}, {"X-Bad\r\nInjected": "1"}, {"X-Ok": "a\r\nb"}])
def test_program_rejects_unsafe_headers(bad: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        ProgramSpec(name="x", scope={"in": ["example.com"]}, headers=bad)


def test_program_rejects_unknown_category() -> None:
    with pytest.raises(ValueError, match="unknown categories"):
        ProgramSpec(name="x", scope={"in": ["example.com"]}, exclude_categories=["trackng"])


def _f(detector: str, tags: list[str], party: Party = Party.THIRD, title: str = "t",
       sev: Severity = Severity.HIGH, conf: Confidence = Confidence.CONFIRMED, page: str = "https://example.com/") -> Finding:
    return Finding(detector=detector, title=title, description="d", severity=sev, confidence=conf, phase=Phase.BASELINE,
                   page_url=page, target="t", party=party, tags=tags, dedupe_key=f"{detector}{tags}{title}{sev}{page}")


def test_categorize() -> None:
    assert categorize(_f("pii_in_transit", ["email", "pii"])) == "data_leak"
    assert categorize(_f("pii_in_transit", ["jwt", "pii"])) == "credential_leak"
    assert categorize(_f("pii_in_transit", ["jwt", "static-jwt"])) == "sdk_config"
    assert categorize(_f("pii_in_transit", ["email"], party=Party.FIRST)) == "url_pii"
    assert categorize(_f("canary_leak", ["canary"])) == "data_leak"
    assert categorize(_f("referer_leak", [], title="Credential/token in URL leaked to x")) == "credential_leak"
    assert categorize(_f("response_overfetch", ["pii"])) == "pii_exposure"
    assert categorize(_f("pre_consent_exfil", ["tracking"])) == "tracking_consent"
    assert categorize(_f("header_hardening", ["headers"], title="No Content-Security-Policy")) == "security_headers"
    assert categorize(_f("third_party_chain", ["fonts"])) == "third_party_assets"


def test_apply_program_filters_by_category_confidence_severity_scope() -> None:
    spec = ProgramSpec(name="Acme", scope={"in": ["example.com"]})
    findings = [
        _f("pii_in_transit", ["email"]),                                   # kept
        _f("pre_consent_exfil", ["tracking"]),                             # excluded category
        _f("pii_in_transit", ["email"], conf=Confidence.MEDIUM, title="m"),  # below min confidence
        _f("pii_in_transit", ["email"], sev=Severity.LOW, title="l"),        # below min severity
        _f("pii_in_transit", ["email"], page="https://other.org/", title="o"),  # page out of scope
    ]
    kept, summary = apply_program(spec, findings)
    assert [f.title for f in kept] == ["t"] and summary.reportable == 1
    assert {e.reason.split(" ")[0] for e in summary.excluded} == {"category", "confidence", "severity", "page"}
    shown, _ = apply_program(spec, findings, show_excluded=True)
    assert len(shown) == 5 and sum("excluded-by-program" in f.tags for f in shown) == 4


def test_rate_limiter_spacing() -> None:
    async def go() -> list[float]:
        import time
        rl, stamps = RateLimiter(10), []
        for _ in range(5):
            await rl.acquire()
            stamps.append(time.monotonic())
        return stamps

    s = asyncio.run(go())
    assert all(b - a >= 0.085 for a, b in zip(s, s[1:], strict=False))


def test_api_key_patterns_reject_embedded_tokens() -> None:
    cnn_ad_token = "AOrYGskWVbJG7hgT5SGDq4NcxepZAHEf8OaCsYVz0AP6LQvCHq6S6-sk-YFNOb1S6Eam9caxHctAhotwIB2G0xx8U03mAXU96rO_nZ0wbd5jC7n"
    assert [h for h in scan_field("psts", cnn_ad_token) if h.kind == "api_key"] == []
    assert [h for h in scan_field("k", "xyzAKIAIOSFODNN7EXAMPLE") if h.kind == "api_key"] == []
    real = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"
    assert [h.detail["pattern"] for h in scan_field("k", real) if h.kind == "api_key"] == ["openai_api_key"]


# ============================================================== bounty mode: pipeline + engine


def test_bounty_mode_on_deep_fixture(deep_scan, tmp_path: Path) -> None:
    prog = write_program(tmp_path, scope={"in": [DEEP], "out": []}, headers={}, rate_limit_rps=None)
    settings = deep_scan.settings.model_copy(update={"program_path": str(prog), "redact_evidence": False})
    _, report = analyze(deep_scan.capture, settings, deep_scan.knowledge, deep_scan.identity)
    b = report.bounty
    assert b is not None and b.program == "Example Corp"
    cats = {f.category for f in report.findings}
    assert cats and cats <= {"data_leak", "credential_leak", "pii_exposure"}, cats
    assert any(f.detector == "canary_leak" for f in report.findings)  # the paid-class bug survives
    assert not any(f.detector in ("pre_consent_exfil", "dark_pattern", "header_hardening") for f in report.findings)
    assert b.reportable == len(report.findings) and b.excluded_counts.get("tracking_consent", 0) >= 1
    assert all(f.severity.rank >= Severity.MEDIUM.rank and f.confidence.rank >= Confidence.HIGH.rank for f in report.findings)
    assert report.scorecard is not None and report.scorecard.tier_counts["tier1"] >= 8  # posture still uses everything
    md = to_markdown(report)
    assert "## Bug-bounty program: Example Corp" in md and "Excluded by program" in md


def test_out_of_scope_target_refused_before_any_request(server: FixtureServer, tmp_path: Path) -> None:
    prog = write_program(tmp_path, scope={"in": ["example.com"], "out": []})
    before = len(server.hits)
    with pytest.raises(ScanError, match="out of scope"):
        asyncio.run(run_capture(settings_for(server.url(CLEAN), program_path=str(prog))))
    assert len(server.hits) == before
    res = runner.invoke(app, ["scan", server.url(CLEAN), "--program", str(prog), "--host-resolver-rules", RESOLVER_RULES])
    assert res.exit_code == 2 and "out of scope" in res.output


def test_program_forbids_form_submit(server: FixtureServer, tmp_path: Path) -> None:
    prog = write_program(tmp_path, scope={"in": [CLEAN], "out": []})
    with pytest.raises(ScanError, match="does not allow form submission"):
        prepare(settings_for(server.url(CLEAN), program_path=str(prog), allow_form_submit=True))


def test_scoped_headers_ua_and_rate_limit(server: FixtureServer, tmp_path: Path) -> None:
    prog = write_program(tmp_path, scope={"in": [CLEAN], "out": []}, headers={"X-Bug-Bounty": "tester42"},
                         user_agent_suffix="privscan-research (HackerOne: tester42)", rate_limit_rps=4)
    mark_h, mark_t = len(server.headers_log), len(server.hit_times)
    run_engine(settings_for(server.url(CLEAN), program_path=str(prog), idle_wait_ms=300), [BASELINE])
    log = server.headers_log[mark_h:]
    inscope = [h for host, _, h in log if host == CLEAN]
    third = [h for host, _, h in log if host == CDN]
    assert inscope and all(h.get("x-bug-bounty") == "tester42" for h in inscope)
    assert all("HackerOne: tester42" in h.get("user-agent", "") for h in inscope)
    assert third and all("x-bug-bounty" not in h for h in third), "handle must never be sent to third parties"
    # static assets are not throttled by default; dynamic requests (document, API calls) are
    hits = [(t, p) for t, host, p in server.hit_times[mark_t:] if host == CLEAN and not p.startswith("/static/")]
    _assert_rate(hits, 4)


def _assert_rate(hits: list[tuple[float, str]], rps: float) -> None:
    assert len(hits) >= 3
    gaps = [(round(b[0] - a[0], 3), b[1]) for a, b in zip(hits, hits[1:], strict=False)]
    # The bucket grants every 1/rps s; server-side arrival adds delivery jitter, so check that no
    # gap is far below the interval and that the average rate stays within the limit.
    assert all(g >= 0.6 / rps for g, _ in gaps), f"burst above the rate limit: {gaps}"
    assert (hits[-1][0] - hits[0][0]) / (len(hits) - 1) >= 0.88 / rps, f"average rate exceeds {rps} req/s: {gaps}"


def test_static_assets_bypass_rate_limit_unless_program_asks(server: FixtureServer, tmp_path: Path) -> None:
    """chess.com / developers.tiktok.com regression: throttling every in-scope request (including
    ~100 cached CDN assets) made each page load time out, so the scan saw partial pages."""
    prog = write_program(tmp_path, scope={"in": [CLEAN], "out": []}, headers={}, rate_limit_rps=1)
    mark = len(server.hit_times)
    run_engine(settings_for(server.url(CLEAN), program_path=str(prog), idle_wait_ms=300), [BASELINE])
    hits = [(t, p) for t, host, p in server.hit_times[mark:] if host == CLEAN]
    doc_t = next(t for t, p in hits if p == "/")
    static = [t for t, p in hits if p.startswith("/static/")]
    assert len(static) >= 2 and max(static) - doc_t < 0.6, "static assets must not wait on a 1 req/s bucket"

    strict = write_program(tmp_path, scope={"in": [CLEAN], "out": []}, headers={}, rate_limit_rps=4,
                           rate_limit_static=True)
    mark = len(server.hit_times)
    run_engine(settings_for(server.url(CLEAN), program_path=str(strict), idle_wait_ms=300), [BASELINE])
    _assert_rate([(t, p) for t, host, p in server.hit_times[mark:] if host == CLEAN], 4)


def test_crawl_never_leaves_program_scope(server: FixtureServer, tmp_path: Path) -> None:
    prog = write_program(tmp_path, scope={"in": [CLEAN], "out": ["*/about*"]}, headers={}, rate_limit_rps=None)
    mark = len(server.hits)
    run_engine(settings_for(server.url(CLEAN), program_path=str(prog), max_pages=3, idle_wait_ms=300), [BASELINE], crawl=True)
    paths = [p for host, _, p in server.hits[mark:] if host == CLEAN]
    assert "/" in paths and not any(p.startswith("/about") for p in paths)


def test_program_template_cli(tmp_path: Path) -> None:
    res = runner.invoke(app, ["program-template"])
    assert res.exit_code == 0 and "scope:" in res.output and "Categories:" in res.output
    out = tmp_path / "p.yaml"
    assert runner.invoke(app, ["program-template", "--out", str(out)]).exit_code == 0
    ProgramSpec.model_validate(yaml.safe_load(out.read_text()))
    assert runner.invoke(app, ["program-template", "--out", str(out)]).exit_code == 2  # no overwrite


# ============================================================== authenticated scanning


def test_storage_state_validation(tmp_path: Path) -> None:
    target = f"http://{APP}:8000/dashboard"
    with pytest.raises(AuthError, match="not found"):
        load_storage_state(tmp_path / "nope.json", target)
    (tmp_path / "bad.json").write_text("{not json")
    with pytest.raises(AuthError, match="not valid JSON"):
        load_storage_state(tmp_path / "bad.json", target)
    with pytest.raises(AuthError, match="no cookies or storage"):
        load_storage_state(storage_state(tmp_path), "https://other-site.example/")
    expired = {"cookies": [{"name": "sid", "value": "x" * 10, "domain": APP, "path": "/", "expires": 1000}], "origins": []}
    (tmp_path / "exp.json").write_text(json.dumps(expired))
    with pytest.raises(AuthError, match="expired"):
        load_storage_state(tmp_path / "exp.json", target)
    st = load_storage_state(storage_state(tmp_path), target)
    assert st.secrets == [APP_SESSION]


def test_login_detection_and_deny_list() -> None:
    assert looks_like_login("https://a.io/login?next=/x", "https://a.io/dashboard", [])
    assert not looks_like_login("https://a.io/settings", "https://a.io/settings", [{"type": "password", "visible": True}])
    assert looks_like_login("https://a.io/", "https://a.io/app", [{"type": "password", "visible": True}])
    for u in ("https://a.io/logout", "https://a.io/workspace/delete", "https://a.io/settings/billing", "https://a.io/tokens/revoke"):
        assert denied_while_authenticated(u), u
    assert not denied_while_authenticated("https://a.io/projects/1")


def test_unauthenticated_scan_only_sees_login(server: FixtureServer) -> None:
    mark = len(server.hits)
    cap = run_engine(settings_for(server.url(APP, "/dashboard"), idle_wait_ms=300), [BASELINE])
    assert cap.phases["baseline"].documents[0].url.endswith("/login")
    assert not any(h == APP_TRACKER for h, _, _ in server.hits[mark:]), "post-login leak is invisible without auth"


def test_authenticated_scan_finds_post_login_leak_safely(server: FixtureServer, tmp_path: Path) -> None:
    mark = len(server.hits)
    settings = settings_for(server.url(APP, "/dashboard"), storage_state_path=str(storage_state(tmp_path)),
                            max_pages=4, full_matrix=False, idle_wait_ms=400, redact_evidence=False)
    capture, knowledge, identity = asyncio.run(run_capture(settings))
    _, report = analyze(capture, settings, knowledge, identity)
    hits = [(m, p) for h, m, p in server.hits[mark:] if h == APP]

    # 1. the post-login PII leak is found
    leak = [f for f in report.findings if f.detector == "pii_in_transit" and f.target == APP_TRACKER and "email" in f.tags]
    assert leak and leak[0].party == Party.THIRD and leak[0].confidence == Confidence.CONFIRMED
    assert report.authenticated and capture.authenticated

    # 2. dangerous GET links are never followed; safe ones are crawled
    assert not any(p.split("?")[0] in DANGEROUS for _, p in hits), hits
    assert ("GET", "/projects/1") in hits
    # 3. no canaries typed and nothing submitted while logged in
    assert capture.phases["active"].interactions.canaries == []
    assert not any(m == "POST" for m, _ in hits)

    # 4. the session cookie never appears in any artifact - even the raw (unredacted) report
    raw_json = to_json(report).decode()
    assert not report.redacted and APP_USER_EMAIL in raw_json  # raw evidence kept locally by design
    for name, text in {"json": raw_json, "md": to_markdown(report), "sarif": json.dumps(to_sarif(report)),
                       "html": to_html(report, redact=False), "csv": findings_to_csv(report, redact=False)}.items():
        assert APP_SESSION not in text, f"session cookie leaked into {name}"

    # 5. the shared session is not mistaken for a stateless cross-context identifier
    assert all(s.value not in (APP_SESSION, APP_USER_ID) for s in report.matrix.stable_identifiers)


def test_expired_session_aborts(server: FixtureServer, tmp_path: Path) -> None:
    settings = settings_for(server.url(APP, "/dashboard"), idle_wait_ms=300,
                            storage_state_path=str(storage_state(tmp_path, session="sess-stale-value-000", name="stale.json")))
    with pytest.raises(ScanError, match="appears expired"):
        run_engine(settings, [BASELINE, ACTIVE])


def test_auth_refuses_form_submit(server: FixtureServer, tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="cannot be combined"):
        prepare(settings_for(server.url(APP, "/dashboard"), storage_state_path=str(storage_state(tmp_path)),
                             allow_form_submit=True))


def test_auth_capture_command(server: FixtureServer, tmp_path: Path) -> None:
    out = tmp_path / "captured.json"
    args = ["auth-capture", server.url(APP, "/login?autologin=1"), "--out", str(out), "--wait-for-url", "*/dashboard*",
            "--headless", "--host-resolver-rules", RESOLVER_RULES, "--timeout", "30"]
    res = runner.invoke(app, args)
    assert res.exit_code == 0, res.output
    state = json.loads(out.read_text())
    assert any(c["name"] == "sid" and c["value"] == APP_SESSION for c in state["cookies"])
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert runner.invoke(app, args).exit_code == 2  # refuses to overwrite without --force
    load_storage_state(out, server.url(APP, "/dashboard"))  # captured file is directly usable


def test_ambiguous_scope_pattern_rejected() -> None:
    with pytest.raises(ValueError, match="ambiguous scope pattern"):
        ProgramSpec(name="x", scope={"in": ["example.com"], "out": ["*appointment*"]})
    spec = ProgramSpec(name="x", scope={"in": ["*.example.com"], "out": ["*/*appointment*"]})
    assert not spec.in_scope("https://app.example.com/appointments/new")
    assert spec.in_scope("https://app.example.com/signup")


def test_user_agent_is_the_browsers_own(server: FixtureServer, tmp_path: Path) -> None:
    """tumblr.com regression: a disguised 'Chrome/x' UA contradicted headless Chromium's client
    hints and drew a 'Checking your browser...' challenge that the honest browser never got."""
    prog = write_program(tmp_path, scope={"in": [CLEAN], "out": []}, headers={},
                         user_agent_suffix="privscan-research (HackerOne: tester42)", rate_limit_rps=None)
    mark = len(server.headers_log)
    settings = settings_for(server.url(CLEAN), program_path=str(prog), idle_wait_ms=300)
    run_engine(settings, [BASELINE])
    uas = {h.get("user-agent", "") for host, _, h in server.headers_log[mark:] if host == CLEAN}
    assert uas and all(ua.endswith(" privscan-research (HackerOne: tester42)") for ua in uas)
    if settings.headless:
        assert all("HeadlessChrome/" in ua for ua in uas), uas
