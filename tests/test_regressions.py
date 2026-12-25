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
