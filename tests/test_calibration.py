"""Calibration & anti-overhype regression tests:
- ``cnn_style_app_jwt`` false-positive control (sister-company static SDK JWT)
- ``user_pii_jwt`` true-positive control (external third-party user/session JWT)
- Sink-accurate descriptions/remediations and truncated curl JSON formatting
"""

from __future__ import annotations

import base64
import json

from privscan.analysis import Knowledge
from privscan.detectors.base import DetectorContext
from privscan.detectors.pii_in_transit import PiiInTransitDetector
from privscan.identity import IdentityResolver, site_of
from privscan.models import (
    Confidence,
    NetworkEvent,
    Party,
    Phase,
    PhaseCapture,
    ScanCapture,
    ScanSettings,
    Severity,
)
from privscan.pipeline import analyze
from privscan.reports.disclosure import render_finding_disclosure
from privscan.verifier import curl_snippet


def _make_jwt(header: dict, payload: dict, sig: str = "sig_part_1234567890") -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc(header)}.{enc(payload)}.{sig}"


def _build_capture(target_url: str, event_url: str, body_builder, identity: IdentityResolver) -> ScanCapture:
    from privscan.identity import host_of

    host = host_of(event_url)
    party = identity.classify(host)
    phases: dict[str, PhaseCapture] = {}
    for idx, phase in enumerate((Phase.BASELINE, Phase.ACTIVE, Phase.REJECT, Phase.ACCEPT, Phase.GPC, Phase.DNT)):
        ev = NetworkEvent(
            id=f"{phase.value}-00001",
            phase=phase,
            page_url=target_url,
            url=event_url,
            method="POST",
            resource_type="fetch",
            ts_ms=float(idx * 100 + 10),
            request_headers={"content-type": "application/json"},
            post_data=json.dumps(body_builder(phase)),
            status=200,
            party=party,
            site=site_of(host),
            host=host,
        )
        phases[phase.value] = PhaseCapture(
            phase=phase,
            started_epoch_ms=float(idx * 1000),
            network=[ev],
            pages=[target_url],
        )
    return ScanCapture(
        target_url=target_url,
        first_party_sites=sorted(identity.first_party_sites),
        phases=phases,
    )


def test_cnn_style_app_jwt_false_positive_control() -> None:
    target = "https://www.cnn.com/"
    endpoint = "https://collect.wmcdp.io/v1/t"
    static_jwt = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"iss": "warnermedia", "brand": "cnn", "app": "cnn-web"},
        "static_config_sig_1234",
    )
    knowledge = Knowledge.load()
    identity = IdentityResolver(target)
    assert identity.classify("collect.wmcdp.io") == Party.AFFILIATE

    capture = _build_capture(
        target,
        endpoint,
        lambda _phase: {
            "library": {"initConfig": {"appId": static_jwt}},
            "event": "page_view",
        },
        identity,
    )
    settings = ScanSettings(url=target, redact_evidence=False)
    _, report = analyze(capture, settings, knowledge, identity)

    jwt_findings = [f for f in report.findings if f.detector == "pii_in_transit" and "jwt" in f.tags]
    assert len(jwt_findings) == 1
    f = jwt_findings[0]
    assert f.party == Party.AFFILIATE
    assert f.severity in (Severity.INFO, Severity.LOW)
    assert f.severity.rank < Severity.HIGH.rank
    assert f.rationale
    assert "static" in f.rationale.lower() or "lacks user" in f.rationale.lower()
    assert "6 isolated" in f.rationale or "isolated browser contexts" in f.rationale
    assert "never place pii or credentials in urls" not in f.remediation.lower()
    assert "pseudonymisation" not in f.remediation.lower()
    assert "third parties receiving pii can link" not in f.description.lower()

    md = render_finding_disclosure(report, f, redact=False)
    assert "Calibration note" in md
    assert "never place pii or credentials in urls" not in md.lower()


def test_user_pii_jwt_true_positive_control() -> None:
    target = "https://news-example.org/"
    endpoint = "https://px.adtech-broker.example/v1/collect"
    knowledge = Knowledge.load()
    identity = IdentityResolver(target)
    assert identity.classify("px.adtech-broker.example") == Party.THIRD

    def body_for(phase: Phase) -> dict:
        tok = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {
                "sub": f"usr_{phase.value}_9182",
                "email": "viewer.real@inboxmail.net",
                "uid": f"u-{phase.value}-441",
            },
            f"session_sig_{phase.value}_xyz",
        )
        return {"session": {"jwt": tok}, "event": "view"}

    capture = _build_capture(target, endpoint, body_for, identity)
    settings = ScanSettings(url=target, redact_evidence=False)
    _, report = analyze(capture, settings, knowledge, identity)

    jwt_findings = [f for f in report.findings if f.detector == "pii_in_transit" and "jwt" in f.tags]
    assert len(jwt_findings) == 1
    f = jwt_findings[0]
    assert f.party == Party.THIRD
    assert f.severity == Severity.CRITICAL
    assert f.confidence == Confidence.CONFIRMED
    assert "never place pii or credentials in urls" not in f.remediation.lower()
    assert "post" in f.remediation.lower() or "payload" in f.remediation.lower()


def test_curl_snippet_pretty_prints_and_truncates_large_json_body() -> None:
    big = {"items": [{"index": i, "payload": "x" * 40} for i in range(40)]}
    cmd = curl_snippet({
        "method": "POST",
        "url": "https://tracker.example/v1/collect",
        "headers": {"content-type": "application/json"},
        "body": json.dumps(big),
    })
    assert "truncated:" in cmd
    assert "total bytes" in cmd
    assert len(cmd.splitlines()) <= 25


def test_brand_claim_jwt_does_not_make_vendor_an_affiliate() -> None:
    """A vendor token naming its customer (brand/app claims) proves nothing about ownership:
    the vendor stays third party; the static-SDK downgrade still applies."""
    target = "https://www.acmejournal.org/"
    endpoint = "https://telemetry.acme-internal-cdp.net/v1/event"
    static_jwt = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"iss": "acme-cdp", "brand": "acmejournal", "app": "web"},
    )
    identity = IdentityResolver(target)
    capture = _build_capture(
        target,
        endpoint,
        lambda _p: {"library": {"initConfig": {"appId": static_jwt}}},
        identity,
    )
    ctx = DetectorContext.build(capture, identity, Knowledge.load())
    found = PiiInTransitDetector().run(ctx)
    assert found and all(f.party == Party.THIRD for f in found)
    assert all(f.severity.rank <= Severity.LOW.rank for f in found)  # static SDK config, not user data
    assert identity.classify("telemetry.acme-internal-cdp.net") == Party.THIRD  # resolver not mutated
